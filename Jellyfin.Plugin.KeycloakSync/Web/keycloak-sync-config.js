/* Keycloak Sync dashboard controller. Loaded by configPage.html via data-controller. */

const PLUGIN_ID = '969647d3-d729-49cb-910a-2d2918bf6238';
const OUTBOUND_MODES = ['Disabled', 'GuardSpi', 'DedicatedRealm', 'FineGrainedV2', 'ManageUsersInterlockOnly'];
const HEALTH_STATUS = ['Pass', 'Warn', 'Fail', 'Skip', 'Info'];
const ACTION_KINDS = ['Disable', 'Enable', 'ScheduleDelete', 'Delete', 'SeerrGrant', 'SeerrRevoke', 'SeerrDelete'];

const SECRET_META = {
    authClientSecret: { kind: 'AuthClientSecret', label: 'Sign-in client secret', hint: 'Client: jellyfin-auth' },
    bridgeClientSecret: { kind: 'BridgeClientSecret', label: 'Bridge client secret', hint: 'Client: jellyfin-bridge' },
    seerrApiKey: { kind: 'SeerrApiKey', label: 'Seerr API key', hint: 'Settings > General in Seerr' },
    webhookHmacSecret: { kind: 'WebhookHmacSecret', label: 'Webhook signing secret', hint: 'Must match MEDIA_BRIDGE_WEBHOOK_SECRET in Keycloak', generate: true }
};

function actionKind(value) {
    return typeof value === 'number' ? (ACTION_KINDS[value] || String(value)) : String(value || '');
}

function escapeHtml(value) {
    return String(value === null || value === undefined ? '' : value)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Jellyfin answers in PascalCase; anonymous objects keep camelCase. Normalize to camelCase.
function camelize(value) {
    if (Array.isArray(value)) {
        return value.map(camelize);
    }

    if (value && typeof value === 'object') {
        const out = {};
        Object.keys(value).forEach(function (key) {
            out[key.charAt(0).toLowerCase() + key.slice(1)] = camelize(value[key]);
        });
        return out;
    }

    return value;
}

function fmtDate(value) {
    if (!value) {
        return 'Never';
    }

    const d = new Date(value);
    return isNaN(d.getTime()) ? escapeHtml(value) : escapeHtml(d.toLocaleString());
}

function chip(text, cls) {
    return '<span class="ks-chip ' + escapeHtml(cls) + '">' + escapeHtml(text) + '</span>';
}

function randomHex(bytes) {
    const buf = new Uint8Array(bytes);
    window.crypto.getRandomValues(buf);
    return Array.prototype.map.call(buf, function (b) { return b.toString(16).padStart(2, '0'); }).join('');
}

function randomPassword() {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    const buf = new Uint8Array(20);
    window.crypto.getRandomValues(buf);
    return Array.prototype.map.call(buf, function (b) { return alphabet[b % alphabet.length]; }).join('');
}

function emailLocalPart(username) {
    const raw = String(username || '').trim();
    const ascii = typeof raw.normalize === 'function' ? raw.normalize('NFD').replace(/[\u0300-\u036f]/g, '') : raw;
    const clean = ascii.toLowerCase().replace(/[^a-z0-9._-]+/g, '.').replace(/^\.+|\.+$/g, '');
    return clean || 'user';
}

function titleCaseWord(value) {
    const s = String(value || '').trim();
    return s ? s.charAt(0).toUpperCase() + s.slice(1) : 'Media';
}

async function readError(err) {
    if (err instanceof Error) {
        return err.message;
    }

    try {
        if (err && typeof err.text === 'function') {
            const text = await err.text();
            try {
                const json = JSON.parse(text);
                return json.error || json.Error || json.title || text;
            } catch (e) {
                return text || (err.status + ' ' + (err.statusText || ''));
            }
        }
    } catch (e) {
        // fall through
    }

    return 'Request failed.';
}

async function api(method, path, body, kind) {
    const request = { type: method, url: ApiClient.getUrl(path) };
    if (body !== undefined) {
        request.data = JSON.stringify(body);
        request.contentType = 'application/json';
    }

    let response;
    try {
        response = await ApiClient.ajax(request);
    } catch (err) {
        throw new Error(await readError(err));
    }

    if (!response || response.status === 204 || typeof response.text !== 'function') {
        return null;
    }

    const text = await response.text();
    if (kind === 'text') {
        return text;
    }

    return text ? camelize(JSON.parse(text)) : null;
}

function download(filename, text, mime) {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
}

export default function (view) {
    const $ = function (sel) { return view.querySelector(sel); };
    const state = {
        config: null,
        status: null,
        pending: null,
        users: [],
        matches: [],
        haltedPlanHash: null,
        toastTimer: null,
        modalHandler: null,
        modalCancel: null
    };

    // ------------------------------------------------------------------ shared helpers
    function toast(message, isError) {
        const el = $('#ksToast');
        el.textContent = message;
        el.classList.toggle('error', !!isError);
        el.hidden = false;
        clearTimeout(state.toastTimer);
        state.toastTimer = setTimeout(function () { el.hidden = true; }, isError ? 8000 : 4000);
    }

    async function busy(button, work) {
        if (button) {
            button.disabled = true;
        }

        Dashboard.showLoadingMsg();
        try {
            return await work();
        } catch (err) {
            toast(await readError(err), true);
            return undefined;
        } finally {
            Dashboard.hideLoadingMsg();
            if (button) {
                button.disabled = false;
            }
        }
    }

    function openModal(title, bodyHtml, okText, onOk, danger, wide) {
        $('#ksModalTitle').textContent = title;
        $('#ksModalBody').innerHTML = bodyHtml;
        $('#ksModal .ks-modal-box').classList.toggle('ks-modal-wide', !!wide);
        const ok = $('#ksModalOk');
        ok.querySelector('span').textContent = okText || 'OK';
        ok.style.background = danger ? '#8f2d2d' : '';
        ok.style.color = danger ? '#fff' : '';
        state.modalHandler = onOk;
        state.modalCancel = null;
        $('#ksModal').hidden = false;
        const first = $('#ksModalBody').querySelector('input, select');
        if (first) {
            first.focus();
        }
    }

    function closeModal() {
        $('#ksModal').hidden = true;
        $('#ksModal .ks-modal-box').classList.remove('ks-modal-wide');
        $('#ksModalBody').innerHTML = '';
        state.modalHandler = null;
    }

    function confirmTyped(title, messageHtml, phrase, okText) {
        return new Promise(function (resolve) {
            openModal(
                title,
                '<div>' + messageHtml + '</div><p class="ks-small" style="margin:.75rem 0 .35rem;">Type <strong>' + escapeHtml(phrase) + '</strong> to confirm:</p>'
                + '<input type="text" class="ks-text-input" id="ksConfirmInput" autocomplete="off" />',
                okText || 'Confirm',
                function () {
                    const typed = ($('#ksConfirmInput').value || '').trim();
                    if (typed !== phrase) {
                        toast('Type "' + phrase + '" exactly.', true);
                        return false;
                    }

                    resolve(phrase);
                    return true;
                },
                true);
            state.modalCancel = function () { resolve(null); };
        });
    }

    $('#ksModalCancel').addEventListener('click', function () {
        if (state.modalCancel) {
            state.modalCancel();
            state.modalCancel = null;
        }

        closeModal();
    });

    $('#ksModalOk').addEventListener('click', async function () {
        const handler = state.modalHandler;
        if (!handler) {
            closeModal();
            return;
        }

        const result = await handler();
        if (result !== false) {
            state.modalCancel = null;
            closeModal();
        }
    });

    function keycloakRoleName() {
        return (state.status && state.status.jellyfinUserRole) || (state.config && state.config.JellyfinUserRole) || 'jellyfin-user';
    }

    function seerrRoleName() {
        return (state.status && state.status.seerrUserRole) || (state.config && state.config.SeerrUserRole) || 'seerr-user';
    }

    function keycloakUserConsoleUrl(sub) {
        const base = state.status && state.status.keycloakAdminUsersBaseUrl;
        return base && sub ? base + '/' + encodeURIComponent(sub) + '/role-mapping' : null;
    }

    function supportsMediaRoles() {
        return !!(state.status && state.status.supportsMediaRoles);
    }

    function supportsPasswordHashImport() {
        return !!(state.status && state.status.supportsPasswordHashImport);
    }

    // ------------------------------------------------------------------ tabs
    function selectTab(name) {
        const target = name === 'settings' ? 'settings' : 'users';
        view.querySelectorAll('.ks-tab').forEach(function (tab) {
            tab.setAttribute('aria-selected', tab.getAttribute('data-tab') === target ? 'true' : 'false');
        });
        view.querySelectorAll('.ks-panel').forEach(function (panel) {
            panel.hidden = panel.getAttribute('data-panel') !== target;
        });
        try {
            sessionStorage.setItem('ks-tab', target);
        } catch (e) {
            // ignore
        }

        if (target === 'users') {
            refreshUsersTab(false);
        } else {
            renderSettingsState();
            fillDryRunUsers();
        }
    }

    view.querySelectorAll('.ks-tab').forEach(function (tab) {
        tab.addEventListener('click', function () { selectTab(tab.getAttribute('data-tab')); });
    });

    // ------------------------------------------------------------------ secrets (contextual rows)
    function secretRowHtml(key, secrets) {
        const meta = SECRET_META[key];
        const s = (secrets || {})[key] || { isSet: false, source: 'none' };
        const badge = s.isSet
            ? chip(s.source === 'env' ? 'Set via env' : 'Saved', 'ok')
            : chip('Not set', 'warn');
        const clearBtn = s.isSet && s.source === 'file'
            ? '<button type="button" class="ks-link-btn danger ks-secret-clear">Clear</button>'
            : '';
        const genBtn = meta.generate
            ? '<button type="button" class="ks-link-btn ks-secret-gen">Generate</button>'
            : '';
        return '<div class="ks-secret-row" data-kind="' + escapeHtml(meta.kind) + '">'
            + '<div class="ks-secret-label">'
            + '<span class="ks-secret-name">' + escapeHtml(meta.label) + ' ' + badge + '</span>'
            + '<span class="ks-small ks-muted">' + escapeHtml(s.source === 'env' ? 'Env: ' + s.environmentVariable : meta.hint) + '</span>'
            + '</div>'
            + '<input type="password" class="ks-text-input ks-secret-input" autocomplete="new-password" placeholder="' + (s.isSet ? 'Paste new value to replace' : 'Paste secret') + '" />'
            + '<div class="ks-actions">' + genBtn + '<button type="button" class="ks-link-btn ks-secret-save">Save</button>' + clearBtn + '</div>'
            + '</div>';
    }

    function renderAllSecrets(secrets) {
        $('#ksCoreSecrets').innerHTML = secretRowHtml('authClientSecret', secrets) + secretRowHtml('bridgeClientSecret', secrets);
        $('#ksWebhookSecretHost').innerHTML = secretRowHtml('webhookHmacSecret', secrets);
        $('#ksSeerrSecretHost').innerHTML = secretRowHtml('seerrApiKey', secrets);
    }

    view.querySelector('[data-panel="settings"]').addEventListener('click', function (e) {
        const row = e.target.closest('.ks-secret-row');
        if (!row) {
            return;
        }

        const kind = row.getAttribute('data-kind');
        const input = row.querySelector('.ks-secret-input');
        if (e.target.classList.contains('ks-secret-gen')) {
            input.value = randomHex(32);
            input.type = 'text';
            toast('Secret generated. Copy it into Keycloak MEDIA_BRIDGE_WEBHOOK_SECRET, then click Save.');
        } else if (e.target.classList.contains('ks-secret-save')) {
            if (!input.value.trim()) {
                toast('Paste a secret value first.', true);
                return;
            }

            busy(e.target, async function () {
                await api('POST', 'KeycloakSync/Secrets', { Kind: kind, Value: input.value.trim() });
                input.value = '';
                toast('Secret saved.');
                await loadStatus();
            });
        } else if (e.target.classList.contains('ks-secret-clear')) {
            busy(e.target, async function () {
                await api('DELETE', 'KeycloakSync/Secrets/' + encodeURIComponent(kind));
                toast('Secret cleared.');
                await loadStatus();
            });
        }
    });

    // ------------------------------------------------------------------ sync mode (Preview vs Enforce)
    async function triggerEnforce(button) {
        const phrase = await confirmTyped(
            'Enable automatic sync?',
            '<p class="ks-small">Any planned actions will run now, and future Keycloak changes (disabling an account or removing roles) will apply automatically to accounts with status sync enabled. Administrators stay off unless you opt them in individually.</p>',
            'ENFORCE',
            'Enable automatic sync');
        if (!phrase) {
            return;
        }

        await busy(button, async function () {
            const r = await api('POST', 'KeycloakSync/Enforce', { Confirm: phrase });
            toast('Automatic sync enabled. ' + (r && r.applied ? r.applied.length + ' action(s) applied.' : ''));
            await loadConfig();
            await refreshUsersTab(false);
            renderSettingsState();
        });
    }

    async function triggerPreviewMode(button) {
        await busy(button, async function () {
            await api('POST', 'KeycloakSync/ShadowMode');
            toast('Switched to Preview only. Automatic sync is paused.');
            await loadConfig();
            await refreshUsersTab(false);
            renderSettingsState();
        });
    }

    // ------------------------------------------------------------------ shared status
    async function loadStatus() {
        const s = await api('GET', 'KeycloakSync/Status');
        state.status = s;
        renderAllSecrets(s.secrets);

        const parts = [];
        if (!s.configured) {
            parts.push('<div class="ks-banner warn"><strong>Not set up yet.</strong> Open the <strong>Settings</strong> tab, enter your Keycloak URL and realm, and paste your client secrets.</div>');
        }

        (s.alerts || []).filter(function (a) { return a.severity === 'critical'; }).slice(0, 3).forEach(function (a) {
            parts.push('<div class="ks-banner crit">' + escapeHtml(a.message) + '</div>');
        });
        if (s.circuitBreaker && s.circuitBreaker.tripped) {
            parts.push('<div class="ks-banner crit"><strong>Safety circuit breaker paused automatic sync:</strong> ' + escapeHtml(s.circuitBreaker.reason) + ' Review on the Users tab.</div>');
        }

        $('#ksStatusBanner').innerHTML = parts.join('');
        renderSettingsState();
        return s;
    }

    // ------------------------------------------------------------------ TAB 2: settings
    function syncConditionalBoxes() {
        const inboundOn = $('#ksEnableInbound').checked;
        $('#ksInboundBox').classList.toggle('ks-hide', !inboundOn);

        const outbound = $('#ksOutboundMode').value;
        $('#ksGuardSpiBox').classList.toggle('ks-hide', outbound !== 'GuardSpi');
        $('#ksWebhookSecretHost').classList.toggle('ks-hide', outbound !== 'GuardSpi' || !$('#ksEnableWebhooks').checked);

        const seerrOn = $('#ksEnableSeerr').checked;
        $('#ksSeerrBox').classList.toggle('ks-hide', !seerrOn);
    }

    function renderSettingsState() {
        const shadow = !state.config || state.config.ShadowMode !== false;
        $('#ksSyncModeControl').innerHTML = shadow
            ? '<div class="ks-sync-mode">'
                + '<div>' + chip('Preview only', 'info') + ' <span class="ks-small ks-muted">Planned disables and deletes are listed on the Users tab without changing accounts. Sign-in and manual linking already work.</span></div>'
                + '<button is="emby-button" type="button" class="raised" id="ksSettingsEnforce"><span>Enable automatic sync…</span></button>'
                + '</div>'
            : '<div class="ks-sync-mode">'
                + '<div>' + chip('Automatic (Enforce)', 'ok') + ' <span class="ks-small ks-muted">Keycloak disables and role removals apply automatically to accounts with status sync enabled.</span></div>'
                + '<button is="emby-button" type="button" class="raised" id="ksSettingsPreview"><span>Pause (Preview only)</span></button>'
                + '</div>';

        const s = state.status;
        if (s) {
            $('#ksTechStatus').innerHTML = [
                'Last full sync: ' + fmtDate(s.lastReconcileUtc) + (s.lastReconcileError ? ' ' + chip('error', 'bad') + ' ' + escapeHtml(s.lastReconcileError) : ''),
                'Last admin events poll: ' + fmtDate(s.lastAdminEventsPollUtc) + (s.lastAdminEventsError ? ' ' + chip('error', 'bad') + ' ' + escapeHtml(s.lastAdminEventsError) : ''),
                'Last webhook received: ' + fmtDate(s.lastWebhookUtc),
                'Pinned issuer: ' + escapeHtml(s.pinnedIssuer || 'Not pinned yet') + (s.pinnedIssuer ? ' <button type="button" class="ks-link-btn" id="ksRepin">Reset pin…</button>' : '')
            ].map(function (line) { return '<div style="margin-bottom:.25rem;">' + line + '</div>'; }).join('');
        }
    }

    function applyConfigToForm(cfg) {
        view.querySelectorAll('[data-cfg]').forEach(function (el) {
            const key = el.getAttribute('data-cfg');
            const type = el.getAttribute('data-type');
            let value = cfg[key];
            if (key === 'OutboundMode') {
                if (typeof value === 'number') {
                    value = OUTBOUND_MODES[value] || 'Disabled';
                }

                if (value !== 'Disabled' && value !== 'GuardSpi' && value !== 'DedicatedRealm') {
                    value = 'Disabled';
                }
            }

            if (el.type === 'checkbox') {
                el.checked = !!value;
            } else if (type === 'list') {
                el.value = Array.isArray(value) ? value.join(', ') : (value || '');
            } else {
                el.value = value === null || value === undefined ? '' : value;
            }
        });
        syncConditionalBoxes();
        renderSettingsState();
    }

    function readFormInto(cfg) {
        view.querySelectorAll('[data-cfg]').forEach(function (el) {
            const key = el.getAttribute('data-cfg');
            const type = el.getAttribute('data-type');
            if (el.type === 'checkbox') {
                cfg[key] = el.checked;
            } else if (type === 'int') {
                const n = parseInt(el.value, 10);
                cfg[key] = isNaN(n) ? cfg[key] : n;
            } else if (type === 'list') {
                cfg[key] = (el.value || '').split(',').map(function (s) { return s.trim(); }).filter(Boolean);
            } else {
                cfg[key] = (el.value || '').trim();
            }
        });
        return cfg;
    }

    async function loadConfig() {
        const cfg = await ApiClient.getPluginConfiguration(PLUGIN_ID);
        state.config = cfg;
        applyConfigToForm(cfg);
        $('#ksWebhookUrl').textContent = ApiClient.getUrl('KeycloakSync/Webhook');
    }

    async function saveConfig() {
        const fresh = await ApiClient.getPluginConfiguration(PLUGIN_ID);
        const cfg = readFormInto(fresh);
        const result = await ApiClient.updatePluginConfiguration(PLUGIN_ID, cfg);
        state.config = cfg;
        Dashboard.processPluginConfigurationUpdateResult(result);
        syncConditionalBoxes();
        renderSettingsState();
        await loadStatus();
    }

    $('#ksEnableInbound').addEventListener('change', syncConditionalBoxes);
    $('#ksOutboundMode').addEventListener('change', syncConditionalBoxes);
    $('#ksEnableWebhooks').addEventListener('change', syncConditionalBoxes);
    $('#ksEnableSeerr').addEventListener('change', syncConditionalBoxes);

    // Settings that permanently delete accounts are only turned on after a typed confirmation.
    async function confirmDestructiveSettings() {
        const current = state.config || {};
        const turningOn = [];
        const hardDelete = view.querySelector('[data-cfg="EnableInboundHardDelete"]');
        if (hardDelete && hardDelete.checked && !current.EnableInboundHardDelete) {
            turningOn.push({ el: hardDelete, html: '<li>Jellyfin users whose Keycloak account was deleted are <strong>permanently deleted</strong> after the grace period, with their watch history, devices and Seerr account. Accounts already past the grace period can be deleted on the next sync.</li>' });
        }

        const seerrDelete = view.querySelector('[data-cfg="SeerrDeleteOnRoleRemoval"]');
        if (seerrDelete && seerrDelete.checked && !current.SeerrDeleteOnRoleRemoval) {
            turningOn.push({ el: seerrDelete, html: '<li>Removing the Seerr role <strong>permanently deletes</strong> the Seerr user and all of its requests.</li>' });
        }

        if (!turningOn.length) {
            return true;
        }

        const phrase = await confirmTyped(
            'Turn on permanent deletion?',
            '<p>You are turning on:</p><ul>' + turningOn.map(function (t) { return t.html; }).join('') + '</ul>',
            'DELETE',
            'Save');
        if (!phrase) {
            turningOn.forEach(function (t) { t.el.checked = false; });
            return false;
        }

        return true;
    }

    $('#ksConfigForm').addEventListener('submit', async function (e) {
        e.preventDefault();
        if (await confirmDestructiveSettings()) {
            busy(null, saveConfig);
        }

        return false;
    });

    $('#ksSyncModeControl').addEventListener('click', function (e) {
        const btn = e.target.closest('button');
        if (!btn) {
            return;
        }

        if (btn.id === 'ksSettingsEnforce') {
            triggerEnforce(btn);
        } else if (btn.id === 'ksSettingsPreview') {
            triggerPreviewMode(btn);
        }
    });

    $('#ksDiscover').addEventListener('click', function (e) {
        busy(e.currentTarget, async function () {
            await saveConfig();
            const r = await api('POST', 'KeycloakSync/Discover');
            const host = $('#ksDiscoverResult');
            if (!r || !r.ok) {
                host.innerHTML = '<div class="ks-banner crit">' + escapeHtml(r ? r.error : 'Connection test failed.') + '</div>';
                return;
            }

            const ep = r.endpoints || {};
            let html = '<div class="ks-banner ' + (ep.issuerMatches ? 'info' : 'crit') + '">'
                + '<div><strong>Connected:</strong> ' + escapeHtml(ep.issuer) + ' ' + (ep.issuerMatches ? chip('OK', 'ok') : chip('Issuer mismatch', 'bad')) + '</div>';
            if (r.mode) {
                html += '<div><strong>Bridge:</strong> ' + escapeHtml(r.mode.label) + '</div>';
            } else if (r.modeError) {
                html += '<div>' + chip('Bridge error', 'bad') + ' ' + escapeHtml(r.modeError) + '</div>';
            } else {
                html += '<div class="ks-small ks-muted">Paste the Bridge client secret in step 2 to verify service account access.</div>';
            }

            host.innerHTML = html + '</div>';
        });
    });

    async function fetchExport(path, filename, mime) {
        const version = $('#ksKcVersion').value;
        const viewRealm = $('#ksViewRealm').checked;
        const query = path.indexOf('PartialImport') >= 0
            ? '?keycloakVersion=' + encodeURIComponent(version) + '&includeViewRealm=' + viewRealm
            : '?includeViewRealm=' + viewRealm;
        const text = await api('GET', path + query, undefined, 'text');
        download(filename, text, mime);
    }

    $('#ksDownloadImport').addEventListener('click', function (e) {
        busy(e.currentTarget, async function () {
            await saveConfig();
            await fetchExport('KeycloakSync/Export/PartialImport', 'keycloak-sync-partial-import.json', 'application/json');
        });
    });

    $('#ksDownloadKcadm').addEventListener('click', function (e) {
        busy(e.currentTarget, async function () {
            await saveConfig();
            await fetchExport('KeycloakSync/Export/Kcadm', 'keycloak-sync-setup.sh', 'text/x-shellscript');
        });
    });

    // ------------------------------------------------------------------ troubleshooting tools
    function healthStatusName(value) {
        return typeof value === 'number' ? (HEALTH_STATUS[value] || 'Info') : String(value || 'Info');
    }

    $('#ksRunHealth').addEventListener('click', function (e) {
        busy(e.currentTarget, async function () {
            const items = await api('POST', 'KeycloakSync/Health/Run', {
                TestUsername: $('#ksHealthUser').value.trim() || null,
                TestPassword: $('#ksHealthPassword').value || null
            });
            $('#ksHealthPassword').value = '';
            const rows = (items || []).map(function (item) {
                const status = healthStatusName(item.status);
                return '<tr><td class="ks-nowrap">' + chip(status, status.toLowerCase()) + '</td><td>' + escapeHtml(item.title) + '</td><td>'
                    + escapeHtml(item.detail)
                    + (item.remediation ? '<pre class="ks-pre">' + escapeHtml(item.remediation) + '</pre>' : '')
                    + '</td></tr>';
            }).join('');
            const counts = {};
            (items || []).forEach(function (i) { const n = healthStatusName(i.status); counts[n] = (counts[n] || 0) + 1; });
            $('#ksHealthResult').innerHTML = '<p style="margin:.4rem 0;">' + Object.keys(counts).map(function (k) { return chip(k + ': ' + counts[k], k.toLowerCase()); }).join(' ') + '</p>'
                + '<div class="ks-table-wrap"><table class="ks-table ks-small">' + rows + '</table></div>';
        });
    });

    function fillDryRunUsers() {
        const select = $('#ksDryJellyfin');
        api('GET', 'KeycloakSync/Users').then(function (users) {
            state.users = users || [];
            const current = select.value;
            select.innerHTML = '<option value="">Select a user</option>' + state.users.filter(function (u) { return u.link; }).map(function (u) {
                return '<option value="' + escapeHtml(u.jellyfinUserId) + '">' + escapeHtml(u.username) + ' (' + escapeHtml(u.link.keycloakUsername) + ')</option>';
            }).join('');
            select.value = current;
        }).catch(function () { /* optional convenience */ });
    }

    $('#ksRunDry').addEventListener('click', function (e) {
        busy(e.currentTarget, async function () {
            const jf = $('#ksDryJellyfin').value;
            const r = await api('POST', 'KeycloakSync/DryRun', {
                Keycloak: $('#ksDryKeycloak').value.trim() || null,
                JellyfinUserId: jf || null,
                Password: $('#ksDryPassword').value || null
            });
            $('#ksDryPassword').value = '';
            const host = $('#ksDryResult');
            if (!r) {
                host.innerHTML = '';
                return;
            }

            let html = '';
            (r.errors || []).forEach(function (err) { html += '<div class="ks-banner crit">' + escapeHtml(err) + '</div>'; });
            if (r.keycloakUser) {
                html += '<p class="ks-small"><strong>' + escapeHtml(r.keycloakUser.username) + '</strong>'
                    + (r.jellyfinUsername ? ' linked to Jellyfin <strong>' + escapeHtml(r.jellyfinUsername) + '</strong>' : ' (no linked Jellyfin user)') + '</p>';
            }

            (r.decisions || []).forEach(function (d) {
                html += '<div style="margin:.6rem 0 .25rem;"><strong>' + escapeHtml(d.capability) + '</strong> ' + (d.allowed ? chip('ALLOW', 'ok') : chip('DENY', 'bad')) + '</div>'
                    + '<table class="ks-table ks-small">' + (d.gates || []).map(function (g) {
                        return '<tr><td class="ks-nowrap">' + (g.passed ? chip('pass', 'ok') : chip('blocks', 'bad')) + '</td><td>' + escapeHtml(g.gate) + '</td><td>' + escapeHtml(g.detail) + '</td></tr>';
                    }).join('') + '</table>';
            });
            host.innerHTML = html;
        });
    });

    $('#ksRunSmoke').addEventListener('click', async function (e) {
        const button = e.currentTarget;
        const phrase = await confirmTyped(
            'Run end-to-end self-test?',
            '<p class="ks-small">Creates a temporary test account in Keycloak and Jellyfin, verifies sign-in and password sync, then deletes both.</p>',
            'RUN SMOKE TEST',
            'Run self-test');
        if (!phrase) {
            return;
        }

        busy(button, async function () {
            const r = await api('POST', 'KeycloakSync/SmokeTest', { Confirm: phrase });
            $('#ksSmokeResult').innerHTML = '<p class="ks-small">' + escapeHtml(r.username) + ' ' + (r.passed ? chip('PASSED', 'ok') : chip('FAILED', 'bad')) + '</p>'
                + '<table class="ks-table ks-small">' + (r.steps || []).map(function (s) {
                    return '<tr><td class="ks-nowrap">' + (s.passed ? chip('ok', 'ok') : chip('fail', 'bad')) + '</td><td>' + escapeHtml(s.step) + '</td><td>' + escapeHtml(s.detail) + '</td></tr>';
                }).join('') + '</table>';
        });
    });

    $('#ksRevertAll').addEventListener('click', async function (e) {
        const button = e.currentTarget;
        const phrase = await confirmTyped(
            'Revert every user to local sign-in?',
            '<p class="ks-small">Moves every Keycloak-linked user back to Jellyfin local sign-in with a new random password. You must then set new local passwords in Dashboard &gt; Users.</p>',
            'REVERT ALL',
            'Revert all');
        if (!phrase) {
            return;
        }

        busy(button, async function () {
            const r = await api('POST', 'KeycloakSync/RevertAll', { Confirm: phrase });
            toast('Reverted ' + (r.reverted || []).length + ' user(s).' + ((r.failed || []).length ? ' Failed: ' + r.failed.join(', ') : ''), (r.failed || []).length > 0);
            await refreshUsersTab(false);
        });
    });

    $('#ksTechStatus').addEventListener('click', async function (e) {
        const target = e.target.closest('#ksRepin');
        if (!target) {
            return;
        }

        const phrase = await confirmTyped(
            'Reset pinned issuer?',
            '<p class="ks-small">Use only after moving your Keycloak URL or realm, or to reset corrupted sync state. The next sync cycle pins the current issuer.</p>',
            'APPROVE',
            'Reset pin');
        if (phrase) {
            busy(target, async function () {
                const r = await api('POST', 'KeycloakSync/Issuer/Repin', { Confirm: phrase });
                toast((r && r.message) || 'Issuer pin cleared.');
                await loadStatus();
            });
        }
    });

    // ------------------------------------------------------------------ TAB 1: users
    async function refreshUsersTab(showEmptyMatches) {
        try {
            const results = await Promise.all([loadStatus(), api('GET', 'KeycloakSync/PendingActions'), api('GET', 'KeycloakSync/Users')]);
            state.pending = results[1];
            renderUsersHeader(results[0], results[1]);
            state.users = results[2] || [];
            renderUsers();
            if ($('#ksAuditDetails').open) {
                await loadAudit();
            }

            if (results[0] && results[0].configured) {
                await loadMatches(!!showEmptyMatches);
            } else {
                $('#ksMatchesHost').innerHTML = '';
            }
        } catch (err) {
            toast(await readError(err), true);
        }
    }

    function actionsTable(actions) {
        if (!actions || !actions.length) {
            return '';
        }

        return '<div class="ks-table-wrap" style="margin-top:.6rem;"><table class="ks-table ks-small"><thead><tr><th>Planned action</th><th>User</th><th>Reason</th><th>Planned</th></tr></thead><tbody>'
            + actions.map(function (a) {
                const kind = actionKind(a.kind);
                return '<tr><td>' + chip(kind, /Delete/.test(kind) ? 'bad' : 'warn') + '</td><td>' + escapeHtml(a.jellyfinUsername) + '</td><td>' + escapeHtml(a.reason) + '</td><td class="ks-nowrap">' + fmtDate(a.plannedAtUtc) + '</td></tr>';
            }).join('') + '</tbody></table></div>';
    }

    function renderUsersHeader(status, pending) {
        const dotCls = !status.configured ? 'warn' : (status.circuitBreaker && status.circuitBreaker.tripped ? 'bad' : 'ok');
        const parts = [
            '<span class="ks-dot ' + dotCls + '"></span>',
            '<span><strong>' + escapeHtml(status.linkedUsers) + '</strong> of ' + escapeHtml(status.totalUsers) + ' linked</span>'
        ];
        if (typeof status.localBreakGlassAdmins === 'number') {
            parts.push('<span class="ks-muted">' + escapeHtml(status.localBreakGlassAdmins) + ' local backup admin' + (status.localBreakGlassAdmins === 1 ? '' : 's') + '</span>');
        }

        const inboundOn = !state.config || state.config.EnableInboundSync !== false;
        if (inboundOn) {
            if (pending && pending.shadowMode) {
                parts.push(chip('Preview only', 'info'));
                parts.push('<button type="button" class="ks-link-btn" id="ksQuickEnforce">Enable automatic sync…</button>');
            } else {
                parts.push(chip('Auto-sync on', 'ok'));
                parts.push('<button type="button" class="ks-link-btn" id="ksQuickPreview">Pause sync</button>');
            }
        } else {
            parts.push(chip('Auto-sync off', 'neutral'));
        }

        $('#ksSyncSummary').innerHTML = parts.join('');
        $('#ksCreateMedia').classList.toggle('ks-hide', !status.outboundAvailable);

        const planned = (pending && pending.pending) || [];
        if (inboundOn && pending && pending.shadowMode && planned.length > 0) {
            $('#ksPreviewBar').innerHTML = '<div class="ks-banner info">'
                + '<strong>Preview of pending automatic sync actions (' + escapeHtml(planned.length) + '):</strong> review what will run when you enable automatic sync.'
                + actionsTable(planned)
                + '<div class="ks-actions ks-actions-mt"><button is="emby-button" type="button" class="raised button-submit" id="ksEnforce"><span>Approve &amp; enable automatic sync…</span></button></div>'
                + '</div>';
        } else {
            $('#ksPreviewBar').innerHTML = '';
        }

        const breaker = (pending && pending.circuitBreaker) || (status && status.circuitBreaker);
        $('#ksBreakerBanner').innerHTML = breaker && breaker.tripped
            ? '<div class="ks-banner crit"><strong>Circuit breaker paused sync</strong> (' + fmtDate(breaker.trippedAtUtc) + '): ' + escapeHtml(breaker.reason)
                + actionsTable(breaker.haltedActions)
                + '<div class="ks-small" style="margin-top:.5rem;">Plan hash: <code>' + escapeHtml(breaker.haltedPlanHash || '-') + '</code></div>'
                + '<div class="ks-actions ks-actions-mt"><button is="emby-button" type="button" class="raised" id="ksApproveBreaker"' + (breaker.haltedPlanHash ? '' : ' disabled') + '><span>Approve this batch once…</span></button></div></div>'
            : '';
        state.haltedPlanHash = breaker && breaker.tripped ? (breaker.haltedPlanHash || null) : null;

        let alertsHtml = (status.alerts || []).map(function (a) {
            return '<div class="ks-banner ' + (a.severity === 'critical' ? 'crit' : 'warn') + '">' + fmtDate(a.raisedAtUtc) + ' · ' + escapeHtml(a.message)
                + ' <button type="button" class="ks-link-btn ks-dismiss" data-id="' + escapeHtml(a.id) + '">Dismiss</button></div>';
        }).join('');
        const stateError = status.syncStateError || (pending && pending.syncStateError);
        if (stateError) {
            alertsHtml = '<div class="ks-banner crit"><strong>Sync paused:</strong> stored sync state is unreadable (' + escapeHtml(stateError) + '). Reset it under Settings &gt; Troubleshooting.</div>' + alertsHtml;
        }

        $('#ksAlerts').innerHTML = alertsHtml;
    }

    // ------------------------------------------------------------------ suggested matches
    async function loadMatches(showEmpty) {
        const host = $('#ksMatchesHost');
        try {
            const r = await api('GET', 'KeycloakSync/Matches');
            if (r && r.error) {
                state.matches = [];
                if (showEmpty) {
                    host.innerHTML = '<div class="ks-banner warn">Could not check matching accounts: ' + escapeHtml(r.error) + '</div>';
                }

                return;
            }

            state.matches = (r && r.matches) || [];
            renderMatches(showEmpty, r ? r.checkedUsers : 0);
        } catch (err) {
            state.matches = [];
            if (showEmpty) {
                host.innerHTML = '<div class="ks-banner warn">Could not check matching accounts: ' + escapeHtml(await readError(err)) + '</div>';
            }
        }
    }

    function renderMatches(showEmpty, checkedUsers) {
        const host = $('#ksMatchesHost');
        const matches = state.matches || [];
        if (!matches.length) {
            host.innerHTML = showEmpty
                ? '<div class="ks-well"><p class="ks-small ks-muted" style="margin:0;">Checked ' + escapeHtml(checkedUsers || 0) + ' unlinked Jellyfin account(s): no matching Keycloak usernames found. Use <strong>Create in Keycloak</strong> on any row below to create a new Keycloak account for them.</p></div>'
                : '';
            return;
        }

        const canAutoGrant = supportsMediaRoles();
        const role = keycloakRoleName();
        const rows = matches.map(function (m) {
            const onlyMissingRole = m.canLink && !m.readyToSignIn && m.keycloakEnabled && m.hasJellyfinRole === false && !(m.pendingRequiredActions || []).length;
            const readiness = !m.canLink
                ? chip('Local backup admin', 'neutral') + '<div class="ks-small ks-muted">' + escapeHtml(m.cannotLinkReason || '') + '</div>'
                : m.readyToSignIn
                    ? chip('Ready', 'ok')
                    : (onlyMissingRole && canAutoGrant)
                        ? chip('Ready (grants ' + role + ')', 'ok')
                        : chip('Needs setup', 'warn') + '<div class="ks-small ks-muted">' + (m.warnings || []).map(escapeHtml).join(' ') + '</div>';
            const linkBtn = m.canLink
                ? '<button type="button" class="ks-link-btn ks-match-one" data-jf="' + escapeHtml(m.jellyfinUserId) + '">Link</button>'
                : '<span class="ks-small ks-muted">Keep local</span>';
            return '<tr>'
                + '<td><input type="checkbox" class="ks-match-pick" value="' + escapeHtml(m.jellyfinUserId) + '"' + (m.canLink ? '' : ' disabled') + ' /></td>'
                + '<td><strong>' + escapeHtml(m.jellyfinUsername) + '</strong>' + (m.isAdministrator ? ' ' + chip('admin', 'neutral') : '') + '</td>'
                + '<td>' + escapeHtml(m.keycloakUsername) + (m.keycloakEmail ? ' <span class="ks-small ks-muted">(' + escapeHtml(m.keycloakEmail) + ')</span>' : '') + '</td>'
                + '<td>' + readiness + '</td>'
                + '<td class="ks-right ks-nowrap">' + linkBtn + '</td>'
                + '</tr>';
        }).join('');

        const hasReady = matches.some(function (m) {
            return m.canLink && (m.readyToSignIn || (canAutoGrant && m.keycloakEnabled && m.hasJellyfinRole === false && !(m.pendingRequiredActions || []).length));
        });
        host.innerHTML = '<div class="ks-well">'
            + '<h4>Existing Keycloak matches (' + escapeHtml(matches.length) + ')</h4>'
            + '<p class="ks-small ks-muted" style="margin:0 0 .6rem;">These Jellyfin users already have an account with the same username in Keycloak. Linking switches them to their Keycloak password, in Jellyfin and in Seerr (Seerr signs in through Jellyfin), while keeping watch history and paired devices.</p>'
            + '<div class="ks-table-wrap"><table class="ks-table ks-small"><thead><tr>'
            + '<th></th><th>Jellyfin user</th><th>Keycloak account</th><th>Status</th><th class="ks-right">Action</th>'
            + '</tr></thead><tbody>' + rows + '</tbody></table></div>'
            + '<div class="ks-actions ks-actions-mt">'
            + '<button is="emby-button" type="button" class="raised button-submit" id="ksLinkSelected"><span>Link selected…</span></button>'
            + (hasReady ? '<button type="button" class="ks-link-btn" id="ksSelectReady">Select ready</button>' : '')
            + '<button type="button" class="ks-link-btn" id="ksDismissMatches">Hide</button>'
            + '</div></div>';
    }

    function confirmAndLinkMatches(selected) {
        if (!selected.length) {
            toast('Select at least one account first.', true);
            return;
        }

        const canAutoGrant = supportsMediaRoles();
        const role = keycloakRoleName();
        const warnings = [];
        const hasAdmin = selected.some(function (m) { return m.isAdministrator; });
        selected.forEach(function (m) {
            const list = (m.warnings || []).filter(function (w) {
                return !(canAutoGrant && m.hasJellyfinRole === false && w.indexOf(role) >= 0);
            });
            if (list.length) {
                warnings.push('<li><strong>' + escapeHtml(m.jellyfinUsername) + '</strong>: ' + list.map(escapeHtml).join(' ') + '</li>');
            }
        });

        let body = '<p>Switch <strong>' + escapeHtml(selected.map(function (m) { return m.jellyfinUsername; }).join(', ')) + '</strong> to sign in with their <strong>Keycloak password</strong>?</p>'
            + '<div class="ks-banner warn ks-small"><strong>Their password changes.</strong> From now on they sign in to Jellyfin <em>and to Seerr</em> (and any app that signs in through Jellyfin) with their <strong>Keycloak password</strong>. Their current Jellyfin password stops working until you click <strong>Use local</strong>, which gives it back.</div>'
            + '<p class="ks-small ks-muted">Watch history, favorites, paired devices and Seerr requests stay intact.</p>';
        if (canAutoGrant) {
            body += '<label style="display:block;margin:.6rem 0;"><input type="checkbox" id="ksMatchGrantRole" checked /> Grant <code>' + escapeHtml(role) + '</code> in Keycloak automatically so they can sign in right away</label>';
        }

        if (hasAdmin) {
            body += '<div class="ks-banner info ks-small"><strong>Administrator note:</strong> linked administrators sign in with Keycloak while automatic delete and Keycloak password writes stay blocked. Status sync defaults to off and can be opted in per account.</div>';
        }

        if (warnings.length) {
            body += '<div class="ks-banner warn ks-small"><strong>Before they sign in:</strong><ul style="margin:.35rem 0 0 1.2rem;padding:0;">' + warnings.join('') + '</ul></div>';
        }

        openModal(
            'Link ' + (selected.length === 1 ? selected[0].jellyfinUsername : selected.length + ' accounts') + ' to Keycloak?',
            body,
            selected.length === 1 ? 'Link account' : 'Link ' + selected.length + ' accounts',
            function () {
                const grantRoleEl = $('#ksMatchGrantRole');
                const grantRole = grantRoleEl ? !!grantRoleEl.checked : false;
                busy(null, async function () {
                    const ok = [];
                    const failed = [];
                    for (let i = 0; i < selected.length; i++) {
                        const m = selected[i];
                        const r = await api('POST', 'KeycloakSync/Users/' + m.jellyfinUserId + '/Link', {
                            Keycloak: m.keycloakSub,
                            KeycloakSub: m.keycloakSub,
                            GrantJellyfinRole: grantRole
                        });
                        if (r && r.success) {
                            ok.push(m.jellyfinUsername);
                        } else {
                            failed.push(m.jellyfinUsername + ': ' + (r ? r.message : 'failed'));
                        }
                    }

                    const msg = (ok.length ? 'Linked ' + ok.join(', ') + '.' : '') + (failed.length ? ' Refused: ' + failed.join('; ') : '');
                    toast(msg || 'No accounts linked.', failed.length > 0);
                    await refreshUsersTab(false);
                });
                return true;
            });
    }

    // ------------------------------------------------------------------ users table
    function signInCell(u) {
        const link = u.link;
        const role = keycloakRoleName();
        let main = '';
        if (u.provider !== 'Keycloak') {
            main = u.provider === 'Local'
                ? '<span title="Signs in to Jellyfin and Seerr with their own Jellyfin password.">' + chip('Local', 'neutral') + '</span>'
                : chip(u.provider, 'warn');
        } else if (link && link.keycloakEnabled === false) {
            main = chip('Keycloak', 'ok') + ' ' + chip('Disabled in KC', 'warn');
        } else if (link && link.hasJellyfinRole === false) {
            main = chip('Keycloak', 'ok') + ' <span title="Sign-in will fail until you assign the ' + escapeHtml(role) + ' role in Keycloak.">' + chip('Needs ' + role, 'warn') + '</span>';
        } else if (link && link.hasJellyfinRole === true) {
            main = '<span title="Signs in to Jellyfin and Seerr with their Keycloak password (Seerr signs in through Jellyfin). Their Jellyfin password is not used.">' + chip('Keycloak (ready)', 'ok') + '</span>';
        } else {
            main = chip('Keycloak', 'ok');
        }

        let extra = '';
        if (u.status !== 'Active') {
            extra += '<div class="ks-small ks-muted" style="margin-top:.2rem;">' + escapeHtml(u.status)
                + (link && link.disabledReason ? ': ' + escapeHtml(link.disabledReason) : '') + '</div>';
        }

        if (link && link.pendingDeleteAfterUtc) {
            extra += '<div class="ks-small" style="margin-top:.2rem;">' + chip('Deletes ' + new Date(link.pendingDeleteAfterUtc).toLocaleDateString(), 'bad') + '</div>';
        }

        return main + extra;
    }

    function keycloakAccountCell(u) {
        const link = u.link;
        if (!link) {
            return '<span class="ks-muted">Not linked</span>';
        }

        const url = keycloakUserConsoleUrl(link.keycloakSub);
        const nameHtml = url
            ? '<a class="ks-ext-link" href="' + escapeHtml(url) + '" target="_blank" rel="noopener" title="Open Role Mapping for this user in Keycloak">' + escapeHtml(link.keycloakUsername) + ' ↗</a>'
            : escapeHtml(link.keycloakUsername);
        const role = keycloakRoleName();
        let hint = '';
        if (link.hasJellyfinRole === false) {
            if (supportsMediaRoles()) {
                hint = '<div class="ks-small" style="margin-top:.2rem;">'
                    + '<button type="button" class="ks-link-btn" data-act="grant-jf-role" title="Assign the ' + escapeHtml(role) + ' role to this account in Keycloak now.">Grant ' + escapeHtml(role) + '</button>'
                    + '</div>';
            } else {
                hint = '<div class="ks-small" style="margin-top:.15rem;">'
                    + (url
                        ? '<a class="ks-warn-link" href="' + escapeHtml(url) + '" target="_blank" rel="noopener">Grant ' + escapeHtml(role) + ' in Keycloak ↗</a>'
                        : '<span class="ks-muted">Grant ' + escapeHtml(role) + ' in Keycloak</span>')
                    + '</div>';
            }
        }

        return nameHtml + hint;
    }

    function keycloakSyncCell(u) {
        const link = u.link;
        if (!link) {
            return '<span class="ks-muted">-</span>';
        }

        const syncOn = !!u.syncStatusEnabled;
        const adminBlocked = u.isAdministrator && !syncOn && u.canLinkToKeycloak === false;
        const syncTip = u.isAdministrator
            ? (adminBlocked
                ? (u.cannotLinkReason || 'At least one other enabled local admin is required before opting this admin into status sync.')
                : 'When checked: disabling this account or removing jellyfin-user in Keycloak automatically disables this Jellyfin admin (and re-enables it if restored), as long as another local backup admin remains. Administrators are never deleted automatically.')
            : 'When checked: disabling this account or removing jellyfin-user in Keycloak automatically disables this Jellyfin account (and re-enables it if restored). When unchecked: Keycloak status changes do not disable this Jellyfin account.';
        const syncOpt = '<label title="' + escapeHtml(syncTip) + '"' + (adminBlocked ? ' style="opacity:.5;cursor:not-allowed;"' : '') + '>'
            + '<input type="checkbox" class="ks-flag" data-flag="SyncStatusFromKeycloak"' + (syncOn ? ' checked' : '') + (adminBlocked ? ' disabled' : '') + ' /> Sync status</label>';

        if (u.eligibility === 'Media-only' && !u.isAdministrator) {
            const pwOn = !!link.allowPasswordSyncToKeycloak;
            const delOn = !!link.allowKeycloakDelete;
            return '<span title="Dedicated media-only Keycloak account (no access to other homelab apps).">' + chip('Media-only', 'ok') + '</span>'
                + '<div class="ks-inline-opts">'
                + syncOpt
                + '<label title="When checked: if this user changes their password inside Jellyfin, Jellyfin updates their Keycloak password too. When unchecked: password changes inside Jellyfin are blocked (they must change their password in Keycloak)."><input type="checkbox" class="ks-flag" data-flag="AllowPasswordSyncToKeycloak"' + (pwOn ? ' checked' : '') + ' /> Sync password (JF → KC)</label>'
                + '<label title="When checked: deleting this user in Jellyfin also deletes their Keycloak account. When unchecked: deleting in Jellyfin leaves their Keycloak account intact."><input type="checkbox" class="ks-flag" data-flag="AllowKeycloakDelete"' + (delOn ? ' checked' : '') + ' /> Delete in KC</label>'
                + '</div>';
        }

        if (u.eligibility === 'Protected' || u.isAdministrator) {
            const blockers = (link.eligibilityBlockers || []).join('; ');
            const tip = u.isAdministrator
                ? 'Normal for administrators: Jellyfin verifies sign-in via Keycloak, and never changes their Keycloak password or deletes their Keycloak account.'
                : 'Normal for multi-app homelab accounts: Jellyfin verifies sign-in via Keycloak, but cannot modify or delete this account in Keycloak' + (blockers ? ' (' + blockers + ').' : '.');
            return '<span title="' + escapeHtml(tip) + '">' + chip('Sign-in only', 'info') + '</span>'
                + '<div class="ks-inline-opts">' + syncOpt + '</div>';
        }

        return '<span title="Click Sync to check roles and permissions.">' + chip('Not checked', 'neutral') + '</span>'
            + '<div class="ks-inline-opts">' + syncOpt + '</div>';
    }

    function seerrCell(u) {
        if (!u.link) {
            return '<span class="ks-muted">-</span>';
        }

        if (u.isAdministrator) {
            const how = u.provider === 'Keycloak' ? 'their Keycloak password' : 'their Jellyfin password';
            return '<span title="' + escapeHtml('The plugin never touches the Seerr account of an administrator: permissions, requests and settings stay exactly as they are in Seerr. Seerr signs in through Jellyfin, so this user signs in to Seerr with ' + how + ', like in Jellyfin.') + '">' + chip('Untouched', 'neutral') + '</span>';
        }

        if (u.link.seerrUserId) {
            const idInfo = 'Seerr user ID ' + u.link.seerrUserId;
            return u.link.seerrRevokedByPlugin
                ? '<span title="Seerr permissions were revoked (set to 0) because the ' + escapeHtml(seerrRoleName()) + ' role or Jellyfin access was removed (' + escapeHtml(idInfo) + ').">' + chip('Revoked', 'warn') + '</span>'
                : '<span title="Active in Seerr (' + escapeHtml(idInfo) + '). Existing Seerr requests and permissions are kept.">' + chip('Active', 'ok') + '</span>';
        }

        if (u.link.hasSeerrRole) {
            return '<span title="Has the ' + escapeHtml(seerrRoleName()) + ' role in Keycloak; will be linked or imported into Seerr on the next sync.">' + chip('Pending', 'warn') + '</span>';
        }

        if (supportsMediaRoles()) {
            return '<span title="' + escapeHtml('Not managed by the plugin: any existing Seerr account stays exactly as it is and keeps working (Seerr signs in through Jellyfin, with the same password). Grant ' + seerrRoleName() + ' to let the plugin manage Seerr access from Keycloak.') + '">' + chip('Untouched', 'neutral') + '</span> <button type="button" class="ks-link-btn ks-small" data-act="grant-seerr-role" title="Assign ' + escapeHtml(seerrRoleName()) + ' in Keycloak and link/import their Seerr account (keeps existing Seerr requests).">Grant</button>';
        }

        return '<span title="' + escapeHtml('Not managed by the plugin: any existing Seerr account stays exactly as it is and keeps working (Seerr signs in through Jellyfin, with the same password). Grant ' + seerrRoleName() + ' in Keycloak to let the plugin manage Seerr access.') + '">' + chip('Untouched', 'neutral') + '</span>';
    }

    function renderUsers() {
        const seerrOn = !!(state.config && state.config.EnableSeerrSync);
        const canCreateKc = !!(state.status && state.status.outboundAvailable);
        const unlinkedNonAdmins = state.users.filter(function (u) { return !u.link && !u.isAdministrator; });
        $('#ksSeerrColHead').classList.toggle('ks-hide', !seerrOn);
        $('#ksBulkMigrate').classList.toggle('ks-hide', !canCreateKc || unlinkedNonAdmins.length === 0);

        $('#ksUserRows').innerHTML = state.users.map(function (u) {
            const link = u.link;
            const actions = [];
            if (!link) {
                if (u.isAdministrator && u.canLinkToKeycloak === false) {
                    const tip = u.cannotLinkReason || 'At least one enabled administrator must stay on local sign-in as a backup.';
                    actions.push('<span class="ks-muted ks-small" title="' + escapeHtml(tip) + '">Local backup admin <span class="ks-help" tabindex="0" title="' + escapeHtml(tip) + '">?</span></span>');
                } else {
                    actions.push('<button type="button" class="ks-link-btn" data-act="link" title="Link to an existing Keycloak account.">Link</button>');
                    if (canCreateKc) {
                        actions.push('<button type="button" class="ks-link-btn" data-act="create-kc" title="Create a new Keycloak account for ' + escapeHtml(u.username) + ' (with ' + escapeHtml(keycloakRoleName()) + ' already assigned) and link it while keeping watch history.">Create in Keycloak</button>');
                    }
                }
            } else {
                actions.push('<button type="button" class="ks-link-btn" data-act="sync" title="Refresh status, roles, and Seerr state from Keycloak now.">Sync</button>');
                if (u.provider === 'Keycloak') {
                    actions.push('<button type="button" class="ks-link-btn" data-act="to-local" title="' + escapeHtml(u.canRestoreLocalPassword ? 'Sign in to Jellyfin and Seerr with the Jellyfin password they had before linking again (keeps the link so you can switch back later).' : 'Switch sign-in back to a local Jellyfin password instead of Keycloak (keeps the link so you can switch back later).') + '">Use local</button>');
                } else if (u.isAdministrator && u.canLinkToKeycloak === false) {
                    actions.push('<span class="ks-muted ks-small" title="' + escapeHtml(u.cannotLinkReason || '') + '">Local backup</span>');
                } else {
                    actions.push('<button type="button" class="ks-link-btn" data-act="to-keycloak" title="Switch sign-in back to Keycloak.">Use Keycloak</button>');
                }

                actions.push('<button type="button" class="ks-link-btn danger" data-act="unlink" title="Remove the Keycloak link completely and switch back to a local Jellyfin password.">Unlink</button>');
            }

            return '<tr data-id="' + escapeHtml(u.jellyfinUserId) + '">'
                + '<td class="ks-nowrap"><strong>' + escapeHtml(u.username) + '</strong>' + (u.isAdministrator ? ' ' + chip('admin', 'neutral') : '') + '</td>'
                + '<td>' + signInCell(u) + '</td>'
                + '<td>' + keycloakAccountCell(u) + '</td>'
                + '<td>' + keycloakSyncCell(u) + '</td>'
                + (seerrOn ? '<td class="ks-nowrap">' + seerrCell(u) + '</td>' : '')
                + '<td class="ks-right ks-nowrap"><div class="ks-row-actions">' + actions.join('') + '</div></td>'
                + '</tr>';
        }).join('') || '<tr><td colspan="' + (seerrOn ? 6 : 5) + '" class="ks-muted">No users found.</td></tr>';
    }

    function findUser(id) {
        return state.users.find(function (u) { return u.jellyfinUserId === id; });
    }

    async function showResult(r) {
        if (r && r.success === false) {
            toast(r.message, true);
        } else if (r && r.message) {
            toast(r.message);
        }

        await refreshUsersTab(false);
    }

    $('#ksUserRows').addEventListener('change', async function (e) {
        if (!e.target.classList.contains('ks-flag')) {
            return;
        }

        const checkbox = e.target;
        const id = checkbox.closest('tr').getAttribute('data-id');
        const flag = checkbox.getAttribute('data-flag');
        const body = {};
        body[flag] = checkbox.checked;
        if (flag === 'AllowKeycloakDelete' && checkbox.checked) {
            const user = findUser(id);
            const kcName = user && user.link ? user.link.keycloakUsername : '';
            const phrase = await confirmTyped(
                'Delete the Keycloak account too?',
                '<p>From now on, deleting <strong>' + escapeHtml(user ? user.username : '') + '</strong> in Jellyfin will also '
                + '<strong>permanently delete</strong> their Keycloak account <strong>' + escapeHtml(kcName) + '</strong>. '
                + 'This cannot be undone and affects every app that uses that Keycloak account.</p>'
                + '<p class="ks-small ks-muted">Keycloak still refuses the delete if the account is not media-only.</p>',
                'DELETE IN KEYCLOAK',
                'Turn on');
            if (!phrase) {
                checkbox.checked = false;
                return;
            }

            body.Confirm = phrase;
        }

        busy(null, async function () {
            await api('POST', 'KeycloakSync/Users/' + id + '/Flags', body);
            toast('Saved.');
        }).then(function () { return refreshUsersTab(false); });
    });

    $('#ksUserRows').addEventListener('click', function (e) {
        const button = e.target.closest('[data-act]');
        if (!button) {
            return;
        }

        const id = button.closest('tr').getAttribute('data-id');
        const user = findUser(id);
        const act = button.getAttribute('data-act');
        if (act === 'link') {
            openLinkModal(user);
        } else if (act === 'create-kc') {
            openCreateKeycloakForExistingModal(user);
        } else if (act === 'grant-jf-role' || act === 'grant-seerr-role') {
            const role = act === 'grant-jf-role' ? keycloakRoleName() : seerrRoleName();
            busy(button, async function () {
                await showResult(await api('POST', 'KeycloakSync/Users/' + id + '/MediaRoles', { Grant: [role], Revoke: [] }));
            });
        } else if (act === 'sync') {
            busy(button, async function () {
                const r = await api('POST', 'KeycloakSync/Users/' + id + '/Sync');
                toast((r.shadow ? '[preview] ' : '') + ((r.planned || []).length ? r.planned.map(function (a) { return actionKind(a.kind); }).join(', ') : 'Up to date.') + ((r.errors || []).length ? ' Errors: ' + r.errors.join('; ') : ''), (r.errors || []).length > 0);
                await refreshUsersTab(false);
            });
        } else if (act === 'to-keycloak') {
            busy(button, async function () {
                await showResult(await api('POST', 'KeycloakSync/Users/' + id + '/Provider', { ToKeycloak: true }));
            });
        } else if (act === 'to-local' || act === 'unlink') {
            const unlink = act === 'unlink';
            const onKeycloak = user.provider === 'Keycloak';
            const restore = onKeycloak && !!user.canRestoreLocalPassword;
            const passwordText = !onKeycloak
                ? 'Their sign-in does not change.'
                : restore
                    ? 'They sign in to Jellyfin and Seerr with <strong>the Jellyfin password they had before linking</strong> again, instead of their Keycloak password.'
                    : 'Their Jellyfin password from before linking is not stored any more, so they get a new random local password: set one for them in Dashboard &gt; Users afterwards. It is also their Seerr password.';
            openModal(
                unlink ? 'Unlink ' + user.username + '?' : 'Switch ' + user.username + ' to local sign-in?',
                '<p class="ks-small">' + passwordText + (unlink ? ' The Keycloak link is removed.' : ' The link is kept so you can switch back later.') + '</p>',
                unlink ? 'Unlink' : 'Switch to local',
                function () {
                    busy(null, async function () {
                        await showResult(unlink
                            ? await api('POST', 'KeycloakSync/Users/' + id + '/Unlink', { RestorePreviousPassword: restore })
                            : await api('POST', 'KeycloakSync/Users/' + id + '/Provider', { ToKeycloak: false, RestorePreviousPassword: restore }));
                    });
                    return true;
                },
                true);
        }
    });

    // ------------------------------------------------------------------ modals (Link / Create in KC / Create new)
    function openLinkModal(user) {
        const canCreateKc = !!(state.status && state.status.outboundAvailable);
        const canAutoGrant = supportsMediaRoles();
        const role = keycloakRoleName();
        const grantToggle = canAutoGrant
            ? '<label style="display:block;margin-top:.75rem;"><input type="checkbox" id="ksLinkGrantRole" checked /> Grant <code>' + escapeHtml(role) + '</code> in Keycloak automatically so they can sign in right away</label>'
            : '';
        const adminNote = user.isAdministrator
            ? '<div class="ks-banner info ks-small" style="margin-top:.75rem;"><strong>Administrator note:</strong> this account will sign in with Keycloak while automatic delete and Keycloak password writes stay blocked. Status sync defaults to off and can be toggled per account.</div>'
            : '';
        const createFallback = canCreateKc
            ? '<div class="ks-well" style="margin:.75rem 0 0;padding:.6rem .75rem;"><span class="ks-small">No Keycloak account for <strong>' + escapeHtml(user.username) + '</strong> yet?</span> <button type="button" class="ks-link-btn" id="ksSwitchToCreateKc">Create one in Keycloak &amp; link →</button></div>'
            : '';
        openModal(
            'Link ' + user.username + ' to an existing Keycloak account',
            '<div class="ks-actions"><input type="search" class="ks-text-input" id="ksLinkSearch" placeholder="Exact Keycloak username or email" value="' + escapeHtml(user.username) + '" style="flex:1;" />'
            + '<button type="button" class="ks-link-btn" id="ksLinkSearchBtn">Search</button></div>'
            + '<div id="ksLinkResults" style="margin-top:.75rem;"></div>'
            + grantToggle
            + '<div class="ks-banner warn ks-small" style="margin-top:.75rem;"><strong>Their password changes.</strong> After linking, <strong>' + escapeHtml(user.username) + '</strong> signs in to Jellyfin <em>and to Seerr</em> (and any app that signs in through Jellyfin) with their <strong>Keycloak password</strong>. Their current Jellyfin password stops working until you click <strong>Use local</strong>, which gives it back. Watch history, paired devices and Seerr requests stay intact.</div>'
            + adminNote + createFallback,
            'Link account',
            async function () {
                const picked = $('#ksModalBody').querySelector('input[name="ksLinkPick"]:checked');
                if (!picked) {
                    toast('Select a Keycloak account (or create one below).', true);
                    return false;
                }

                const grantEl = $('#ksLinkGrantRole');
                const grantRole = grantEl ? !!grantEl.checked : false;
                await busy(null, async function () {
                    await showResult(await api('POST', 'KeycloakSync/Users/' + user.jellyfinUserId + '/Link', {
                        Keycloak: picked.value,
                        KeycloakSub: picked.value,
                        GrantJellyfinRole: grantRole
                    }));
                });
                return true;
            });

        const switchBtn = $('#ksSwitchToCreateKc');
        if (switchBtn) {
            switchBtn.addEventListener('click', function () {
                closeModal();
                openCreateKeycloakForExistingModal(user);
            });
        }

        async function search() {
            const host = $('#ksLinkResults');
            host.innerHTML = '<p class="ks-small ks-muted">Searching…</p>';
            try {
                const r = await api('GET', 'KeycloakSync/Keycloak/Users?search=' + encodeURIComponent($('#ksLinkSearch').value.trim()));
                if (!Array.isArray(r)) {
                    host.innerHTML = '<div class="ks-banner crit">' + escapeHtml(r && r.error) + '</div>';
                    return;
                }

                host.innerHTML = r.length ? r.map(function (k) {
                    const blocked = k.serviceAccount || !!k.linkedTo;
                    return '<label style="display:block;padding:.3rem 0;' + (blocked ? 'opacity:.5;' : '') + '"><input type="radio" name="ksLinkPick" value="' + escapeHtml(k.id) + '"' + (blocked ? ' disabled' : '') + ' /> '
                        + '<strong>' + escapeHtml(k.username) + '</strong> ' + escapeHtml(k.email || '')
                        + (k.enabled ? '' : ' ' + chip('disabled', 'warn'))
                        + (k.federated ? ' ' + chip('federated', 'warn') : '')
                        + (k.serviceAccount ? ' ' + chip('service account', 'bad') : '')
                        + (k.linkedTo ? ' ' + chip('already linked', 'neutral') : '') + '</label>';
                }).join('') : '<p class="ks-small ks-muted">No existing Keycloak user matched that username or email.</p>';
            } catch (err) {
                host.innerHTML = '<div class="ks-banner crit">' + escapeHtml(await readError(err)) + '</div>';
            }
        }

        $('#ksLinkSearchBtn').addEventListener('click', search);
        $('#ksLinkSearch').addEventListener('keydown', function (ev) {
            if (ev.key === 'Enter') {
                ev.preventDefault();
                search();
            }
        });
        search();
    }

    function openCreateKeycloakForExistingModal(user) {
        const role = keycloakRoleName();
        const canKeepPw = !!(user.hasMigratablePassword && supportsPasswordHashImport());
        const pwSection = (canKeepPw
            ? '<label style="display:block;margin:.25rem 0 .6rem;"><input type="checkbox" id="ksEkKeepPw" checked /> <strong>Keep existing Jellyfin password</strong> <span class="ks-small ks-muted">(migrates password hash directly so they do not need to change passwords)</span></label>'
            : (supportsPasswordHashImport()
                ? '<p class="ks-small ks-muted" style="margin:0 0 .5rem;">This user has no migratable local password in Jellyfin; set an initial password below.</p>'
                : ''))
            + '<div class="ks-modal-field' + (canKeepPw ? ' ks-hide' : '') + '" id="ksEkPwWrap"><label for="ksEkPassword">Initial password</label><div class="ks-actions"><input type="text" class="ks-text-input" id="ksEkPassword" style="flex:1;" autocomplete="off" /><button type="button" class="ks-link-btn" id="ksEkGen">Generate</button></div></div>';
        const seerrOn = !!(state.config && state.config.EnableSeerrSync);
        const nonAdminToggles = user.isAdministrator
            ? '<p class="ks-small ks-muted">Administrator accounts stay sign-in only (password sync and Keycloak delete remain blocked).</p>'
            : '<label style="display:block;margin-bottom:.3rem;"><input type="checkbox" id="ksEkSeerr"' + (seerrOn ? ' checked' : '') + ' /> Grant Seerr access <span class="ks-small ks-muted">(reconciles with existing Seerr account by Jellyfin ID, keeping requests and permissions)</span></label>'
                + '<label style="display:block;"><input type="checkbox" id="ksEkPwSync" checked /> Sync Jellyfin password changes to Keycloak <span class="ks-small ks-muted">(if unchecked, password changes in Jellyfin are blocked)</span></label>';
        openModal(
            'Create Keycloak account for ' + user.username,
            '<p class="ks-small ks-muted" style="margin-top:0;">Creates a new media-only Keycloak user (with <code>' + escapeHtml(role) + '</code> already granted) and links it to <strong>' + escapeHtml(user.username) + '</strong>. Watch history and paired devices stay intact.</p>'
            + '<div class="ks-modal-field"><label for="ksEkUser">Keycloak username</label><input type="text" class="ks-text-input" id="ksEkUser" value="' + escapeHtml(user.username) + '" autocomplete="off" /></div>'
            + '<div class="ks-modal-field"><label for="ksEkEmail">Email</label><input type="email" class="ks-text-input" id="ksEkEmail" placeholder="name@example.com" autocomplete="off" /></div>'
            + '<div class="ks-field-row"><div class="ks-modal-field"><label for="ksEkFirst">First name</label><input type="text" class="ks-text-input" id="ksEkFirst" value="' + escapeHtml(titleCaseWord(user.username)) + '" /></div><div class="ks-modal-field"><label for="ksEkLast">Last name</label><input type="text" class="ks-text-input" id="ksEkLast" /></div></div>'
            + '<p class="ks-small ks-muted" style="margin:-.35rem 0 .75rem;">Keycloak 26 requires email, first name, and last name by default for password sign-in.</p>'
            + pwSection
            + nonAdminToggles,
            'Create & link',
            async function () {
                const keepEl = $('#ksEkKeepPw');
                const keepExisting = !!(keepEl && keepEl.checked);
                const body = {
                    Username: $('#ksEkUser').value.trim(),
                    Email: $('#ksEkEmail').value.trim() || null,
                    FirstName: $('#ksEkFirst').value.trim() || null,
                    LastName: $('#ksEkLast').value.trim() || null,
                    Password: keepExisting ? '' : $('#ksEkPassword').value,
                    KeepExistingPassword: keepExisting,
                    GrantSeerr: !user.isAdministrator && !!$('#ksEkSeerr').checked,
                    AllowPasswordSync: !user.isAdministrator && !!$('#ksEkPwSync').checked
                };
                if (!body.Username || (!keepExisting && !body.Password)) {
                    toast('Keycloak username and password are required.', true);
                    return false;
                }

                const r = await busy(null, function () { return api('POST', 'KeycloakSync/Users/' + user.jellyfinUserId + '/CreateKeycloak', body); });
                if (!r) {
                    return false;
                }

                if (!r.success) {
                    toast(r.message, true);
                    return false;
                }

                toast(r.message || ('Created Keycloak account for ' + user.username + '.'));
                await refreshUsersTab(false);
                return true;
            });
        $('#ksEkGen').addEventListener('click', function () { $('#ksEkPassword').value = randomPassword(); });
        const keepCb = $('#ksEkKeepPw');
        if (keepCb) {
            keepCb.addEventListener('change', function () {
                $('#ksEkPwWrap').classList.toggle('ks-hide', keepCb.checked);
            });
        }
    }

    function openBulkMigrateModal() {
        const candidates = state.users.filter(function (u) { return !u.link && !u.isAdministrator; });
        if (!candidates.length) {
            toast('No unlinked non-admin Jellyfin users to migrate.');
            return;
        }

        const hashImport = supportsPasswordHashImport();
        const seerrOn = !!(state.config && state.config.EnableSeerrSync);
        const role = keycloakRoleName();
        const sampleUser = emailLocalPart(candidates[0].username);
        const rowsHtml = candidates.map(function (u) {
            const canKeep = !!(u.hasMigratablePassword && hashImport);
            const pwCell = canKeep
                ? chip('Keep existing', 'ok')
                : '<div class="ks-actions" style="flex-wrap:nowrap;"><input type="text" class="ks-text-input ks-compact ks-bm-pw" placeholder="Initial password" style="min-width:8rem;" autocomplete="off" /><button type="button" class="ks-link-btn ks-bm-gen">Gen</button></div>';
            return '<tr data-id="' + escapeHtml(u.jellyfinUserId) + '" data-keep="' + (canKeep ? '1' : '0') + '">'
                + '<td><input type="checkbox" class="ks-bm-pick"' + (canKeep ? ' checked' : '') + ' /></td>'
                + '<td class="ks-nowrap"><strong>' + escapeHtml(u.username) + '</strong></td>'
                + '<td><input type="text" class="ks-text-input ks-compact ks-bm-user" value="' + escapeHtml(u.username) + '" autocomplete="off" /></td>'
                + '<td><input type="email" class="ks-text-input ks-compact ks-bm-email" placeholder="user@example.com" autocomplete="off" /></td>'
                + '<td><input type="text" class="ks-text-input ks-compact ks-bm-first" value="' + escapeHtml(titleCaseWord(u.username)) + '" autocomplete="off" /></td>'
                + '<td><input type="text" class="ks-text-input ks-compact ks-bm-last" placeholder="Last name" autocomplete="off" /></td>'
                + '<td class="ks-nowrap">' + pwCell + '</td>'
                + '</tr>';
        }).join('');

        openModal(
            'Migrate Jellyfin users to Keycloak',
            '<p class="ks-small ks-muted" style="margin-top:0;">Creates a media-only Keycloak account (with <code>' + escapeHtml(role) + '</code> granted) for each selected user and links them immediately. Users marked <strong>Keep existing</strong> keep their current Jellyfin password; watch history and paired devices stay intact.</p>'
            + '<div class="ks-well" style="padding:.75rem .9rem;margin-bottom:.85rem;">'
            + '<div class="ks-autofill-grid">'
            + '<div class="ks-autofill-field">'
            + '<label for="ksBmDomain">Email domain (fills empty emails)</label>'
            + '<input type="text" class="ks-text-input ks-compact" id="ksBmDomain" placeholder="media.local" autocomplete="off" />'
            + '<div class="ks-autofill-hint" id="ksBmEmailPreview">Fills empty Email cells as <code>' + escapeHtml(sampleUser) + '@&lt;domain&gt;</code></div>'
            + '</div>'
            + '<div class="ks-autofill-field">'
            + '<label for="ksBmDefaultLast">Default last name (fills empty last names)</label>'
            + '<input type="text" class="ks-text-input ks-compact" id="ksBmDefaultLast" value="Media" placeholder="Media" autocomplete="off" />'
            + '<div class="ks-autofill-hint">Keycloak 26 requires email, first name, and last name for sign-in.</div>'
            + '</div>'
            + '<div class="ks-actions" style="padding-bottom:1.15rem;">'
            + '<button is="emby-button" type="button" class="raised" id="ksBmAutoFill"><span>Fill empty rows</span></button>'
            + '<button type="button" class="ks-link-btn" id="ksBmUndoFill" disabled title="Revert the emails and last names filled by the helper.">Undo fill</button>'
            + '</div>'
            + '</div>'
            + '<div class="ks-inline-opts" style="margin-top:.65rem;padding-top:.55rem;border-top:1px solid rgba(127,127,127,.16);">'
            + '<label title="Grants the ' + escapeHtml(seerrRoleName()) + ' role in Keycloak and links/imports each user in Seerr. Existing Seerr accounts are matched by Jellyfin ID so their requests and permissions stay intact."><input type="checkbox" id="ksBmSeerr"' + (seerrOn ? ' checked' : '') + ' /> Grant Seerr access (keeps existing Seerr accounts)</label>'
            + '<label title="When checked: if a user changes their password inside Jellyfin later, Keycloak is updated too. When unchecked: Jellyfin blocks local password changes."><input type="checkbox" id="ksBmPwSync" checked /> Sync Jellyfin password changes to Keycloak</label>'
            + '<button type="button" class="ks-link-btn" id="ksBmAll">Select all</button>'
            + '<button type="button" class="ks-link-btn" id="ksBmNone">Select none</button>'
            + '</div></div>'
            + '<div class="ks-table-wrap"><table class="ks-table ks-small"><thead><tr>'
            + '<th></th><th>Jellyfin</th><th>Keycloak username</th><th>Email</th><th>First name</th><th>Last name</th><th>Password</th>'
            + '</tr></thead><tbody id="ksBmRows">' + rowsHtml + '</tbody></table></div>',
            'Migrate selected users',
            async function () {
                const trs = Array.prototype.slice.call($('#ksBmRows').querySelectorAll('tr')).filter(function (tr) {
                    return tr.querySelector('.ks-bm-pick').checked;
                });
                if (!trs.length) {
                    toast('Select at least one user to migrate.', true);
                    return false;
                }

                const jobs = [];
                for (let i = 0; i < trs.length; i++) {
                    const tr = trs[i];
                    const keepExisting = tr.getAttribute('data-keep') === '1';
                    const kcUser = tr.querySelector('.ks-bm-user').value.trim();
                    const pwInput = tr.querySelector('.ks-bm-pw');
                    const pw = pwInput ? pwInput.value : '';
                    if (!kcUser) {
                        toast('Every selected user needs a Keycloak username.', true);
                        return false;
                    }

                    if (!keepExisting && !pw) {
                        toast('Enter an initial password for ' + kcUser + ' (or uncheck them).', true);
                        return false;
                    }

                    jobs.push({
                        id: tr.getAttribute('data-id'),
                        body: {
                            Username: kcUser,
                            Email: tr.querySelector('.ks-bm-email').value.trim() || null,
                            FirstName: tr.querySelector('.ks-bm-first').value.trim() || null,
                            LastName: tr.querySelector('.ks-bm-last').value.trim() || null,
                            Password: keepExisting ? '' : pw,
                            KeepExistingPassword: keepExisting,
                            GrantSeerr: !!$('#ksBmSeerr').checked,
                            AllowPasswordSync: !!$('#ksBmPwSync').checked
                        }
                    });
                }

                await busy(null, async function () {
                    const ok = [];
                    const failed = [];
                    for (let i = 0; i < jobs.length; i++) {
                        const job = jobs[i];
                        try {
                            const r = await api('POST', 'KeycloakSync/Users/' + job.id + '/CreateKeycloak', job.body);
                            if (r && r.success) {
                                ok.push(job.body.Username);
                            } else {
                                failed.push(job.body.Username + ': ' + (r ? r.message : 'failed'));
                            }
                        } catch (err) {
                            failed.push(job.body.Username + ': ' + (await readError(err)));
                        }
                    }

                    const summary = 'Migrated ' + ok.length + ' of ' + jobs.length + ' user(s).'
                        + (failed.length ? ' Failed: ' + failed.join('; ') : '');
                    toast(summary, failed.length > 0);
                    await refreshUsersTab(false);
                });
                return true;
            },
            false,
            true);

        const fillHistory = [];
        function updateEmailPreview() {
            const raw = ($('#ksBmDomain').value || '').trim().replace(/^@+/, '');
            const preview = $('#ksBmEmailPreview');
            if (preview) {
                preview.innerHTML = raw
                    ? 'Will fill empty Email cells as <code>' + escapeHtml(sampleUser + '@' + raw) + '</code>, etc.'
                    : 'Fills empty Email cells as <code>' + escapeHtml(sampleUser) + '@&lt;domain&gt;</code>';
            }
        }

        $('#ksBmDomain').addEventListener('input', updateEmailPreview);

        $('#ksBmAutoFill').addEventListener('click', function () {
            const domain = ($('#ksBmDomain').value || '').trim().replace(/^@+/, '');
            const defaultLast = ($('#ksBmDefaultLast').value || '').trim();
            if (!domain && !defaultLast) {
                toast('Enter an email domain and/or default last name first.', true);
                return;
            }

            const changes = [];
            $('#ksBmRows').querySelectorAll('tr').forEach(function (tr) {
                const kcUser = tr.querySelector('.ks-bm-user').value.trim();
                const emailEl = tr.querySelector('.ks-bm-email');
                const lastEl = tr.querySelector('.ks-bm-last');
                if (domain && !emailEl.value.trim()) {
                    changes.push({ el: emailEl, prev: emailEl.value });
                    emailEl.value = emailLocalPart(kcUser) + '@' + domain;
                }

                if (defaultLast && !lastEl.value.trim()) {
                    changes.push({ el: lastEl, prev: lastEl.value });
                    lastEl.value = defaultLast;
                }
            });

            if (changes.length > 0) {
                fillHistory.push(changes);
                $('#ksBmUndoFill').disabled = false;
                toast('Filled ' + changes.length + ' empty field(s). Click Undo fill to revert.');
            } else {
                toast('No empty email or last-name fields to fill.');
            }
        });

        $('#ksBmUndoFill').addEventListener('click', function () {
            const last = fillHistory.pop();
            if (!last) {
                return;
            }

            last.forEach(function (entry) {
                entry.el.value = entry.prev;
            });
            $('#ksBmUndoFill').disabled = fillHistory.length === 0;
            toast('Reverted ' + last.length + ' filled field(s).');
        });

        $('#ksBmAll').addEventListener('click', function () {
            $('#ksBmRows').querySelectorAll('.ks-bm-pick').forEach(function (cb) { cb.checked = true; });
        });
        $('#ksBmNone').addEventListener('click', function () {
            $('#ksBmRows').querySelectorAll('.ks-bm-pick').forEach(function (cb) { cb.checked = false; });
        });
        $('#ksBmRows').addEventListener('click', function (ev) {
            if (ev.target.classList.contains('ks-bm-gen')) {
                const pwEl = ev.target.closest('tr').querySelector('.ks-bm-pw');
                if (pwEl) {
                    pwEl.value = randomPassword();
                }
            }
        });
    }

    $('#ksBulkMigrate').addEventListener('click', openBulkMigrateModal);

    $('#ksCreateMedia').addEventListener('click', function () {
        const seerrOn = !!(state.config && state.config.EnableSeerrSync);
        openModal(
            'Create new user (Keycloak + Jellyfin)',
            '<p class="ks-small ks-muted" style="margin-top:0;">Creates a brand-new media-only account in both Keycloak and Jellyfin and links them immediately.</p>'
            + '<div class="ks-modal-field"><label for="ksCmUser">Username</label><input type="text" class="ks-text-input" id="ksCmUser" autocomplete="off" /></div>'
            + '<div class="ks-modal-field"><label for="ksCmEmail">Email</label><input type="email" class="ks-text-input" id="ksCmEmail" placeholder="name@example.com" autocomplete="off" /></div>'
            + '<div class="ks-field-row"><div class="ks-modal-field"><label for="ksCmFirst">First name</label><input type="text" class="ks-text-input" id="ksCmFirst" /></div><div class="ks-modal-field"><label for="ksCmLast">Last name</label><input type="text" class="ks-text-input" id="ksCmLast" /></div></div>'
            + '<p class="ks-small ks-muted" style="margin:-.35rem 0 .75rem;">Keycloak 26 requires email, first name, and last name by default for password sign-in.</p>'
            + '<div class="ks-modal-field"><label for="ksCmPassword">Initial password</label><div class="ks-actions"><input type="text" class="ks-text-input" id="ksCmPassword" style="flex:1;" autocomplete="off" /><button type="button" class="ks-link-btn" id="ksCmGen">Generate</button></div></div>'
            + '<label style="display:block;margin-bottom:.3rem;"><input type="checkbox" id="ksCmSeerr"' + (seerrOn ? ' checked' : '') + ' /> Grant Seerr access</label>'
            + '<label style="display:block;"><input type="checkbox" id="ksCmPwSync" checked /> Sync Jellyfin password changes to Keycloak</label>',
            'Create user',
            async function () {
                const body = {
                    Username: $('#ksCmUser').value.trim(),
                    Email: $('#ksCmEmail').value.trim() || null,
                    FirstName: $('#ksCmFirst').value.trim() || null,
                    LastName: $('#ksCmLast').value.trim() || null,
                    Password: $('#ksCmPassword').value,
                    GrantSeerr: $('#ksCmSeerr').checked,
                    AllowPasswordSync: $('#ksCmPwSync').checked
                };
                if (!body.Username || !body.Password) {
                    toast('Username and password are required.', true);
                    return false;
                }

                const r = await busy(null, function () { return api('POST', 'KeycloakSync/Users/CreateMedia', body); });
                if (!r) {
                    return false;
                }

                if (!r.success) {
                    toast(r.message, true);
                    return false;
                }

                toast('Created ' + body.Username + '.');
                await refreshUsersTab(false);
                return true;
            });
        $('#ksCmGen').addEventListener('click', function () { $('#ksCmPassword').value = randomPassword(); });
    });

    // ------------------------------------------------------------------ users tab buttons
    $('#ksReconcile').addEventListener('click', function (e) {
        busy(e.currentTarget, async function () {
            const r = await api('POST', 'KeycloakSync/Reconcile');
            const summary = r.skipped ? 'Skipped: ' + (r.notes || []).join('; ')
                : (r.shadow ? '[preview] ' : '') + r.usersExamined + ' linked user(s) checked, ' + (r.planned || []).length + ' planned, ' + (r.applied || []).length + ' applied.'
                    + (r.breakerTripped ? ' Circuit breaker tripped.' : '');
            toast(summary + ((r.errors || []).length ? ' Errors: ' + r.errors.join('; ') : ''), (r.errors || []).length > 0 || r.breakerTripped);
            await refreshUsersTab(false);
        });
    });

    $('#ksFindMatches').addEventListener('click', function (e) {
        busy(e.currentTarget, function () { return loadMatches(true); });
    });

    $('#ksMatchesHost').addEventListener('click', function (e) {
        const one = e.target.closest('.ks-match-one');
        if (one) {
            const jfId = one.getAttribute('data-jf');
            const match = (state.matches || []).find(function (m) { return m.jellyfinUserId === jfId; });
            if (match) {
                confirmAndLinkMatches([match]);
            }

            return;
        }

        const btn = e.target.closest('button');
        if (!btn) {
            return;
        }

        if (btn.id === 'ksSelectReady') {
            const canAutoGrant = supportsMediaRoles();
            $('#ksMatchesHost').querySelectorAll('.ks-match-pick:not(:disabled)').forEach(function (cb) {
                const match = (state.matches || []).find(function (m) { return m.jellyfinUserId === cb.value; });
                const ready = !!(match && (match.readyToSignIn || (canAutoGrant && match.keycloakEnabled && match.hasJellyfinRole === false && !(match.pendingRequiredActions || []).length)));
                cb.checked = ready;
            });
        } else if (btn.id === 'ksDismissMatches') {
            $('#ksMatchesHost').innerHTML = '';
        } else if (btn.id === 'ksLinkSelected') {
            const pickedIds = Array.prototype.slice.call($('#ksMatchesHost').querySelectorAll('.ks-match-pick:checked')).map(function (cb) { return cb.value; });
            const selected = (state.matches || []).filter(function (m) { return pickedIds.indexOf(m.jellyfinUserId) >= 0; });
            confirmAndLinkMatches(selected);
        }
    });

    view.querySelector('[data-panel="users"]').addEventListener('click', async function (e) {
        const target = e.target.closest('button');
        if (!target) {
            return;
        }

        if (target.id === 'ksEnforce' || target.id === 'ksQuickEnforce') {
            await triggerEnforce(target);
        } else if (target.id === 'ksQuickPreview') {
            await triggerPreviewMode(target);
        } else if (target.id === 'ksApproveBreaker') {
            const planHash = state.haltedPlanHash;
            if (!planHash) {
                toast('No halted batch to approve.', true);
                return;
            }

            const phrase = await confirmTyped(
                'Approve halted batch ' + planHash + '?',
                '<p class="ks-small">Each halted user is re-checked from Keycloak and only still-valid actions run once.</p>',
                'APPROVE',
                'Approve');
            if (phrase) {
                busy(target, async function () {
                    const r = await api('POST', 'KeycloakSync/CircuitBreaker/Approve', { Confirm: phrase, PlanHash: planHash });
                    const errors = (r && r.errors) || [];
                    toast(errors.length ? errors.join(' ') : 'Approved: ' + ((r && r.applied) || []).length + ' action(s) applied.', errors.length > 0);
                    await refreshUsersTab(false);
                });
            }
        } else if (target.classList.contains('ks-dismiss')) {
            busy(target, async function () {
                await api('POST', 'KeycloakSync/Alerts/' + encodeURIComponent(target.getAttribute('data-id')) + '/Dismiss');
                await refreshUsersTab(false);
            });
        }
    });

    // ------------------------------------------------------------------ activity log (lazy)
    async function loadAudit() {
        const filter = $('#ksAuditFilter').value.trim();
        const rows = await api('GET', 'KeycloakSync/Audit?limit=200' + (filter ? '&filter=' + encodeURIComponent(filter) : ''));
        $('#ksAuditRows').innerHTML = (rows || []).map(function (a) {
            const cls = a.severity === 'critical' ? 'bad' : a.severity === 'warning' ? 'warn' : 'neutral';
            return '<tr><td class="ks-nowrap">' + fmtDate(a.timeUtc) + '</td><td>' + chip(a.severity, cls) + (a.shadow ? ' ' + chip('preview', 'info') : '') + '</td><td class="ks-nowrap">' + escapeHtml(a.event)
                + '</td><td>' + escapeHtml(a.username || '') + '</td><td>' + escapeHtml(a.message) + '</td></tr>';
        }).join('') || '<tr><td colspan="5" class="ks-muted">No activity recorded yet.</td></tr>';
    }

    let auditTimer = null;
    $('#ksAuditFilter').addEventListener('input', function () {
        clearTimeout(auditTimer);
        auditTimer = setTimeout(function () { loadAudit().catch(function () { /* ignore */ }); }, 350);
    });
    $('#ksAuditRefresh').addEventListener('click', function (e) {
        busy(e.currentTarget, loadAudit);
    });
    $('#ksAuditDetails').addEventListener('toggle', function () {
        if ($('#ksAuditDetails').open) {
            loadAudit().catch(function () { /* ignore */ });
        }
    });

    // ------------------------------------------------------------------ lifecycle
    view.addEventListener('viewshow', function () {
        busy(null, async function () {
            await loadConfig();
            await loadStatus();
            let tab = state.status && state.status.configured ? 'users' : 'settings';
            try {
                const saved = sessionStorage.getItem('ks-tab');
                if (saved === 'users' || saved === 'settings') {
                    tab = saved;
                }
            } catch (e) {
                // ignore
            }

            selectTab(tab);
        });
    });
}
