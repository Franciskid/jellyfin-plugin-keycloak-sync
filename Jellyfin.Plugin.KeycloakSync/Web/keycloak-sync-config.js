/* Keycloak Sync dashboard page. Loaded by configPage.html through data-controller. */

const PLUGIN_ID = '969647d3-d729-49cb-910a-2d2918bf6238';
const OUTBOUND_MODES = ['Disabled', 'GuardSpi', 'DedicatedRealm', 'FineGrainedV2', 'ManageUsersInterlockOnly'];
const HEALTH_STATUS = ['Pass', 'Warn', 'Fail', 'Skip', 'Info'];
const ACTION_KINDS = ['Disable', 'Enable', 'ScheduleDelete', 'Delete', 'SeerrGrant', 'SeerrRevoke', 'SeerrDelete'];

function actionKind(value) {
    return typeof value === 'number' ? (ACTION_KINDS[value] || String(value)) : String(value || '');
}
const SECRET_LABELS = {
    authClientSecret: { kind: 'AuthClientSecret', label: 'Sign-in client secret' },
    bridgeClientSecret: { kind: 'BridgeClientSecret', label: 'Bridge client secret' },
    seerrApiKey: { kind: 'SeerrApiKey', label: 'Seerr API key' },
    webhookHmacSecret: { kind: 'WebhookHmacSecret', label: 'Webhook signing secret', generate: true }
};

function escapeHtml(value) {
    return String(value === null || value === undefined ? '' : value)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Jellyfin answers in PascalCase; anonymous objects keep their declared casing. Normalise to camelCase.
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
        return '—';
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
    const state = { config: null, status: null, users: [], matches: [], matchesLoaded: false, toastTimer: null, modalHandler: null };

    // ------------------------------------------------------------------ helpers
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

    // Generic in-page modal. onOk returns false to keep the modal open.
    function openModal(title, bodyHtml, okText, onOk, danger) {
        $('#ksModalTitle').textContent = title;
        $('#ksModalBody').innerHTML = bodyHtml;
        const ok = $('#ksModalOk');
        ok.querySelector('span').textContent = okText || 'OK';
        ok.style.background = danger ? '#a33' : '';
        ok.style.color = danger ? '#fff' : '';
        state.modalHandler = onOk;
        $('#ksModal').hidden = false;
        const first = $('#ksModalBody').querySelector('input, select');
        if (first) {
            first.focus();
        }
    }

    function closeModal() {
        $('#ksModal').hidden = true;
        $('#ksModalBody').innerHTML = '';
        state.modalHandler = null;
    }

    function confirmTyped(title, messageHtml, phrase, okText) {
        return new Promise(function (resolve) {
            openModal(
                title,
                '<div>' + messageHtml + '</div><p>Type <strong>' + escapeHtml(phrase) + '</strong> to confirm.</p>'
                + '<input type="text" class="ks-text-input" id="ksConfirmInput" autocomplete="off" />',
                okText || 'Confirm',
                function () {
                    const typed = ($('#ksConfirmInput').value || '').trim();
                    if (typed !== phrase) {
                        toast('Type “' + phrase + '” exactly.', true);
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

    // ------------------------------------------------------------------ tabs
    function selectTab(name) {
        view.querySelectorAll('.ks-tab').forEach(function (tab) {
            tab.setAttribute('aria-selected', tab.getAttribute('data-tab') === name ? 'true' : 'false');
        });
        view.querySelectorAll('.ks-panel').forEach(function (panel) {
            panel.hidden = panel.getAttribute('data-panel') !== name;
        });
        try {
            sessionStorage.setItem('ks-tab', name);
        } catch (e) {
            // ignore
        }

        if (name === 'users') {
            refreshUsersTab();
        } else if (name === 'diagnostics') {
            fillDryRunUsers();
        }
    }

    view.querySelectorAll('.ks-tab').forEach(function (tab) {
        tab.addEventListener('click', function () { selectTab(tab.getAttribute('data-tab')); });
    });

    // ------------------------------------------------------------------ TAB 1: configuration
    function applyConfigToForm(cfg) {
        view.querySelectorAll('[data-cfg]').forEach(function (el) {
            const key = el.getAttribute('data-cfg');
            const type = el.getAttribute('data-type');
            let value = cfg[key];
            if (key === 'OutboundMode' && typeof value === 'number') {
                value = OUTBOUND_MODES[value] || 'Disabled';
            }

            if (el.type === 'checkbox') {
                el.checked = !!value;
            } else if (type === 'list') {
                el.value = Array.isArray(value) ? value.join(', ') : (value || '');
            } else {
                el.value = value === null || value === undefined ? '' : value;
            }
        });
        renderShadowNotice();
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
        // Re-read first so a shadow-mode change made elsewhere is never overwritten by this form.
        const fresh = await ApiClient.getPluginConfiguration(PLUGIN_ID);
        const cfg = readFormInto(fresh);
        if (cfg.OutboundMode === 'ManageUsersInterlockOnly' || cfg.OutboundMode === 'FineGrainedV2') {
            throw new Error('That backend cannot be verified and is refused. Outbound changes on a shared realm require the Guard SPI (or a verified dedicated realm).');
        }

        const result = await ApiClient.updatePluginConfiguration(PLUGIN_ID, cfg);
        state.config = cfg;
        Dashboard.processPluginConfigurationUpdateResult(result);
        renderShadowNotice();
        await loadStatus();
    }

    $('#ksConfigForm').addEventListener('submit', function (e) {
        e.preventDefault();
        busy(null, saveConfig);
        return false;
    });

    function renderShadowNotice() {
        const shadow = !state.config || state.config.ShadowMode !== false;
        $('#ksShadowNotice').innerHTML = shadow
            ? '<div class="ks-banner info"><strong>Preview mode (Shadow mode) is ON</strong>: manual linking and Keycloak sign-in already work right now. Automatic sync from Keycloak (disabling users, deleting users, or changing Seerr access) only records what it <em>would</em> do. Review planned changes in “Users &amp; Sync” before switching to enforce.</div>'
            : '<div class="ks-banner warn"><strong>Enforce mode is ON</strong>: changes in Keycloak (disabling accounts or removing access roles) apply automatically to linked non-admin users.</div>';
    }

    $('#ksDiscover').addEventListener('click', function (e) {
        const button = e.currentTarget;
        busy(button, async function () {
            await saveConfig();
            const r = await api('POST', 'KeycloakSync/Discover');
            const host = $('#ksDiscoverResult');
            if (!r || !r.ok) {
                host.innerHTML = '<div class="ks-banner crit">' + escapeHtml(r ? r.error : 'Discovery failed.') + '</div>';
                return;
            }

            const ep = r.endpoints || {};
            let html = '<div class="ks-banner ' + (ep.issuerMatches ? 'info' : 'crit') + '">'
                + '<div><strong>Issuer:</strong> ' + escapeHtml(ep.issuer) + ' ' + (ep.issuerMatches ? chip('matches', 'ok') : chip('expected ' + ep.expectedIssuer, 'bad')) + '</div>'
                + '<div><strong>Token endpoint:</strong> ' + escapeHtml(ep.tokenEndpoint) + (ep.rewrittenToInternal ? ' ' + chip('via internal URL', 'info') : '') + '</div>'
                + '<div><strong>Direct grant advertised:</strong> ' + ((ep.grantTypesSupported || []).indexOf('password') >= 0 ? chip('yes', 'ok') : chip('no', 'bad')) + '</div>';
            if (r.mode) {
                html += '<div><strong>Bridge mode:</strong> ' + escapeHtml(r.mode.label) + '</div>';
                if ((r.mode.missingReadRoles || []).length) {
                    html += '<div>' + chip('missing', 'warn') + ' ' + escapeHtml(r.mode.missingReadRoles.join(', ')) + '</div>';
                }
                if ((r.mode.dangerousRoles || []).length) {
                    html += '<div>' + chip('over-privileged', 'bad') + ' ' + escapeHtml(r.mode.dangerousRoles.join(', ')) + '</div>';
                }
            } else if (r.modeError) {
                html += '<div>' + chip('bridge', 'bad') + ' ' + escapeHtml(r.modeError) + '</div>';
            } else {
                html += '<div class="ks-muted">Add the bridge secret to check the service account.</div>';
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

    // ------------------------------------------------------------------ secrets
    function renderSecrets(secrets) {
        const host = $('#ksSecrets');
        host.innerHTML = Object.keys(SECRET_LABELS).map(function (key) {
            const meta = SECRET_LABELS[key];
            const s = (secrets || {})[key] || { isSet: false, source: 'none' };
            const badge = s.isSet
                ? chip(s.source === 'env' ? 'set (env ' + s.environmentVariable + ')' : 'set (file)', 'ok')
                : chip('not set', 'warn');
            return '<div class="ks-secret-row" data-kind="' + escapeHtml(meta.kind) + '">'
                + '<div><div>' + escapeHtml(meta.label) + '</div><div class="ks-small">' + badge + '</div></div>'
                + '<input type="password" class="ks-text-input ks-secret-input" autocomplete="new-password" placeholder="' + (s.isSet ? 'Enter a new value to replace' : 'Paste the value') + '" />'
                + '<div class="ks-actions" style="margin-top:0;">'
                + (meta.generate ? '<button type="button" class="ks-link-btn ks-secret-gen">Generate</button>' : '')
                + '<button type="button" class="ks-link-btn ks-secret-save">Save</button>'
                + (s.isSet && s.source === 'file' ? '<button type="button" class="ks-link-btn danger ks-secret-clear">Clear</button>' : '')
                + '</div></div>';
        }).join('');
    }

    $('#ksSecrets').addEventListener('click', function (e) {
        const row = e.target.closest('.ks-secret-row');
        if (!row) {
            return;
        }

        const kind = row.getAttribute('data-kind');
        const input = row.querySelector('.ks-secret-input');
        if (e.target.classList.contains('ks-secret-gen')) {
            input.value = randomHex(32);
            input.type = 'text';
            toast('Generated. Copy it into the Guard SPI configuration now, then Save. It is not shown again.');
        } else if (e.target.classList.contains('ks-secret-save')) {
            if (!input.value.trim()) {
                toast('Enter a value first.', true);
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

    // ------------------------------------------------------------------ status (shared)
    async function loadStatus() {
        const s = await api('GET', 'KeycloakSync/Status');
        state.status = s;
        renderSecrets(s.secrets);
        const banner = $('#ksStatusBanner');
        const parts = [];
        if (!s.configured) {
            parts.push('<div class="ks-banner warn">Not configured yet: start with “1 · Setup”.</div>');
        }

        (s.alerts || []).filter(function (a) { return a.severity === 'critical'; }).slice(0, 3).forEach(function (a) {
            parts.push('<div class="ks-banner crit">' + escapeHtml(a.message) + '</div>');
        });
        if (s.circuitBreaker && s.circuitBreaker.tripped) {
            parts.push('<div class="ks-banner crit">Circuit breaker tripped: ' + escapeHtml(s.circuitBreaker.reason) + ' Review in “Users &amp; Sync”.</div>');
        }

        banner.innerHTML = parts.join('');
        return s;
    }

    // ------------------------------------------------------------------ TAB 2: diagnostics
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
            let lastCategory = null;
            const rows = (items || []).map(function (item) {
                const status = healthStatusName(item.status);
                let html = '';
                if (item.category !== lastCategory) {
                    lastCategory = item.category;
                    html += '<tr><th colspan="3">' + escapeHtml(item.category) + '</th></tr>';
                }

                html += '<tr><td class="ks-nowrap">' + chip(status, status.toLowerCase()) + '</td><td>' + escapeHtml(item.title) + '</td><td>'
                    + escapeHtml(item.detail)
                    + (item.remediation ? '<pre class="ks-pre">' + escapeHtml(item.remediation) + '</pre>' : '')
                    + '</td></tr>';
                return html;
            }).join('');
            const counts = {};
            (items || []).forEach(function (i) { const n = healthStatusName(i.status); counts[n] = (counts[n] || 0) + 1; });
            $('#ksHealthResult').innerHTML = '<p>' + Object.keys(counts).map(function (k) { return chip(k + ': ' + counts[k], k.toLowerCase()); }).join(' ') + '</p>'
                + '<div class="ks-table-wrap"><table class="ks-table">' + rows + '</table></div>';
        });
    });

    function fillDryRunUsers() {
        const select = $('#ksDryJellyfin');
        api('GET', 'KeycloakSync/Users').then(function (users) {
            state.users = users || [];
            const current = select.value;
            select.innerHTML = '<option value="">—</option>' + state.users.filter(function (u) { return u.link; }).map(function (u) {
                return '<option value="' + escapeHtml(u.jellyfinUserId) + '">' + escapeHtml(u.username) + ' → ' + escapeHtml(u.link.keycloakUsername) + '</option>';
            }).join('');
            select.value = current;
        }).catch(function () { /* the tab still works with a Keycloak name */ });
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
                html += '<p><strong>' + escapeHtml(r.keycloakUser.username) + '</strong> <span class="ks-muted">(' + escapeHtml(r.keycloakUser.id) + ')</span>'
                    + (r.jellyfinUsername ? ' → Jellyfin <strong>' + escapeHtml(r.jellyfinUsername) + '</strong>' : ' · no linked Jellyfin user') + '</p>';
            }

            (r.decisions || []).forEach(function (d) {
                html += '<h4 style="margin:.75rem 0 .25rem;">' + escapeHtml(d.capability) + ' ' + (d.allowed ? chip('ALLOW', 'ok') : chip('DENY', 'bad')) + '</h4>'
                    + '<table class="ks-table ks-small">' + (d.gates || []).map(function (g) {
                        return '<tr><td class="ks-nowrap">' + (g.passed ? chip('pass', 'ok') : chip('blocks', 'bad')) + '</td><td>' + escapeHtml(g.gate) + '</td><td>' + escapeHtml(g.detail) + '</td></tr>';
                    }).join('') + '</table>';
            });
            const ev = r.evaluation;
            if (ev) {
                html += '<details style="margin-top:.75rem;"><summary>Groups and effective roles</summary>'
                    + '<pre class="ks-pre">' + escapeHtml('Groups: ' + (ev.groups || []).join(', ')
                        + '\nRealm roles: ' + (ev.effectiveRealmRoles || []).join(', ')
                        + '\nClient roles: ' + (ev.effectiveClientRoles || []).join(', ')
                        + '\nOutside the media-only allow-list: ' + ((ev.remainingRoles || []).join(', ') || 'none')
                        + ((ev.notes || []).length ? '\nNotes: ' + ev.notes.join('; ') : '')) + '</pre></details>';
            }

            host.innerHTML = html;
        });
    });

    $('#ksRunSmoke').addEventListener('click', async function (e) {
        const button = e.currentTarget;
        const phrase = await confirmTyped(
            'Run the end-to-end smoke test?',
            'This creates and then deletes a disposable account in Keycloak and Jellyfin.',
            'RUN SMOKE TEST',
            'Run');
        if (!phrase) {
            return;
        }

        busy(button, async function () {
            const r = await api('POST', 'KeycloakSync/SmokeTest', { Confirm: phrase });
            $('#ksSmokeResult').innerHTML = '<p>' + escapeHtml(r.username) + ' ' + (r.passed ? chip('PASSED', 'ok') : chip('FAILED', 'bad')) + '</p>'
                + '<table class="ks-table ks-small">' + (r.steps || []).map(function (s) {
                    return '<tr><td class="ks-nowrap">' + (s.passed ? chip('ok', 'ok') : chip('fail', 'bad')) + '</td><td>' + escapeHtml(s.step) + '</td><td>' + escapeHtml(s.detail) + '</td></tr>';
                }).join('') + '</table>';
        });
    });

    // ------------------------------------------------------------------ TAB 3: users & sync
    async function refreshUsersTab(showEmptyMatches) {
        try {
            const results = await Promise.all([loadStatus(), api('GET', 'KeycloakSync/PendingActions'), api('GET', 'KeycloakSync/Users')]);
            renderSyncState(results[0], results[1]);
            state.users = results[2] || [];
            renderUsers();
            await loadAudit();
            if (results[0] && results[0].configured) {
                await loadMatches(!!showEmptyMatches);
            } else {
                $('#ksMatchesHost').innerHTML = '';
            }
        } catch (err) {
            toast(await readError(err), true);
        }
    }

    async function loadMatches(showEmpty) {
        const host = $('#ksMatchesHost');
        try {
            const r = await api('GET', 'KeycloakSync/Matches');
            if (r && r.error) {
                state.matches = [];
                if (showEmpty) {
                    host.innerHTML = '<div class="ks-banner warn">Could not scan for matching accounts: ' + escapeHtml(r.error) + '</div>';
                }

                return;
            }

            state.matches = (r && r.matches) || [];
            state.matchesLoaded = true;
            renderMatches(showEmpty, r ? r.checkedUsers : 0);
        } catch (err) {
            state.matches = [];
            if (showEmpty) {
                host.innerHTML = '<div class="ks-banner warn">Could not scan for matching accounts: ' + escapeHtml(await readError(err)) + '</div>';
            }
        }
    }

    function renderMatches(showEmpty, checkedUsers) {
        const host = $('#ksMatchesHost');
        const matches = state.matches || [];
        if (!matches.length) {
            host.innerHTML = showEmpty
                ? '<div class="ks-box"><p class="ks-small ks-muted" style="margin:0;">Checked ' + escapeHtml(checkedUsers || 0) + ' unlinked Jellyfin account(s): no matching unlinked Keycloak usernames found.</p></div>'
                : '';
            return;
        }

        const rows = matches.map(function (m) {
            const readiness = !m.canLink
                ? chip('break-glass admin', 'neutral') + '<div class="ks-small ks-muted">' + escapeHtml(m.cannotLinkReason || '') + '</div>'
                : m.readyToSignIn
                    ? chip('Ready to sign in', 'ok')
                    : chip('Needs setup', 'warn') + '<div class="ks-small ks-muted">' + (m.warnings || []).map(escapeHtml).join(' ') + '</div>';
            const linkBtn = m.canLink
                ? '<button type="button" class="ks-link-btn ks-match-one" data-jf="' + escapeHtml(m.jellyfinUserId) + '" title="Switch ' + escapeHtml(m.jellyfinUsername) + ' from their local Jellyfin password to their Keycloak password.">Link…</button>'
                : '<span class="ks-small ks-muted" title="' + escapeHtml(m.cannotLinkReason || '') + '">local break-glass</span>';
            return '<tr>'
                + '<td><input type="checkbox" class="ks-match-pick" value="' + escapeHtml(m.jellyfinUserId) + '"' + (m.canLink ? '' : ' disabled') + ' /></td>'
                + '<td><strong>' + escapeHtml(m.jellyfinUsername) + '</strong>' + (m.isAdministrator ? ' ' + chip('admin', 'neutral') : '') + '</td>'
                + '<td>' + escapeHtml(m.keycloakUsername) + (m.keycloakEmail ? ' <span class="ks-small ks-muted">(' + escapeHtml(m.keycloakEmail) + ')</span>' : '') + '</td>'
                + '<td>' + readiness + '</td>'
                + '<td class="ks-nowrap">' + linkBtn + '</td>'
                + '</tr>';
        }).join('');

        const hasReady = matches.some(function (m) { return m.canLink && m.readyToSignIn; });
        host.innerHTML = '<div class="ks-box">'
            + '<h4>Suggested matches (' + escapeHtml(matches.length) + ' existing Jellyfin ↔ Keycloak account' + (matches.length === 1 ? '' : 's') + ')</h4>'
            + '<p class="ks-small ks-muted" style="margin:0 0 .6rem;">These unlinked Jellyfin users have the same username in Keycloak. Passwords cannot be compared or copied between Jellyfin and Keycloak — <strong>linking switches a user to their Keycloak password</strong> (watch history and paired devices stay intact). Leave a user unchecked to keep them on a separate local Jellyfin password.</p>'
            + '<div class="ks-table-wrap"><table class="ks-table ks-small"><thead><tr>'
            + '<th></th><th>Jellyfin user</th><th>Keycloak account</th><th>Readiness</th><th>Action</th>'
            + '</tr></thead><tbody>' + rows + '</tbody></table></div>'
            + '<div class="ks-actions">'
            + '<button is="emby-button" type="button" class="raised button-submit" id="ksLinkSelected"><span>Link selected…</span></button>'
            + (hasReady ? '<button type="button" class="ks-link-btn" id="ksSelectReady">Select ready</button>' : '')
            + '<button type="button" class="ks-link-btn" id="ksDismissMatches">Hide</button>'
            + '</div></div>';
    }

    function confirmAndLinkMatches(selected) {
        if (!selected.length) {
            toast('Select at least one matching account first.', true);
            return;
        }

        const warnings = [];
        const hasAdmin = selected.some(function (m) { return m.isAdministrator; });
        selected.forEach(function (m) {
            if ((m.warnings || []).length) {
                warnings.push('<li><strong>' + escapeHtml(m.jellyfinUsername) + '</strong>: ' + m.warnings.map(escapeHtml).join(' ') + '</li>');
            }
        });

        let body = '<p>Switch <strong>' + escapeHtml(selected.map(function (m) { return m.jellyfinUsername; }).join(', ')) + '</strong> to sign in with their <strong>Keycloak password</strong>?</p>'
            + '<p class="ks-small ks-muted">Watch history, favorites, and paired devices stay intact. Their old local Jellyfin password stops working immediately (you can revert to a local password anytime).</p>';
        if (hasAdmin) {
            body += '<div class="ks-banner info ks-small"><strong>Administrator note:</strong> linked administrators sign in with Keycloak while automatic disable/delete and outbound Keycloak writes stay permanently blocked. At least one other enabled administrator must stay on local sign-in as a break-glass fallback.</div>';
        }

        if (warnings.length) {
            body += '<div class="ks-banner warn ks-small"><strong>Heads up before linking:</strong><ul style="margin:.35rem 0 0 1.2rem;padding:0;">' + warnings.join('') + '</ul></div>';
        }

        openModal(
            'Link ' + (selected.length === 1 ? selected[0].jellyfinUsername : selected.length + ' accounts') + ' to Keycloak?',
            body,
            selected.length === 1 ? 'Link account' : 'Link ' + selected.length + ' accounts',
            function () {
                busy(null, async function () {
                    const ok = [];
                    const failed = [];
                    for (let i = 0; i < selected.length; i++) {
                        const m = selected[i];
                        const r = await api('POST', 'KeycloakSync/Users/' + m.jellyfinUserId + '/Link', { Keycloak: m.keycloakSub, KeycloakSub: m.keycloakSub });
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

    function actionsTable(actions) {
        if (!actions || !actions.length) {
            return '<p class="ks-muted">Nothing planned right now.</p>';
        }

        return '<div class="ks-table-wrap"><table class="ks-table ks-small"><thead><tr><th>Action</th><th>User</th><th>Reason</th><th>Planned</th></tr></thead><tbody>'
            + actions.map(function (a) {
                const kind = actionKind(a.kind);
                return '<tr><td>' + chip(kind, /Delete/.test(kind) ? 'bad' : 'warn') + '</td><td>' + escapeHtml(a.jellyfinUsername) + '</td><td>' + escapeHtml(a.reason) + '</td><td class="ks-nowrap">' + fmtDate(a.plannedAtUtc) + '</td></tr>';
            }).join('') + '</tbody></table></div>';
    }

    function renderSyncState(status, pending) {
        $('#ksShadowBanner').innerHTML = pending && pending.shadowMode
            ? '<div class="ks-banner info"><strong>Preview mode (Shadow mode) is ON</strong> — manual linking and Keycloak sign-in already work right now. Automatic sync from Keycloak (disabling users, deleting users, or changing Seerr permissions) is preview-only; any actions it <em>would</em> take appear below.'
                + actionsTable(pending.pending)
                + '<div class="ks-actions"><button is="emby-button" type="button" class="raised button-submit" id="ksEnforce" title="Applies any planned actions above and turns on automatic Keycloak → Jellyfin sync."><span>Approve &amp; switch to enforce…</span></button></div></div>'
            : '<div class="ks-banner warn"><strong>Enforce mode is ON</strong> — changes in Keycloak (disabling accounts or removing access roles) apply automatically to linked non-admin users. <button type="button" class="ks-link-btn" id="ksBackToShadow">Return to preview (shadow) mode</button></div>';

        const breaker = (pending && pending.circuitBreaker) || (status && status.circuitBreaker);
        $('#ksBreakerBanner').innerHTML = breaker && breaker.tripped
            ? '<div class="ks-banner crit"><strong>Circuit breaker tripped</strong> ' + fmtDate(breaker.trippedAtUtc) + ': ' + escapeHtml(breaker.reason)
                + actionsTable(breaker.haltedActions)
                + '<div class="ks-small">Plan hash: <code id="ksPlanHash">' + escapeHtml(breaker.haltedPlanHash || '—') + '</code></div>'
                + '<div class="ks-actions"><button is="emby-button" type="button" class="raised" id="ksApproveBreaker"' + (breaker.haltedPlanHash ? '' : ' disabled') + '><span>Approve this exact plan once…</span></button></div></div>'
            : '';
        state.haltedPlanHash = breaker && breaker.tripped ? (breaker.haltedPlanHash || null) : null;

        $('#ksAlerts').innerHTML = (status.alerts || []).map(function (a) {
            return '<div class="ks-banner ' + (a.severity === 'critical' ? 'crit' : 'warn') + '">' + fmtDate(a.raisedAtUtc) + ' · ' + escapeHtml(a.message)
                + ' <button type="button" class="ks-link-btn ks-dismiss" data-id="' + escapeHtml(a.id) + '">Dismiss</button></div>';
        }).join('');

        const stateError = status.syncStateError || (pending && pending.syncStateError);
        if (stateError) {
            $('#ksAlerts').innerHTML = '<div class="ks-banner crit"><strong>Inbound sync halted</strong>: sync-state.json is unreadable (' + escapeHtml(stateError)
                + '). <button type="button" class="ks-link-btn" id="ksRepin">Reset state…</button></div>' + $('#ksAlerts').innerHTML;
        }

        const localAdmins = status.localBreakGlassAdmins;
        $('#ksSyncStatus').innerHTML = [
            'Linked users: <strong>' + escapeHtml(status.linkedUsers) + '</strong> · on Keycloak sign-in: <strong>' + escapeHtml(status.usersOnKeycloak) + '</strong> / ' + escapeHtml(status.totalUsers)
                + (typeof localAdmins === 'number' ? ' · local break-glass admin(s): <strong>' + escapeHtml(localAdmins) + '</strong>' : ''),
            'Last sync check: ' + fmtDate(status.lastReconcileUtc) + (status.lastReconcileError ? ' ' + chip('error', 'bad') + ' ' + escapeHtml(status.lastReconcileError) : ''),
            'Last admin events poll: ' + fmtDate(status.lastAdminEventsPollUtc) + (status.lastAdminEventsError ? ' ' + chip('error', 'bad') + ' ' + escapeHtml(status.lastAdminEventsError) : ''),
            'Last webhook: ' + fmtDate(status.lastWebhookUtc),
            status.pendingSeerrCleanups ? 'Seerr cleanups waiting for retry: <strong>' + escapeHtml(status.pendingSeerrCleanups) + '</strong>' : '',
            'Pinned issuer: ' + escapeHtml(status.pinnedIssuer || '—') + (status.pinnedIssuer ? ' <button type="button" class="ks-link-btn" id="ksRepin">Re-pin…</button>' : ''),
            'Outbound backend: ' + escapeHtml(status.outboundMode)
        ].filter(Boolean).map(function (l) { return '<div>' + l + '</div>'; }).join('');
    }

    function providerChip(u) {
        return u.provider === 'Keycloak' ? chip('Keycloak', 'ok') : u.provider === 'Local' ? chip('Local', 'neutral') : chip(u.provider, 'warn');
    }

    function statusChip(u) {
        switch (u.status) {
            case 'Active': return chip('Active', 'ok');
            case 'Disabled by Plugin': return chip('Disabled by Plugin', 'warn');
            case 'Locked by Jellyfin': return chip('Locked by Jellyfin', 'bad');
            default: return chip(u.status, 'neutral');
        }
    }

    function eligibilityChip(u) {
        if (!u.link) {
            return '<span class="ks-muted">—</span>';
        }

        const blockers = (u.link.eligibilityBlockers || []).join('; ');
        const cls = u.eligibility === 'Media-only' ? 'ok' : u.eligibility === 'Protected' ? 'bad' : 'neutral';
        const tip = blockers || (u.isAdministrator ? 'Administrators are always protected from outbound Keycloak writes.' : (u.eligibility === 'Media-only' ? 'Eligible for opt-in password sync and Keycloak delete.' : 'Not yet audited; click Sync to check.'));
        return '<span title="' + escapeHtml(tip) + '">' + chip(u.eligibility, cls) + '</span>';
    }

    function seerrCell(u) {
        if (!u.link) {
            return '<span class="ks-muted">—</span>';
        }

        if (u.isAdministrator) {
            return '<span class="ks-muted" title="Jellyfin administrators are never changed automatically in Seerr.">admin</span>';
        }

        if (u.link.seerrUserId) {
            return chip('#' + u.link.seerrUserId, u.link.seerrRevokedByPlugin ? 'warn' : 'ok');
        }

        return u.link.hasSeerrRole ? chip('pending', 'warn') : '<span class="ks-muted">no role</span>';
    }

    function toggle(u, flag, label) {
        if (!u.link) {
            return '<span class="ks-muted">—</span>';
        }

        if (u.isAdministrator) {
            return '<span class="ks-muted" title="Blocked for administrators (manage administrator passwords and accounts directly in Keycloak).">—</span>';
        }

        // Protected or not-yet-audited accounts can only have a switch turned OFF; the server re-checks
        // the media-only audit before turning one on.
        const on = !!u.link[flag.charAt(0).toLowerCase() + flag.slice(1)];
        const eligible = u.eligibility === 'Media-only';
        const locked = !eligible && !on;
        const title = locked
            ? ' title="Only media-only accounts can turn this on (' + escapeHtml(u.eligibility) + ')."'
            : ' title="' + (flag === 'AllowPasswordSyncToKeycloak' ? 'Push password changes made inside Jellyfin to Keycloak.' : 'Also delete this user in Keycloak if deleted in Jellyfin.') + '"';
        return '<label class="ks-small"' + title + '><input type="checkbox" class="ks-flag" data-flag="' + flag + '"' + (on ? ' checked' : '') + (locked ? ' disabled' : '') + ' /> ' + label + '</label>';
    }

    function renderUsers() {
        $('#ksUserRows').innerHTML = state.users.map(function (u) {
            const link = u.link;
            const actions = [];
            if (!link) {
                if (u.isAdministrator && u.canLinkToKeycloak === false) {
                    actions.push('<span class="ks-muted ks-small" title="' + escapeHtml(u.cannotLinkReason || 'At least one enabled administrator must stay on local sign-in.') + '">break-glass admin <span class="ks-help" tabindex="0" title="' + escapeHtml(u.cannotLinkReason || 'At least one enabled administrator must stay on local sign-in.') + '">?</span></span>');
                } else {
                    const tip = u.isAdministrator
                        ? 'Link this administrator to Keycloak for sign-in. Auto-disable, auto-delete, and outbound Keycloak writes stay blocked; another local admin remains break-glass.'
                        : 'Link this Jellyfin user to an existing Keycloak account (switches them from their local Jellyfin password to their Keycloak password).';
                    actions.push('<button type="button" class="ks-link-btn" data-act="link" title="' + escapeHtml(tip) + '">Link…</button>');
                }
            } else {
                if (u.provider === 'Keycloak') {
                    actions.push('<button type="button" class="ks-link-btn" data-act="to-local" title="Switch back to a local Jellyfin password while keeping the link record.">Use local…</button>');
                } else if (u.isAdministrator && u.canLinkToKeycloak === false) {
                    actions.push('<span class="ks-muted ks-small" title="' + escapeHtml(u.cannotLinkReason || '') + '">break-glass</span>');
                } else {
                    actions.push('<button type="button" class="ks-link-btn" data-act="to-keycloak" title="Switch sign-in back to Keycloak using the existing link.">Use Keycloak</button>');
                }

                actions.push('<button type="button" class="ks-link-btn" data-act="sync" title="Check this user against Keycloak right now (roles, enabled state, eligibility).">Sync</button>');
                actions.push('<button type="button" class="ks-link-btn danger" data-act="unlink" title="Remove the Keycloak link and switch back to a local Jellyfin password.">Unlink…</button>');
            }

            return '<tr data-id="' + escapeHtml(u.jellyfinUserId) + '">'
                + '<td><strong>' + escapeHtml(u.username) + '</strong>' + (u.isAdministrator ? ' ' + chip('admin', 'neutral') : '') + '</td>'
                + '<td>' + providerChip(u) + '</td>'
                + '<td>' + statusChip(u) + (link && link.disabledReason && u.status !== 'Active' ? '<div class="ks-small ks-muted">' + escapeHtml(link.disabledReason) + '</div>' : '')
                + (link && link.pendingDeleteAfterUtc ? '<div class="ks-small">' + chip('delete after ' + new Date(link.pendingDeleteAfterUtc).toLocaleDateString(), 'bad') + '</div>' : '') + '</td>'
                + '<td>' + (link ? escapeHtml(link.keycloakUsername) + (link.keycloakEnabled === false ? ' ' + chip('disabled in KC', 'warn') : '') + (link.hasJellyfinRole === false ? ' ' + chip('no role', 'warn') : '') : '<span class="ks-muted">not linked</span>') + '</td>'
                + '<td>' + eligibilityChip(u) + '</td>'
                + '<td>' + seerrCell(u) + '</td>'
                + '<td>' + toggle(u, 'AllowPasswordSyncToKeycloak', 'push') + '</td>'
                + '<td>' + toggle(u, 'AllowKeycloakDelete', 'allow') + '</td>'
                + '<td class="ks-nowrap">' + actions.join(' ') + '</td>'
                + '</tr>';
        }).join('') || '<tr><td colspan="9" class="ks-muted">No users.</td></tr>';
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

        await refreshUsersTab();
    }

    $('#ksUserRows').addEventListener('change', function (e) {
        if (!e.target.classList.contains('ks-flag')) {
            return;
        }

        const id = e.target.closest('tr').getAttribute('data-id');
        const body = {};
        body[e.target.getAttribute('data-flag')] = e.target.checked;
        busy(null, async function () {
            await api('POST', 'KeycloakSync/Users/' + id + '/Flags', body);
            toast('Saved.');
        }).then(refreshUsersTab);
    });

    $('#ksUserRows').addEventListener('click', async function (e) {
        const button = e.target.closest('[data-act]');
        if (!button) {
            return;
        }

        const id = button.closest('tr').getAttribute('data-id');
        const user = findUser(id);
        const act = button.getAttribute('data-act');
        if (act === 'link') {
            openLinkModal(user);
        } else if (act === 'sync') {
            busy(button, async function () {
                const r = await api('POST', 'KeycloakSync/Users/' + id + '/Sync');
                toast((r.shadow ? '[shadow] ' : '') + ((r.planned || []).length ? r.planned.map(function (a) { return actionKind(a.kind); }).join(', ') : 'No changes.') + ((r.errors || []).length ? ' Errors: ' + r.errors.join('; ') : ''), (r.errors || []).length > 0);
                await refreshUsersTab();
            });
        } else if (act === 'to-keycloak') {
            busy(button, async function () {
                await showResult(await api('POST', 'KeycloakSync/Users/' + id + '/Provider', { ToKeycloak: true }));
            });
        } else if (act === 'to-local' || act === 'unlink') {
            const unlink = act === 'unlink';
            openModal(
                unlink ? 'Unlink ' + user.username + '?' : 'Switch ' + user.username + ' to local sign-in?',
                '<p>The user gets a new random local password; set one in Dashboard › Users afterwards.' + (unlink ? ' The Keycloak link is removed.' : ' The link is kept.') + '</p>',
                unlink ? 'Unlink' : 'Switch',
                function () {
                    busy(null, async function () {
                        await showResult(unlink
                            ? await api('POST', 'KeycloakSync/Users/' + id + '/Unlink')
                            : await api('POST', 'KeycloakSync/Users/' + id + '/Provider', { ToKeycloak: false }));
                    });
                    return true;
                },
                true);
        }
    });

    function openLinkModal(user) {
        const adminNote = user.isAdministrator
            ? '<div class="ks-banner info ks-small" style="margin-top:.75rem;"><strong>Administrator note:</strong> this account will sign in with Keycloak while automatic disable/delete and outbound Keycloak writes stay permanently blocked. Another enabled local administrator stays on local sign-in as a break-glass fallback.</div>'
            : '';
        openModal(
            'Link ' + user.username + ' to a Keycloak account',
            '<div class="ks-actions"><input type="search" class="ks-text-input" id="ksLinkSearch" placeholder="Search Keycloak users (exact username or email)" value="' + escapeHtml(user.username) + '" style="flex:1;" />'
            + '<button type="button" class="ks-link-btn" id="ksLinkSearchBtn">Search</button></div>'
            + '<div id="ksLinkResults" style="margin-top:.75rem;"></div>'
            + '<p class="ks-small ks-muted">Linking switches <strong>' + escapeHtml(user.username) + '</strong> from their local Jellyfin password to their <strong>Keycloak password</strong> on every client. Watch history, favorites, and paired devices stay intact; the old local password stops working.</p>'
            + adminNote,
            'Link',
            async function () {
                const picked = $('#ksModalBody').querySelector('input[name="ksLinkPick"]:checked');
                if (!picked) {
                    toast('Pick a Keycloak account.', true);
                    return false;
                }

                await busy(null, async function () {
                    await showResult(await api('POST', 'KeycloakSync/Users/' + user.jellyfinUserId + '/Link', { Keycloak: picked.value, KeycloakSub: picked.value }));
                });
                return true;
            });

        async function search() {
            const host = $('#ksLinkResults');
            host.innerHTML = '<p class="ks-muted">Searching…</p>';
            try {
                const r = await api('GET', 'KeycloakSync/Keycloak/Users?search=' + encodeURIComponent($('#ksLinkSearch').value.trim()));
                if (!Array.isArray(r)) {
                    host.innerHTML = '<div class="ks-banner crit">' + escapeHtml(r && r.error) + '</div>';
                    return;
                }

                host.innerHTML = r.length ? r.map(function (k) {
                    const blocked = k.serviceAccount || !!k.linkedTo;
                    return '<label style="display:block;padding:.25rem 0;' + (blocked ? 'opacity:.5;' : '') + '"><input type="radio" name="ksLinkPick" value="' + escapeHtml(k.id) + '"' + (blocked ? ' disabled' : '') + ' /> '
                        + '<strong>' + escapeHtml(k.username) + '</strong> ' + escapeHtml(k.email || '')
                        + (k.enabled ? '' : ' ' + chip('disabled', 'warn'))
                        + (k.federated ? ' ' + chip('federated', 'warn') : '')
                        + (k.serviceAccount ? ' ' + chip('service account', 'bad') : '')
                        + (k.linkedTo ? ' ' + chip('already linked', 'neutral') : '') + '</label>';
                }).join('') : '<p class="ks-muted">No match.</p>';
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

    $('#ksCreateMedia').addEventListener('click', function () {
        openModal(
            'Create a media user',
            '<p class="ks-small ks-muted">Creates the account in Keycloak (managed group, Jellyfin role) and in Jellyfin, then links them. Needs an outbound backend.</p>'
            + '<p><input type="text" class="ks-text-input" id="ksCmUser" placeholder="Username" autocomplete="off" /></p>'
            + '<p><input type="email" class="ks-text-input" id="ksCmEmail" placeholder="Email" autocomplete="off" /></p>'
            + '<p style="display:flex;gap:.5rem;"><input type="text" class="ks-text-input" id="ksCmFirst" placeholder="First name" /><input type="text" class="ks-text-input" id="ksCmLast" placeholder="Last name" /></p>'
            + '<p class="ks-small ks-muted">Email, first name and last name are optional unless your Keycloak realm requires a complete profile for sign-in (default in Keycloak 26).</p>'
            + '<p style="display:flex;gap:.5rem;align-items:center;"><input type="text" class="ks-text-input" id="ksCmPassword" placeholder="Initial password" autocomplete="off" /><button type="button" class="ks-link-btn" id="ksCmGen">Generate</button></p>'
            + '<label style="display:block;"><input type="checkbox" id="ksCmSeerr" /> Grant Seerr access</label>'
            + '<label style="display:block;"><input type="checkbox" id="ksCmPwSync" /> Allow password changes from Jellyfin to reach Keycloak</label>',
            'Create',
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
                await refreshUsersTab();
                return true;
            });
        $('#ksCmGen').addEventListener('click', function () { $('#ksCmPassword').value = randomPassword(); });
    });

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
            $('#ksMatchesHost').querySelectorAll('.ks-match-pick:not(:disabled)').forEach(function (cb) {
                const match = (state.matches || []).find(function (m) { return m.jellyfinUserId === cb.value; });
                cb.checked = !!(match && match.readyToSignIn);
            });
        } else if (btn.id === 'ksDismissMatches') {
            $('#ksMatchesHost').innerHTML = '';
        } else if (btn.id === 'ksLinkSelected') {
            const pickedIds = Array.prototype.slice.call($('#ksMatchesHost').querySelectorAll('.ks-match-pick:checked')).map(function (cb) { return cb.value; });
            const selected = (state.matches || []).filter(function (m) { return pickedIds.indexOf(m.jellyfinUserId) >= 0; });
            confirmAndLinkMatches(selected);
        }
    });

    $('#ksRefreshUsers').addEventListener('click', function (e) {
        busy(e.currentTarget, function () { return refreshUsersTab(false); });
    });

    // Delegated handlers for buttons rendered inside the banners.
    view.querySelector('[data-panel="users"]').addEventListener('click', async function (e) {
        const target = e.target.closest('button');
        if (!target) {
            return;
        }

        if (target.id === 'ksEnforce') {
            const phrase = await confirmTyped('Switch to enforce mode?', 'The planned actions above will run, and future changes in Keycloak apply to Jellyfin automatically (subject to the circuit breaker).', 'ENFORCE', 'Enforce');
            if (phrase) {
                busy(target, async function () {
                    const r = await api('POST', 'KeycloakSync/Enforce', { Confirm: phrase });
                    toast('Enforce mode on. ' + (r && r.applied ? r.applied.length + ' action(s) applied.' : ''));
                    await loadConfig();
                    await refreshUsersTab();
                });
            }
        } else if (target.id === 'ksBackToShadow') {
            busy(target, async function () {
                await api('POST', 'KeycloakSync/ShadowMode');
                toast('Preview (shadow) mode on.');
                await loadConfig();
                await refreshUsersTab(false);
            });
        } else if (target.id === 'ksApproveBreaker') {
            const planHash = state.haltedPlanHash;
            if (!planHash) {
                toast('No halted plan to approve.', true);
                return;
            }

            const phrase = await confirmTyped('Approve the halted plan ' + planHash + '?', 'Each halted user is re-read from Keycloak and re-planned; only actions still planned at the same link revision run, once. The breaker stays armed for later cycles.', 'APPROVE', 'Approve');
            if (phrase) {
                busy(target, async function () {
                    const r = await api('POST', 'KeycloakSync/CircuitBreaker/Approve', { Confirm: phrase, PlanHash: planHash });
                    const errors = (r && r.errors) || [];
                    toast(errors.length ? errors.join(' ') : 'Approved: ' + ((r && r.applied) || []).length + ' action(s) applied.', errors.length > 0);
                    await refreshUsersTab();
                });
            }
        } else if (target.id === 'ksRepin') {
            const phrase = await confirmTyped('Re-pin the issuer?', 'Only after a deliberate move of the Keycloak URL or realm, or to reset an unreadable sync-state.json. The next cycle pins whatever issuer Keycloak reports; every “not found” observation, deletion deadline and the circuit breaker are cleared.', 'APPROVE', 'Re-pin');
            if (phrase) {
                busy(target, async function () {
                    const r = await api('POST', 'KeycloakSync/Issuer/Repin', { Confirm: phrase });
                    toast((r && r.message) || 'Issuer cleared; it is pinned again on the next cycle.');
                    await refreshUsersTab();
                });
            }
        } else if (target.classList.contains('ks-dismiss')) {
            busy(target, async function () {
                await api('POST', 'KeycloakSync/Alerts/' + encodeURIComponent(target.getAttribute('data-id')) + '/Dismiss');
                await refreshUsersTab();
            });
        }
    });

    $('#ksRevertAll').addEventListener('click', async function (e) {
        const button = e.currentTarget;
        const phrase = await confirmTyped(
            'Revert every user to local sign-in?',
            'Every user on Keycloak sign-in moves back to Jellyfin’s local provider with a new random password. You must then set passwords in Dashboard › Users.',
            'REVERT ALL',
            'Revert all');
        if (!phrase) {
            return;
        }

        busy(button, async function () {
            const r = await api('POST', 'KeycloakSync/RevertAll', { Confirm: phrase });
            toast('Reverted ' + (r.reverted || []).length + ' user(s).' + ((r.failed || []).length ? ' Failed: ' + r.failed.join(', ') : ''), (r.failed || []).length > 0);
            await refreshUsersTab();
        });
    });

    // ------------------------------------------------------------------ audit
    async function loadAudit() {
        const filter = $('#ksAuditFilter').value.trim();
        const rows = await api('GET', 'KeycloakSync/Audit?limit=200' + (filter ? '&filter=' + encodeURIComponent(filter) : ''));
        $('#ksAuditRows').innerHTML = (rows || []).map(function (a) {
            const cls = a.severity === 'critical' ? 'bad' : a.severity === 'warning' ? 'warn' : 'neutral';
            return '<tr><td class="ks-nowrap">' + fmtDate(a.timeUtc) + '</td><td>' + chip(a.severity, cls) + (a.shadow ? ' ' + chip('shadow', 'info') : '') + '</td><td class="ks-nowrap">' + escapeHtml(a.event)
                + '</td><td>' + escapeHtml(a.username || '') + '</td><td>' + escapeHtml(a.message) + '</td></tr>';
        }).join('') || '<tr><td colspan="5" class="ks-muted">No entries.</td></tr>';
    }

    let auditTimer = null;
    $('#ksAuditFilter').addEventListener('input', function () {
        clearTimeout(auditTimer);
        auditTimer = setTimeout(function () { loadAudit().catch(function () { /* ignore */ }); }, 350);
    });
    $('#ksAuditRefresh').addEventListener('click', function (e) {
        busy(e.currentTarget, loadAudit);
    });

    // ------------------------------------------------------------------ lifecycle
    view.addEventListener('viewshow', function () {
        busy(null, async function () {
            await loadConfig();
            await loadStatus();
            let tab = 'setup';
            try {
                tab = sessionStorage.getItem('ks-tab') || (state.status && state.status.configured ? 'users' : 'setup');
            } catch (e) {
                // ignore
            }

            selectTab(tab);
        });
    });
}
