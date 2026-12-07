#!/usr/bin/env bash
# Builds keycloak-media-bridge.jar against the Keycloak 26.7.2 libraries with a
# JDK 21 container, runs the framework-free test suite, then packages the jar.
#
#   ./build.sh               compile (javac -Xlint:all -Werror), test, package -> build/keycloak-media-bridge.jar
#   ./build.sh --skip-tests  compile and package only
#
# Needs only Docker. The Keycloak image has no javac, so its /opt/keycloak/lib is
# copied out once (cached in .kc-lib/) and used as the compile classpath.
set -euo pipefail

KC_VERSION="${KC_VERSION:-26.7.2}"
KC_IMAGE="${KC_IMAGE:-quay.io/keycloak/keycloak:${KC_VERSION}}"
JDK_IMAGE="${JDK_IMAGE:-eclipse-temurin:21-jdk}"
JAR_NAME="keycloak-media-bridge.jar"
MAIN_TEST="fr.fraserv.keycloak.mediabridge.TestRunner"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE="${KC_LIB_CACHE:-${HERE}/.kc-lib/${KC_VERSION}}"
RUN_TESTS=1
[[ "${1:-}" == "--skip-tests" ]] && RUN_TESTS=0

if [[ ! -d "${CACHE}/lib" ]]; then
  echo ">> Extracting Keycloak libraries from ${KC_IMAGE}"
  mkdir -p "${CACHE}"
  cid="$(docker create "${KC_IMAGE}")"
  trap 'docker rm -f "${cid}" >/dev/null 2>&1 || true' EXIT
  docker cp "${cid}:/opt/keycloak/lib" "${CACHE}/"
  docker rm -f "${cid}" >/dev/null
  trap - EXIT
fi

echo ">> Compiling with ${JDK_IMAGE}"
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e RUN_TESTS="${RUN_TESTS}" \
  -e JAR_NAME="${JAR_NAME}" \
  -e MAIN_TEST="${MAIN_TEST}" \
  -v "${HERE}:/work" \
  -v "${CACHE}:/kc:ro" \
  -w /work \
  "${JDK_IMAGE}" \
  bash -euo pipefail -c '
    CP="$(find /kc/lib -name "*.jar" | sort | paste -sd: -)"
    rm -rf build
    mkdir -p build/classes build/test-classes

    find src -name "*.java" > /tmp/sources.txt
    javac --release 21 -encoding UTF-8 -Xlint:all,-processing,-serial,-options -Werror \
      -cp "${CP}" -d build/classes @/tmp/sources.txt
    cp -R src/META-INF build/classes/

    if [[ "${RUN_TESTS}" == "1" ]]; then
      find test -name "*.java" > /tmp/tests.txt
      javac --release 21 -encoding UTF-8 -cp "build/classes:${CP}" -d build/test-classes @/tmp/tests.txt
      java -cp "build/test-classes:build/classes:${CP}" "${MAIN_TEST}"
    fi

    jar --create --file "build/${JAR_NAME}" -C build/classes .

    # Keycloak 26 registers the /media-bridge JAX-RS resource only if the jar ships
    # META-INF/beans.xml; refuse to produce a jar without it (or without the SPI files).
    jar --list --file "build/${JAR_NAME}" > /tmp/jar-contents.txt
    for required in \
        META-INF/beans.xml \
        META-INF/services/org.keycloak.services.resource.RealmResourceProviderFactory \
        META-INF/services/org.keycloak.events.EventListenerProviderFactory \
        fr/fraserv/keycloak/mediabridge/MediaBridgeResourceProvider.class; do
      if ! grep -qxF "${required}" /tmp/jar-contents.txt; then
        echo "!! ${JAR_NAME} is missing ${required}" >&2
        exit 1
      fi
    done
    echo ">> Verified META-INF/beans.xml and SPI service files in ${JAR_NAME}"
  '

echo ">> Built ${HERE}/build/${JAR_NAME}"
