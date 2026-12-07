#!/usr/bin/env bash
# Build the Keycloak Sync Jellyfin plugin reproducibly with the .NET 10 SDK inside
# Docker (no local dotnet install needed). Produces:
#
#   dist/KeycloakSync/                      single DLL + meta.json, ready to drop into
#                                           <jellyfin-config>/plugins/KeycloakSync_<version>/
#   dist/keycloak-sync_<version>.zip        the release asset referenced by manifest.json
#   dist/keycloak-sync_<version>.zip.md5    the checksum to paste into manifest.json
#
# Usage:
#   ./build.sh            # Release build + package
#   ./build.sh --test     # run the test project first (fails if it is missing or any test fails)
set -euo pipefail

cd "$(dirname "$0")"

IMAGE="mcr.microsoft.com/dotnet/sdk:10.0"
PROJECT="Jellyfin.Plugin.KeycloakSync/Jellyfin.Plugin.KeycloakSync.csproj"
TEST_PROJECT="Jellyfin.Plugin.KeycloakSync.Tests/Jellyfin.Plugin.KeycloakSync.Tests.csproj"
DLL="Jellyfin.Plugin.KeycloakSync.dll"
BUILD_DIR="dist/build"
OUT="dist/KeycloakSync"
RUN_TESTS=0
case "${1:-}" in
  "") ;;
  --test) RUN_TESTS=1 ;;
  *)
    echo "build.sh: unknown argument '$1' (usage: ./build.sh [--test])" >&2
    exit 2
    ;;
esac

if [ "$RUN_TESTS" = 1 ] && [ ! -f "$TEST_PROJECT" ]; then
  echo "build.sh: --test was given but $TEST_PROJECT does not exist; refusing to report a green build without tests." >&2
  exit 1
fi

VERSION="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$PROJECT" | head -n1)"
if [ -z "$VERSION" ]; then
  echo "build.sh: could not read <Version> from $PROJECT" >&2
  exit 1
fi
ZIP="dist/keycloak-sync_${VERSION}.zip"

if ! command -v docker >/dev/null 2>&1; then
  echo "build.sh: docker is required (or install the .NET 10 SDK and run 'dotnet build $PROJECT -c Release')." >&2
  exit 1
fi

echo "build.sh: building $PROJECT ($VERSION) with $IMAGE ..."
mkdir -p "$HOME/.nuget/packages"
docker run --rm \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  -e DOTNET_NOLOGO=1 \
  -e RUN_TESTS="$RUN_TESTS" \
  -v "$PWD":/src \
  -v "$HOME/.nuget/packages":/root/.nuget/packages \
  -w /src "$IMAGE" sh -lc "
  set -e
  apt-get -qq update >/dev/null 2>&1 && apt-get -qq install -y zip >/dev/null 2>&1 || true
  if [ \"\$RUN_TESTS\" = 1 ]; then
    if [ ! -f '$TEST_PROJECT' ]; then
      echo 'build.sh: test project missing inside the container' >&2
      exit 1
    fi
    dotnet test '$TEST_PROJECT' -c Release
  fi
  rm -rf '/src/$BUILD_DIR'
  dotnet build '$PROJECT' -c Release -o '/src/$BUILD_DIR' -p:Deterministic=true -p:ContinuousIntegrationBuild=true
  rm -rf '/src/$OUT' && mkdir -p '/src/$OUT'
  cp '/src/$BUILD_DIR/$DLL' '/src/$OUT/'
  cp '/src/Jellyfin.Plugin.KeycloakSync/meta.json' '/src/$OUT/'
  rm -f '/src/$ZIP'
  cd '/src/$OUT' && zip -q -X -j '/src/$ZIP' '$DLL' meta.json
  chown -R $(id -u):$(id -g) '/src/dist'
"

if command -v md5sum >/dev/null 2>&1; then
  MD5="$(md5sum "$ZIP" | awk '{print $1}')"
else
  MD5="$(md5 -q "$ZIP")"
fi
echo "$MD5" > "$ZIP.md5"

# The release ZIP must contain exactly one DLL (zero third-party dependencies).
DLL_COUNT="$(find "$OUT" -name '*.dll' | wc -l | tr -d ' ')"
if [ "$DLL_COUNT" != "1" ]; then
  echo "build.sh: expected exactly 1 DLL in $OUT, found $DLL_COUNT" >&2
  exit 1
fi

echo "build.sh: done -> $OUT"
ls -la "$OUT"
echo "build.sh: package -> $ZIP"
echo "build.sh: md5 -> $MD5 (paste into manifest.json \"checksum\")"
