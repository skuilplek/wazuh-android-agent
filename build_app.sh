#!/usr/bin/env bash
# Builds the Wazuh Android agent.
#
# Usage:
#   ./build_app.sh               debug APK
#   ./build_app.sh --release     release APK, tag v<versionName>, GitHub Release
#   ./build_app.sh --create-key  create the release signing key, once
#
# --release signs with the key in RELEASE_KEYSTORE (default ~/.wazuh-agent/release.p12) and asks
# for its password, unless RELEASE_KEYSTORE_PASSWORD is set. For an existing key, RELEASE_KEY_ALIAS
# (default wazuh-agent) and RELEASE_KEY_PASSWORD (default the keystore password) can be set too.
#
# --release uploads the Gradle APK and a second copy named wazuh-agent-release.apk.
# The website links to that stable name:
# https://github.com/skuilplek/wazuh-android-agent/releases/latest/download/wazuh-agent-release.apk

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

GRADLE_FILE="app/build.gradle.kts"
STABLE_NAME="wazuh-agent-release.apk"
export RELEASE_KEY_ALIAS="${RELEASE_KEY_ALIAS:-wazuh-agent}"
export RELEASE_KEYSTORE="${RELEASE_KEYSTORE:-$HOME/.wazuh-agent/release.p12}"

# The build needs JDK 17. Without JAVA_HOME, macOS may pick an older Java, so use Homebrew's JDK 17.
if [[ -z "${JAVA_HOME:-}" ]]; then
  for jdk in /opt/homebrew/opt/openjdk@17 /usr/local/opt/openjdk@17; do
    if [[ -x "$jdk/libexec/openjdk.jdk/Contents/Home/bin/java" ]]; then
      export JAVA_HOME="$jdk/libexec/openjdk.jdk/Contents/Home"
      break
    fi
  done
fi
KEYTOOL="${JAVA_HOME:+$JAVA_HOME/bin/}keytool"

usage() {
  cat <<'EOF'
Usage: ./build_app.sh [--release | --create-key]

  ./build_app.sh               Build the debug APK.
  ./build_app.sh --create-key  Create the release signing key. Run it once and back it up.
  ./build_app.sh --release     Build the release APK, tag v<versionName> on the
                               current commit, and publish a GitHub Release.
EOF
}

create_key() {
  if [[ -e "$RELEASE_KEYSTORE" ]]; then
    echo "${RELEASE_KEYSTORE} already exists. Not replacing it." >&2
    exit 1
  fi
  (umask 077 && mkdir -p "$(dirname "$RELEASE_KEYSTORE")")
  echo "Choose a password for the release key. It is not stored anywhere, so save it in a password manager."
  # keytool asks for the password itself, so it never reaches the command line or shell history.
  (umask 077 && "$KEYTOOL" -genkeypair -keystore "$RELEASE_KEYSTORE" -storetype PKCS12 \
    -alias "$RELEASE_KEY_ALIAS" -keyalg RSA -keysize 4096 -sigalg SHA256withRSA -validity 18250 \
    -dname "CN=Wazuh Android Agent")
  echo
  echo "Created ${RELEASE_KEYSTORE}."
  echo "Back up the file and its password now. Without them installed phones cannot be updated,"
  echo "and Device Owner phones need a factory reset."
}

# Fails before anything is tagged or pushed when the key or password is wrong.
check_key() {
  if [[ ! -f "$RELEASE_KEYSTORE" ]]; then
    echo "No release key at ${RELEASE_KEYSTORE}. Run ./build_app.sh --create-key, or set RELEASE_KEYSTORE." >&2
    exit 1
  fi
  if [[ -z "${RELEASE_KEYSTORE_PASSWORD:-}" ]]; then
    read -r -s -p "Release key password: " RELEASE_KEYSTORE_PASSWORD
    echo
  fi
  export RELEASE_KEYSTORE_PASSWORD
  if ! "$KEYTOOL" -list -keystore "$RELEASE_KEYSTORE" -storepass:env RELEASE_KEYSTORE_PASSWORD \
    -alias "$RELEASE_KEY_ALIAS" >/dev/null 2>&1; then
    echo "Could not open ${RELEASE_KEYSTORE}: wrong password, or no key named ${RELEASE_KEY_ALIAS}." >&2
    exit 1
  fi
  export RELEASE_KEY_PASSWORD="${RELEASE_KEY_PASSWORD:-$RELEASE_KEYSTORE_PASSWORD}"
  # -list does not use the private key. A throwaway certificate request does, so it tests the key password.
  if ! "$KEYTOOL" -certreq -keystore "$RELEASE_KEYSTORE" -storepass:env RELEASE_KEYSTORE_PASSWORD \
    -alias "$RELEASE_KEY_ALIAS" -keypass:env RELEASE_KEY_PASSWORD </dev/null >/dev/null 2>&1; then
    echo "Could not use the key ${RELEASE_KEY_ALIAS}: check RELEASE_KEY_PASSWORD." >&2
    exit 1
  fi
}

read_version() {
  version_name="$(sed -n 's/^[[:space:]]*versionName = "\(.*\)"/\1/p' "$GRADLE_FILE")"
  version_code="$(sed -n 's/^[[:space:]]*versionCode = \(.*\)/\1/p' "$GRADLE_FILE")"
  if [[ -z "$version_name" || -z "$version_code" ]]; then
    echo "Could not read versionName and versionCode from ${GRADLE_FILE}." >&2
    exit 1
  fi
}

if [[ $# -gt 1 ]]; then
  usage >&2
  exit 2
fi

case "${1:-}" in
  "")
    release=0
    ;;
  --release)
    release=1
    ;;
  --create-key)
    create_key
    exit 0
    ;;
  -h|--help)
    usage
    exit 0
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac

read_version

if [[ "$release" -eq 0 ]]; then
  ./gradlew :app:assembleDebug
  echo "Debug APK: app/build/outputs/apk/debug/wazuh-agent-${version_name}-debug.apk"
  exit 0
fi

if ! git symbolic-ref -q HEAD >/dev/null; then
  echo "Detached HEAD. Check out a branch before --release." >&2
  exit 1
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "Working tree is not clean. Commit or stash before --release." >&2
  exit 1
fi

if ! gh auth status >/dev/null 2>&1; then
  echo "gh is not authenticated. Run gh auth login." >&2
  exit 1
fi

tag="v${version_name}"

if git show-ref --verify --quiet "refs/tags/${tag}"; then
  echo "Tag ${tag} already exists. Bump versionName in ${GRADLE_FILE}." >&2
  exit 1
fi

git fetch --tags origin

if git show-ref --verify --quiet "refs/tags/${tag}"; then
  echo "Tag ${tag} already exists on origin. Bump versionName in ${GRADLE_FILE}." >&2
  exit 1
fi

check_key

./gradlew :app:assembleRelease

versioned_apk="app/build/outputs/apk/release/wazuh-agent-${version_name}-release.apk"
if [[ ! -f "$versioned_apk" ]]; then
  echo "Expected release APK at ${versioned_apk}." >&2
  exit 1
fi

stable_apk="app/build/outputs/apk/release/${STABLE_NAME}"
cp "$versioned_apk" "$stable_apk"

echo "Signing certificate checksum for the QR payload:"
"$KEYTOOL" -exportcert -keystore "$RELEASE_KEYSTORE" -storepass:env RELEASE_KEYSTORE_PASSWORD -alias "$RELEASE_KEY_ALIAS" \
  | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '='

echo "Pushing $(git rev-parse --abbrev-ref HEAD) and publishing ${tag}."
git push origin HEAD

gh release create "$tag" \
  "$versioned_apk" \
  "$stable_apk" \
  --target "$(git rev-parse HEAD)" \
  --title "$tag" \
  --notes "App version ${version_name}+${version_code}." \
  --generate-notes
