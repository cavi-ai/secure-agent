#!/bin/bash
# check_bundle_layout.sh — fail unless the built app bundle carries the
# Endpoint Security collector daemon that SMAppService.daemon registers:
# the LaunchDaemon plist lints, its Label is the collector label, it has no
# ProgramArguments, and its BundleProgram resolves to an executable inside
# the bundle. Before that, fail unless packaging/make_app.sh assigns BUNDLE_ID
# exactly once, to the app's one identity. The app's Info.plist registers the
# secure-agent URL scheme that `secure-agent telemetry repair` opens.
#
# Usage: check_bundle_layout.sh [path/to/Secure Agent.app]
# (default: dist/Secure Agent.app, as written by packaging/make_app.sh)
set -eu

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
app="${1:-${repo_root}/dist/Secure Agent.app}"
label="com.cavi-ai.secure-agent-esd"
app_id="com.cavi-ai.secure-agent"
plist="${app}/Contents/Library/LaunchDaemons/${label}.plist"

fail() {
    echo "bundle layout: $*" >&2
    exit 1
}

make_app="${repo_root}/packaging/make_app.sh"
bundle_ids="$(grep -E '^[[:space:]]*BUNDLE_ID=' "$make_app")" || fail "no BUNDLE_ID in ${make_app}"
[ "$bundle_ids" = "BUNDLE_ID=\"${app_id}\"" ] || fail "make_app.sh sets '${bundle_ids}', want BUNDLE_ID=\"${app_id}\""

[ -d "$app" ] || fail "no app bundle at ${app} (build it with packaging/make_app.sh)"
bundle_id="$(plutil -extract CFBundleIdentifier raw -o - "${app}/Contents/Info.plist")" || fail "missing CFBundleIdentifier"
[ "$bundle_id" = "$app_id" ] || fail "CFBundleIdentifier is '${bundle_id}', want '${app_id}'"
url_scheme="$(plutil -extract CFBundleURLTypes.0.CFBundleURLSchemes.0 raw -o - "${app}/Contents/Info.plist")" ||
    fail "Info.plist registers no URL scheme"
[ "$url_scheme" = "secure-agent" ] || fail "URL scheme is '${url_scheme}', want 'secure-agent'"
[ -f "$plist" ] || fail "missing ${plist}"
plutil -lint "$plist" >/dev/null || fail "plutil -lint rejects ${plist}"

got_label="$(plutil -extract Label raw -o - "$plist")" || fail "no Label in ${plist}"
[ "$got_label" = "$label" ] || fail "Label is '${got_label}', want '${label}'"

if plutil -extract ProgramArguments xml1 -o - "$plist" >/dev/null 2>&1; then
    fail "${plist} sets ProgramArguments; the daemon must run from BundleProgram"
fi

program="$(plutil -extract BundleProgram raw -o - "$plist")" || fail "no BundleProgram in ${plist}"
[ -f "${app}/${program}" ] && [ -x "${app}/${program}" ] ||
    fail "BundleProgram ${program} is not an executable file in ${app}"

check_signing_identity() {
    signed_id="$(codesign -d --verbose=2 "$1" 2>&1 | sed -n 's/^Identifier=//p')" || fail "cannot inspect signature for $1"
    [ "$signed_id" = "$2" ] || fail "signing identity '${signed_id}' for $1, want '$2'"
}
check_signing_identity "$app" "$app_id"
check_signing_identity "${app}/${program}" "$label"
check_signing_identity "${app}/Contents/Helpers/secure-agentd" "com.cavi-ai.secure-agent.daemon"
check_signing_identity "${app}/Contents/Helpers/secure-agent" "com.cavi-ai.secure-agent.cli"
# The guard hook runs this helper by its installed path before an image read.
[ -x "${app}/Contents/Helpers/secure-agent-image-text" ] || fail "no executable Contents/Helpers/secure-agent-image-text"
check_signing_identity "${app}/Contents/Helpers/secure-agent-image-text" "${app_id}.image-text"
if [[ "$(plutil -extract ModelFilterIncluded raw -o - "${app}/Contents/Info.plist" 2>/dev/null || true)" == true ]]; then
    filter_id="${app_id}.model-filter"
    filter="${app}/Contents/Library/SystemExtensions/${filter_id}.systemextension"
    filter_plist="${filter}/Contents/Info.plist"
    [[ -x "${filter}/Contents/MacOS/secure-agent-model-filter" ]] || fail "model filter executable is missing"
    plutil -lint "$filter_plist" >/dev/null || fail "model filter Info.plist is invalid"
    [[ "$(plutil -extract CFBundleIdentifier raw -o - "$filter_plist")" == "$filter_id" ]] || fail "model filter bundle identity mismatch"
    provider_class="$(python3 -c 'import plistlib,sys; print(plistlib.load(open(sys.argv[1],"rb"))["NetworkExtension"]["NEProviderClasses"]["com.apple.networkextension.filter-data"])' "$filter_plist")" || fail "model filter provider class is missing"
    [[ "$provider_class" == "ModelFilterProvider.FilterDataProvider" ]] || fail "model filter provider class mismatch"
    check_signing_identity "$filter" "$filter_id"
fi
for hook in secret_guard.py guard_rules.py daemon_client.py capability_policy.py instruction_scanner.py harness_guard.py activity_log.py injection_scan.py guard-rules.json; do
    [ -f "${app}/Contents/Resources/hooks/${hook}" ] || fail "missing Contents/Resources/hooks/${hook}"
done
short_version="$(plutil -extract CFBundleShortVersionString raw -o - "${app}/Contents/Info.plist")" || fail "no CFBundleShortVersionString"
case "$short_version" in v*) fail "CFBundleShortVersionString '${short_version}' carries a tag prefix" ;; esac
build_number="$(plutil -extract CFBundleVersion raw -o - "${app}/Contents/Info.plist")" || fail "no CFBundleVersion"
case "$build_number" in ''|*[!0-9]*) fail "CFBundleVersion '${build_number}' is not a build number" ;; esac

echo "bundle layout: ${label} plist valid, BundleProgram ${program} executable"
