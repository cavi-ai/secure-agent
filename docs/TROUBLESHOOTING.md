# Troubleshooting

[Documentation](README.md) · [Getting started](GETTING_STARTED.md)

Start with **Run Doctor…** in the menu bar or **Run Doctor** on the File Telemetry card. If the CLI is installed, `secure-agent doctor --json` provides the structured checks. A running daemon establishes availability; use the named capability checks to diagnose missing coverage.

## The daemon is unavailable

Launch `/Applications/Secure Agent.app` and retry `secure-agent status`. The normal app owns its child daemon, so quitting the app stops it. On a headless node, check `secure-agent service status` instead. Run either the app or the optional service against a store, not both. For source builds, see [Development](DEVELOPMENT.md).

## The menu bar icon is missing

Open Secure Agent from the Dock to reach Settings. Allow it under **System Settings → Menu Bar**. On macOS Tahoe, Control Center can associate the status item with its launcher; the launcher's Menu Bar permission may also need enabling. The detailed [setup troubleshooting](GETTING_STARTED.md#troubleshooting) explains this behavior. Reinstalling is not a substitute for the permission.

## Switch from a development build to stable

An update error saying the download is "not signed like this app" or has a "different signing identity" means the release does not satisfy the installed app's signing requirement. A local build signed with Apple Development or ad hoc can reject a Developer ID release, even for the same team. The updater leaves the installed app unchanged.

To switch to stable:

1. Download the DMG from the [latest release](https://git.cavi-ai.xyz/cavi-ai/secure-agent/releases/latest).
2. Quit Secure Agent, open the DMG, and replace `/Applications/Secure Agent.app` with its copy.
3. Launch the installed app. Run Doctor under **Settings → Telemetry** and follow any Login Items & Extensions or Full Disk Access guidance; changing signing identities can require new approval.

Preferences and monitoring data are stored separately from the app bundle. Future stable updates still require a matching signing identity. If a stable installation reports this error, report its version and the target release rather than bypassing signature checks. An invalid signature or checksum is a separate failure: do not install that download.

## File Telemetry is not green

Run Doctor from **Settings → Telemetry**. Follow its named fixes for registration, **Login Items & Extensions** and **Full Disk Access**, then refresh. Use the installed `/Applications` copy, because helper registration belongs to that copy. `secure-agent telemetry repair` requests re-registration through the running menu bar app and fails unless the helper runs within 60 seconds. See [Enable file telemetry](GETTING_STARTED.md#enable-file-telemetry).

## A hook check passes but the session has no coverage

Start the selected harness and run the small task in [Your first observed session](FIRST_SESSION.md). Refresh the live session's observed coverage. Confirm the harness supports the capability in the [collector table](ARCHITECTURE.md#collectors). For a failed installed-hook check, verify Python 3.12+ is available, reinstall the selected hooks through Setup and rerun the check. Development symlinks alone do not register hooks.

## The console cannot read telemetry

Use **Open console** from the menu bar so it receives the console credential. Confirm the proxy listener is enabled. Opening the static dashboard without its credential can show assets while API requests fail. The proxy token and console token serve different purposes; see [Console access](API.md#console-access-on-the-proxy-port). Keep credentials out of reports and logs.

## Claude Code cannot connect after routing is enabled

Start Secure Agent before launching the routed harness. If you want to stop routing, turn it off in **Settings → Secure Agent → Traffic**, then retry. Inspection requires the configured route and CA trust; tunnel mode does not decrypt payloads. See [Proxy routing](CONFIGURATION.md#routing-modes).

## A report or source shows stale data

Retry the named failed source. Secure Agent retains last-known data after some read failures and marks it stale; that data is not a fresh result. Session-list query failures can return HTTP 503 rather than an empty list. Compare the refreshed evidence and its timestamp before relying on it. See [Coverage states](CONCEPTS.md#interpret-coverage-states) and [API](API.md).

## Local analysis is unavailable

Check the configured loopback model server and model, then the Agent page's retry state. Detection and enforcement continue independently of the advisor. See [Local chat](SYSTEM_AGENT.md) and the [advisor configuration](CONFIGURATION.md#advisor-map).

## Expected connections are unavailable

Retry the failed Egress source before relying on its last-known list. Episode and expectation reads return HTTP 503 when storage is unavailable or a saved rule's identity is inconsistent. This does not establish that there are no connections or no saved expectations.

For a rejected expectation, refresh the episode and check its observed identity. Exact-destination rules reject loopback destinations and invalid transports; activity-scope rules need a complete executable, harness and workspace. The API accepts only an observed episode ID and the rule kind. A missing episode or an already-revoked rule returns 404. Do not edit the database to bypass validation; persistent failures belong in a reproducible issue with the version and failing endpoint, using redacted details. See [Review recurring connections](PROTECTION.md#review-recurring-connections).

## A fleet read request returns 401

Send the collector's configured read token as a bearer credential. Enrollment secrets sign node events; they are not collector read tokens. Keep a remote collector behind TLS, and configure read authentication before exposing it beyond loopback. See [Fleet](FLEET.md).

## Report a reproducible issue

Include the installed version or source commit, macOS/Linux version, harness, failing Doctor check and the smallest reproduction. Remove credentials, private paths and sensitive payloads from reports. Use the [security policy](../SECURITY.md) for vulnerability reports.
