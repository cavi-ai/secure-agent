# Development

[Documentation](README.md) · [Project home](../README.md)

This guide is for building and testing the repository. To run the packaged app, use [Getting started](GETTING_STARTED.md). See [Contributing](../CONTRIBUTING.md) for component standards and pull requests.

## Build and install

Prerequisites: macOS 14+, Go 1.27.4 or newer (as declared in `go.mod`), Python 3.12+, Node.js for console tests, and Xcode with a macOS 27 SDK and a Swift 6 toolchain. App packaging and local Swift builds/tests compile and link against the selected Xcode's macOS SDK through `packaging/swift_macos.sh`; an SDK other than macOS 27 fails the build. Packaging also checks that both executable architectures record a macOS 27 SDK and minimum macOS 14.0.

```bash
git clone https://github.com/cavi-ai/secure-agent.git
cd secure-agent
make build      # Go binaries in bin/; Swift executable in menubar/.build/release/
make app        # build the app bundle required by the bundle layout check
make test       # full Go + Swift + Python + E2E suites
make install    # build "Secure Agent.app", install it to /Applications and launch it (no LaunchAgents)
```

`make install` replaces `/Applications/Secure Agent.app` (the previous copy goes to the Trash) and opens only that copy. The build output in `dist/` is never registered or opened: macOS binds the file-telemetry helper to the copy that registered it, so only the copy in `/Applications` registers, re-registers or repairs it. Any other copy shows "Secure Agent must run from /Applications to manage file telemetry".

`make build` includes the collector and the macOS menu bar. On Linux, use `make daemon cli collector`. Production Go binaries use `CGO_ENABLED=0`; the Go race detector in CI uses cgo for instrumentation.

## Build an app or DMG

```bash
make icon       # one-time icon generation, or after changing artwork
make app        # assemble and sign dist/Secure Agent.app
make dmg        # build the app and package dist/SecureAgent-<version>.dmg
```

For local use, `make install` builds, installs and launches the `/Applications` copy. Building a DMG is a development task; end users can download one without the build toolchain.

Pass `VERSION=vX.Y.Z` to `make app`, `make dmg` or `make install` to set the app and daemon version explicitly. Without it, local builds use the Git description.

### Signing and notarization

For CI distribution, create a draft release for an existing `vX.Y.Z` tag on
`main`. Configure these repository Actions secrets once:

| Secret | Value |
| --- | --- |
| `MACOS_CERTIFICATE_P12_BASE64` | Base64-encoded Developer ID Application certificate and private key (`.p12`) |
| `MACOS_CERTIFICATE_PASSWORD` | Password protecting the `.p12` file |
| `MACOS_CODESIGN_IDENTITY` | Full `Developer ID Application: …` identity |
| `MACOS_NOTARY_KEY_P8_BASE64` | Base64-encoded App Store Connect team API private key (`.p8`) |
| `MACOS_NOTARY_KEY_ID` | API key ID |
| `MACOS_NOTARY_ISSUER_ID` | API issuer ID |

Run **Release validation** from `main` with the draft's tag and its expected
full commit SHA (`git rev-parse HEAD` for the intended release commit). CI
rejects the run if the tag resolves to a different commit. CI checks the
credentials, builds the exact tagged commit, signs and notarizes the app and
DMG in a disposable keychain, and uploads the DMG and checksums to the draft.
The release is published as stable only after source and artifact checks pass.
Missing credentials or a failed gate leave it unpublished. Existing assets are
never overwritten. Leave both inputs blank to run source checks only. The app
bundle must carry the matching source revision and version, including when
validating an attached pre-release DMG. Builds from a dirty tree or an archive
without Git metadata have an empty source revision and cannot pass this gate.
See [GitHub's certificate setup](https://docs.github.com/en/actions/how-tos/deploy/deploy-to-third-party-platforms/sign-xcode-applications)
and [Apple's notarization authentication](https://developer.apple.com/documentation/technotes/tn3147-migrating-to-the-latest-notarization-tool).

`make install`, `make app`, and `make dmg` all resolve `CODESIGN_IDENTITY` the same way (`packaging/lib/sign_identity.sh`): the first "Apple Development" identity in your keychain, else the first "Developer ID Application" identity, else ad-hoc (`-`) as the fallback. Signing with a real identity — Apple Development or Developer ID — is what lets the ES helper's Full Disk Access and Login Items grants survive rebuilds; the first build under a new identity still needs one Login Items approval and one Full Disk Access grant. An ad-hoc build loses both grants on every rebuild.

Override the identity explicitly, e.g. for proper Gatekeeper distribution:

```bash
export CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)"
xcrun notarytool store-credentials secure-agent-notary --apple-id you@example.com --team-id TEAMID
export NOTARY_PROFILE=secure-agent-notary
go install golang.org/x/vuln/cmd/govulncheck@v1.8.0
export PATH="$(go env GOPATH)/bin:$PATH"
make release VERSION=v1.3.0
```

`make release` requires a clean committed tree, a stable version, an explicit
Developer ID Application identity, and a notarization profile. It signs and
notarizes the app and DMG, validates both stapled tickets, and checks Gatekeeper
acceptance before writing checksums. `make dmg` remains available for local
development builds with optional notarization.

With a Developer ID certificate managed by Xcode (no local identity or notary
profile), pass the team ID instead. The app is re-signed through an Xcode
export and notarized with the signed-in Xcode account; its stapled ticket and
Gatekeeper acceptance are checked before packaging it in an unsigned DMG:

```bash
make release VERSION=v1.2.3 DEVELOPER_TEAM=TEAMID
```

Release builds also require `govulncheck` on `PATH` and a successful scan with
the selected Go compiler. A newer compiler can contain vulnerabilities absent
from the version declared in `go.mod`; update or select a patched compiler when
the scan reports standard-library issues.

## Run validation

For documentation, run `make docs-check docs-test docs-archive`. After changing CLI help, embedded defaults or API route metadata, run `make docs-reference` first and include the generated reference diff. CI retains a downloadable docs preview; the release workflow attaches verified docs assets to published stable product releases. See [Documentation artifacts](CONSUMER.md) for previews, release delivery and the host contract.

`make lint` runs Go vet and formatting checks. `make test` runs the Go, guard workflow, replay, agent scenario, Linux, hook, console, documentation, and macOS targets. Build the app bundle with `make app` before running `test-macos`, which covers Swift, bundle layout, packaging, and end-to-end smoke tests. Run the isolated daemon and Chrome browser audit separately with `make test-live-app`.

The [CI workflow](../.github/workflows/ci.yml) runs Go race tests, CGO-disabled Linux builds, Darwin Go vet, Python hooks, console tests, documentation checks, dependency checks, and secret scanning on Ubuntu. Its live-app browser audit runs on `macos-15`. The full macOS packaging and acceptance checks run in [Release validation](../.github/workflows/release-validation.yml) on a published release or manual dispatch.

`make release` refuses a version whose tag is not at `HEAD`. For CI-built releases, follow the draft-release process above. A pre-release with already attached signed artifacts can instead be validated through the published-release trigger. The in-app updater ignores drafts and pre-releases; Release validation promotes the release and publishes its documentation only after every check passes.

The repository includes test suites across Go, Python, Swift, and end-to-end shell smoke testing.

```bash
# 1. Run Go daemon unit & integration tests
go test ./...

# 2. Run Python plugin hook test suites (including Grok Build and legacy Cursor protocol)
python3 plugin/hooks/test_secret_guard.py
python3 plugin/hooks/test_injection_scan.py
python3 plugin/hooks/test_activity_log.py
python3 -m unittest discover -s plugin/hooks -p 'test_grok_build_hooks.py'
python3 plugin/hooks/test_cursor_hooks.py
python3 packaging/test/agent_scenarios.py  # score guard replies and local agent tool schemas against the recorded bar (needs Go)

# 3. Run Swift menu bar package tests
bash packaging/swift_macos.sh test --package-path menubar
bash packaging/test/test_status_item_lifecycle.sh

# 4. Run console JS unit tests + DOM tests + asset lint
node --test 'packaging/test/console/*.test.mjs'
python3 -m unittest discover -s packaging/test/console_dom -p 'test_*.py'
python3 packaging/test/console_dom/run_dom_tests.py
./packaging/test/check_console_css.sh

# 5. Run end-to-end smoke test script
./packaging/test/e2e_smoke.sh

# 6. Check the built app bundle layout (after make app)
./packaging/test/check_bundle_layout.sh
```

The DOM runner uses an installed Chrome or Chromium binary with `--dump-dom`; set `CHROME_BIN` if it is not found automatically. Swift builds and tests require the selected macOS 27 SDK; an older SDK does not satisfy that gate. Bundle layout checks require a built app: run `make app` before `make test` or the standalone bundle check.

On macOS, run the E2E script from Terminal, or grant the app launching it Local Network access in System Settings > Privacy & Security. Its network fixture opens an on-machine TCP connection through a non-loopback interface because the daemon excludes loopback from egress collection. macOS local-network privacy can block that probe when launched by an app without permission, including an editor or agent app; the fixture then fails before the product assertions can run.

The source installer changes `/Applications` and launches the app. Unit tests and builds do not require installing over your running app. Use a temporary config/socket when running a test daemon rather than replacing your personal monitoring state.

### Live workflow checks

`make test-guard-workflow-live` builds a daemon and a tracked tool-caller fixture in disposable directories. It invokes the production Claude guard and activity hooks, checks attributed identity, allow-once and deny results, session/timed permission reuse, rejection of a different file, revocation, timeout, late answers and unavailable-daemon consent fallback. It restarts the daemon against the same database and checks active and ended session identities, retained decisions, revoked permissions and bounded JSON/Markdown reports. The fixture reads its synthetic file only after the hook allows it. This checks the hook/daemon contract; it does not run Claude Code or exercise the native consent dialog. Ordinary Go CI runs this check on Linux.

To check another built, packaged or installed daemon without changing its installation or monitoring state, pass its binary explicitly:

```bash
python3 packaging/test/guard_workflow_live.py --daemon 'dist/Secure Agent.app/Contents/Helpers/secure-agentd'
```

`make test-setup-session-live` separately checks fresh native Setup through a real Codex task to attributed tool evidence in the console and JSON/Markdown CLI exports. It requires macOS, a graphical login and an authenticated Codex CLI. It copies only the CLI credential into a disposable profile and removes that copy afterward. It does not install an app, change system permissions, register hooks or enable routing. Codex trace observation does not establish guard or payload-inspection coverage.

To include concurrent Claude Code activity, use an authenticated Claude CLI:

```bash
python3 packaging/test/setup_session_live.py --with-claude
```

The runner uses the existing `CLAUDE_CONFIG_DIR` or `~/.claude` for authentication; `--claude-config-dir` can select another existing profile. It checks authentication before launching a model. Personal user settings are excluded from the test session, which explicitly loads production hooks installed in a disposable HOME. Only the current session's transcript is exposed to the collector. The extended check requires real allowed and denied Read results, distinct concurrent session identities, rendered console evidence, and CLI exports in JSON and Markdown. The runner does not rewrite authentication, user settings or installed hooks. Claude can retain its normal authentication metadata and the synthetic session record. Native permissions remain in effect, and Codex remains observation-only.

### Local model backend testing (`mlx-agent`, `mlx-lm`, and custom builds)

`mlx-agent` supports multiple underlying local backends such as `mlx-lm`, alongside standalone `mlx_lm.server`, Ollama, LM Studio, llama.cpp, and custom local OpenAI-compatible builds. Auto-discovery probes loopback addresses on standard ports (`11434`, `8080`, `8000`, `8799`, `8081`, `1234`), active known loopback listeners, and configured `advisor.endpoint`, `system_agent.endpoint`, and `local_inference.endpoints` values, preferring compact (`<= 8 GB`) chat models over heavy `27B+` checkpoints by default.

To test against a live `mlx-agent` (including `mlx-lm` or custom local builds):

```sh
# 1. Existing OpenAI-compatible loopback endpoint (mlx-agent, mlx_lm.server, or custom build)
SECURE_AGENT_TEST_ADVISOR_ENDPOINT=http://127.0.0.1:8000 \
SECURE_AGENT_TEST_ADVISOR_MODEL=mlx-community/Qwen3.5-4B-MLX-4bit \
SECURE_AGENT_TEST_CLASSIFIER_ENDPOINT=http://127.0.0.1:8000 \
go test ./daemon/internal/advisor -run '^TestLocalAdvisorToolIntegration$' -count=1 -v

# 2. Managed private worker (inherited Unix socket) with mlx-agent / custom binary
SECURE_AGENT_TEST_MANAGED_MODEL=/absolute/path/to/local/model \
SECURE_AGENT_TEST_MLX_AGENT_BIN=/absolute/path/to/bin/mlx-agent \
go test ./daemon/internal/advisor -run '^TestManagedPrivateLocalModel$' -count=1 -v

# 3. Protected service remediation on launchd (mlx-lm + custom mlx-agent build)
SECURE_AGENT_TEST_MODEL_REMEDIATION=1 \
SECURE_AGENT_TEST_MANAGED_MODEL=/absolute/path/to/local/model \
SECURE_AGENT_TEST_MLX_SERVER=/absolute/path/to/bin/mlx_lm.server \
SECURE_AGENT_TEST_MLX_AGENT_BIN=/absolute/path/to/bin/mlx-agent \
go test ./daemon/internal/modelservice -run '^TestNativeMLXRemediation$' -count=1 -v -timeout 4m
```

### Native local-model browser acceptance

On Apple Silicon macOS, the opt-in test below uses cached MLX weights, an
existing `mlx_lm.server` executable, a compatible mlx-agent and headless Chrome.
It creates a disposable launchd service and browser profile, applies production
hardening, and checks Chrome's network records for server refusals separately
from a rejected CORS preflight. It then verifies authorized native inference
and rollback with the original service stopped.

```sh
SECURE_AGENT_TEST_MODEL_BROWSER=1 \
SECURE_AGENT_TEST_MANAGED_MODEL=/absolute/path/to/local/model \
SECURE_AGENT_TEST_MLX_SERVER=/absolute/path/to/bin/mlx_lm.server \
SECURE_AGENT_TEST_MLX_AGENT_BIN=/absolute/path/to/bin/mlx-agent \
go test ./daemon/internal/modelservice -run '^TestNativeMLXBrowserRemediation$' -count=1 -v -timeout 4m
```

Chrome defaults to `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome`;
set `SECURE_AGENT_TEST_CHROME` for another executable. The test uses a fresh
headless profile with browser security checks enabled. API keys stay in the
native client, and model loading uses offline settings. Normal tests skip this
acceptance unless explicitly enabled; its network-log decoder regression runs
in the macOS suite. See [Local model protection](LOCAL_MODELS.md) for setup,
service scope and recovery behavior.

## Repository layout

```text
secure-agent/
├── cmd/                  # CLI and reference fleet collector
├── internal/             # Packages shared by the CLI and the hook forwarder (durable directory sync)
├── daemon/
│   ├── cmd/              # secure-agentd entry point
│   ├── hookrun/          # Hook-run contract shared by harness adapters and the hook forwarder
│   └── internal/         # Collectors, bus, correlation, store, API, config
│       └── api/web_dist/ # Embedded console assets (canonical source)
├── plugin/
│   ├── hooks/            # Secret guard, injection scanner, activity log
│   └── install.sh       # Development hook symlink helper
├── menubar/
│   ├── Package.swift    # SwiftPM manifest
│   └── Sources/         # AppKit/SwiftUI interface and setup
├── packaging/
│   ├── make_app.sh      # Universal app build and signing
│   ├── make_dmg.sh      # DMG packaging and optional notarization
│   ├── devid_export.sh  # Developer ID signing and notarization through Xcode
│   ├── make_icon.sh     # AppIcon.icns generation
│   ├── install.sh       # Build, install to /Applications, launch
│   ├── uninstall.sh     # Removes the CLI link and hooks
│   └── test/            # Go/live smoke, packaging and console checks
├── docs/                 # User guides and technical references
├── CONTRIBUTING.md
└── SECURITY.md
```

## Development hook symlinks

```bash
./plugin/install.sh
```

This links Python scripts from `plugin/hooks/` into `~/.claude/hooks/` and `~/.config/secure-agent/hooks/grok-build/`. It does **not** register them in Claude's `settings.json` or Grok Build's `~/.grok/hooks/secure-agent.json`; symlinks alone do not activate hook invocation. The packaged app's Setup installs and registers the selected harness's hooks while preserving existing user hooks. Keep the source checkout available while using development symlinks.
