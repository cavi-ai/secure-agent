.PHONY: all build test test-go test-guard-workflow-live test-attack-replay test-agent-scenarios test-linux test-hooks test-console test-macos test-menubar-rendering test-setup-session-live install uninstall clean daemon menubar cli collector smoke app dmg release icon lint docs docs-reference docs-check docs-test docs-archive

docs-reference:
	python3 packaging/docs/build.py reference

docs-check:
	python3 packaging/docs/build.py check

docs-test:
	python3 -m unittest discover -s packaging/docs -p 'test_*.py'

docs:
	python3 packaging/docs/build.py build

docs-archive:
	python3 packaging/docs/build.py archive

app:
	VERSION="$(VERSION)" ./packaging/make_app.sh

dmg:
	VERSION="$(VERSION)" ./packaging/make_dmg.sh

# Signed release build: Developer ID Application cert + notarization.
# Usage: make release [VERSION=x.y.z]
# Env: explicit CODESIGN_IDENTITY (Developer ID Application) and
#      NOTARY_PROFILE (keychain profile for notarytool), or DEVELOPER_TEAM
#      (team ID: Developer ID signing through an Xcode export, notarized with
#      the signed-in Xcode account).
release: VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
release:
	RELEASE_BUILD=1 VERSION="$(VERSION)" CODESIGN_IDENTITY="$(CODESIGN_IDENTITY)" NOTARY_PROFILE="$(NOTARY_PROFILE)" DEVELOPER_TEAM="$(DEVELOPER_TEAM)" ./packaging/make_dmg.sh

icon:
	./packaging/make_icon.sh

all: build

build: daemon cli menubar collector

lint:
	@echo "==> go vet ./..."
	go vet ./...
	@echo "==> gofmt check..."
	@test -z "$$(gofmt -l daemon cmd internal)" || { echo "gofmt needed:"; gofmt -l daemon cmd internal; exit 1; }

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

daemon:
	@echo "==> Building secure-agentd daemon..."
	CGO_ENABLED=0 go build -ldflags "-X github.com/cavi-ai/secure-agent/daemon/internal/api.Version=$(VERSION)" -o bin/secure-agentd ./daemon/cmd/secure-agentd

cli:
	@echo "==> Building secure-agent CLI..."
	CGO_ENABLED=0 go build -o bin/secure-agent ./cmd/secure-agent

collector:
	@echo "==> Building secure-agent-collector..."
	CGO_ENABLED=0 go build -o bin/secure-agent-collector ./cmd/secure-agent-collector

menubar:
	@echo "==> Building secure-agent-menubar..."
	bash packaging/swift_macos.sh build --package-path menubar -c release

# Interactive macOS check; requires Screen Recording and Full Disk Access.
test-menubar-rendering:
	python3 packaging/check_menu_bar.py
	bash packaging/test/test_status_item_rendering.sh

# Opt-in: graphical macOS login and authenticated Codex; no installed app changes.
test-setup-session-live:
	python3 packaging/test/setup_session_live.py

# CI runs test-go with test-guard-workflow-live, test-attack-replay and
# test-agent-scenarios, test-linux, test-hooks and test-console as its jobs;
# `make test` runs those, the documentation checks and the macOS-only suites.
test: test-go test-guard-workflow-live test-attack-replay test-agent-scenarios test-linux test-hooks test-console docs-check docs-test test-macos

test-guard-workflow-live:
	python3 packaging/test/guard_workflow_live.py

test-attack-replay:
	python3 packaging/test/attack_replay.py

test-agent-scenarios:
	python3 packaging/test/agent_scenarios.py

test-go:
	@echo "==> gofmt, go vet, go test -race..."
	@test -z "$$(gofmt -l daemon cmd internal)" || { echo "gofmt needed:"; gofmt -l daemon cmd internal; exit 1; }
	go vet ./...
	go test ./... -count=1 -race -shuffle=on -timeout 13m

test-linux:
	@echo "==> CGO-disabled build, darwin vet, go test, go mod tidy..."
	@out="$$(CGO_ENABLED=0 go list -f '{{if .CgoFiles}}{{.ImportPath}} {{.CgoFiles}}{{end}}' ./...)"; test -z "$$out" || { echo "cgo sources forbidden: $$out"; exit 1; }
	CGO_ENABLED=0 go build -trimpath ./...
	CGO_ENABLED=0 go vet ./...
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go vet ./...
	CGO_ENABLED=0 go test ./... -count=1 -shuffle=on -timeout 8m
	go mod tidy -diff

test-hooks:
	@echo "==> Python hook and packaging tests..."
	python3 plugin/hooks/test_secret_guard.py
	python3 plugin/hooks/test_capability_policy.py
	python3 -m unittest discover -s plugin/hooks -p 'test_hook_lifecycle.py'
	python3 plugin/hooks/test_shell_review.py
	python3 -m unittest discover -s packaging/classifier -p 'test_*.py'
	python3 plugin/hooks/test_injection_scan.py
	python3 plugin/hooks/test_activity_log.py
	python3 plugin/hooks/test_cursor_hooks.py
	python3 -m unittest discover -s plugin/hooks -p 'test_grok_build_hooks.py'
	python3 plugin/hooks/test_harness_guard.py
	python3 plugin/hooks/test_hermes_plugin.py
	python3 plugin/hooks/test_marketplace_packages.py
	node --test plugin/hooks/openclaw/test_plugin.mjs
	node --test plugin/hooks/opencode/test_plugin.mjs
	python3 packaging/test/test_menu_bar_tracking.py
	python3 packaging/test/test_e2e_fixture.py
	python3 packaging/test/test_release_packaging.py
	python3 packaging/test/test_model_filter_packaging.py
	python3 packaging/test/test_ci_release.py
	python3 packaging/test/test_release_workflow.py
	python3 packaging/test/test_release_provenance.py
	python3 packaging/test/test_uninstall_hooks.py

test-console:
	@echo "==> Console assets, JS and DOM tests..."
	./packaging/test/check_no_personal_paths.sh
	./packaging/test/check_console_css.sh
	node --test 'packaging/test/console/*.test.mjs'
	python3 -m unittest discover -s packaging/test/console_dom -p 'test_*.py'
	python3 packaging/test/console_dom/run_dom_tests.py

test-live-app:
	@echo "==> Isolated live-daemon + browser audit gate..."
	python3 packaging/test/live_app/run_live_audit.py

test-macos:
	@echo "==> Swift, app bundle, packaging and E2E smoke..."
	bash packaging/swift_macos.sh test --package-path menubar
	bash packaging/test/test_status_item_lifecycle.sh
	./packaging/test/check_bundle_layout.sh
	bash packaging/test/test_devid_export.sh
	bash packaging/test/test_sign_identity.sh
	bash packaging/test/test_swift_macos.sh
	bash packaging/test/test_vcs_stamp.sh
	bash packaging/test/test_install_status.sh
	bash packaging/test/test_replaced_bundle.sh
	./packaging/test/e2e_smoke.sh

smoke:
	./packaging/test/e2e_smoke.sh

install:
	@echo "==> Installing secure-agent..."
	VERSION="$(VERSION)" ./packaging/install.sh

uninstall:
	@echo "==> Uninstalling secure-agent..."
	./packaging/uninstall.sh

clean:
	@echo "==> Cleaning build artifacts..."
	rm -rf bin/
	rm -rf menubar/.build/
	rm -f events.db events.db-journal events.db-wal events.db-shm events.jsonl
