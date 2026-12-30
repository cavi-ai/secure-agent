# secure-agent

## Protect your credentials. Keep your local model yours.

<p align="center">
  <img src="assets/marketing/local-model-access.png" alt="A capybara guards a local computer while an uninvited raccoon arrives with a stack of empty plates" width="1120">
</p>

**Your GPU isn’t an all-you-can-eat buffet.** A website should not get free inference from your machine.

[![CI](https://github.com/cavi-ai/secure-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/cavi-ai/secure-agent/actions/workflows/ci.yml)
[![macOS minimum](https://img.shields.io/badge/macOS%20minimum-14.0%2B-000000?style=flat&logo=apple)](https://apple.com/macos)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

<img src="daemon/internal/api/web_dist/brand-icon.png" alt="Secure Agent app icon" width="72">

Secure Agent helps you control what coding agents can read and send, and who can use your local models. Configure file-access guards, outbound-action checks and secret inspection for supported workflows, then review their activity in one place.

## Get started

1. Download `SecureAgent-<version>.dmg` from the [latest release](https://github.com/cavi-ai/secure-agent/releases/latest).
2. Drag **Secure Agent.app** to **Applications** and launch it. Running the app requires **macOS 14 or later**.
3. Choose your harness in Setup. Register Claude Code, Grok Build, Codex, OpenClaw, Antigravity, Hermes or OpenCode v2 hooks, or continue with the selected harness's observation path.
4. Start an agent session and check its observed coverage. Enable file telemetry, guard prompts, traffic routing and local analysis separately as needed.

Follow [Getting started](docs/GETTING_STARTED.md), then [Your first observed session](docs/FIRST_SESSION.md) to see evidence and export a report. For problems, use [Troubleshooting](docs/TROUBLESHOOTING.md). Building from source requires the macOS 27 SDK. See [Development](docs/DEVELOPMENT.md).

These docs describe the current `main` checkout. The published release may have an earlier setup flow or fewer features; consult its [release notes](https://github.com/cavi-ai/secure-agent/releases).

## Protect what matters

- **Protect credential files.** Set supported file-guard rules to ask or deny when an agent reaches protected paths. [File protection](docs/PROTECTION.md)
- **Control outbound actions.** Review recognized sends after untrusted content. Inspect routed requests for registered secrets and known credential patterns, and choose which matching requests to block. [File and egress protection](docs/PROTECTION.md) · [Firewall limits](docs/FIREWALL_THREAT_MODEL.md)
- **Keep control of local inference.** Use private MLX analysis or review hardening for supported MLX-LM, llama.cpp and Ollama services. [Local model protection](docs/LOCAL_MODELS.md)

Named guard and firewall rules start in monitoring mode. Choose prompt or deny modes for guard checks, and blocking for selected firewall rules.

Secure Agent also offers session monitoring, resource controls, cleanup and fleet views. Its native macOS menu bar app, local web console, Go daemon and harness hooks work together to show activity and decisions.

<p align="center">
  <img src="assets/screenshots/overview-dark.jpg" alt="Secure Agent overview with an access request, monitoring coverage and active sessions" width="1120">
</p>

Screenshots use synthetic demonstration data.

<details>
<summary>Session inspection, protection, setup and menu bar</summary>

<img src="assets/screenshots/access-request-dark.png" alt="Access request with its operation, resource, workspace and matched rule visible before Allow or Deny" width="1120">

<img src="assets/screenshots/workspace-permissions-dark.png" alt="Saved permissions filtered to a workspace with lifetime, status, session inspection and individual revocation" width="1120">

<img src="assets/screenshots/policy-effects-dark.png" alt="Policy lists explaining connection expectations, standing guard decisions and notification effects" width="1120">

<img src="assets/screenshots/native-access-request-dark.png" alt="Native access request with recorded identity, future access choices and Inspect session" width="340">

<img src="assets/screenshots/home-recent-work-dark.png" alt="Home Recent work with active and ended sessions and direct Review results actions" width="1120">

<img src="assets/screenshots/sessions-dark.jpg" alt="Session inspection with current status, access requests and recorded coverage" width="1120">

<img src="assets/screenshots/session-coverage-dark.jpg" alt="Session coverage with guard setup guidance, recorded events and Traffic review actions" width="1120">

<img src="assets/screenshots/session-follow-up-dark.png" alt="Session Results with follow-up for newer evidence, actions to check and linked permissions" width="1120">

<img src="assets/screenshots/session-reading-dark.png" alt="Session Results with the session list hidden for reading and a compact alert banner" width="1120">

<img src="assets/screenshots/protection-dark.jpg" alt="Protection settings with per-rule monitoring and blocking controls" width="1120">

<img src="assets/screenshots/setup-first-session.png" alt="Setup with a sample task, observed session paths and a link to session evidence" width="560">

<img src="assets/screenshots/menubar-dark.png" alt="Menu bar popover with an observed finding, session and console actions" width="340">

</details>

## What you can do

| Goal | Guide |
|---|---|
| Review findings and incidents, tune alerts, inspect session history | [Console and CLI](docs/USAGE.md) |
| Gate sensitive file access, register secrets, inspect routed payloads | [File and egress protection](docs/PROTECTION.md) |
| Sandbox agent runs and pin stdio MCP tool catalogs | [Session sandbox and MCP Shield](docs/PROTECTION.md#session-sandbox-and-mcp-shield) |
| Compare session changes with signed CI results | [Project integrity](docs/PROJECT_INTEGRITY.md) |
| Inspect session memory/CPU and configure resource budgets | [Resources](docs/USAGE.md#manage-session-resources) |
| Find worktrees, review cleanup and track reclaimed disk space | [Worktrees and cleanup](docs/USAGE.md#manage-worktrees-and-disk-space) |
| Run private MLX analysis or harden existing local model servers | [Local model protection](docs/LOCAL_MODELS.md) |
| Chat with local Ollama and confirm proposed commands | [Local chat and commands](docs/SYSTEM_AGENT.md) |
| Collect signed events and posture from several nodes | [Fleet](docs/FLEET.md) |

## Understand the coverage

In the menu bar app's **Monitoring** settings, choose **Open Monitoring** to review each running session’s file guard, recorded activity, and traffic inspection evidence. Select a session to inspect its observations, or expand **Other detections** for processes without a linked session. **Review issues** explains monitoring gaps. Unsupported capabilities and quiet sessions are shown separately from failures.

File guarding, system observation and payload inspection are separate capabilities. Claude Code, Grok Build, Codex, OpenClaw, Antigravity, Hermes and OpenCode v2 have supported guard hooks; other harnesses have varying process and transcript coverage. See the [harness coverage table](docs/ARCHITECTURE.md#collectors).

Named guard rules and the firewall default to monitoring. Some hook safety checks always deny credential-printing and guard/harness mutations. Guard prompts, firewall blocking and automatic resource interventions require separate configuration. Unrouted or tunneled traffic is not payload-inspected, and a manual hook check does not prove a live session invokes it. Read the [protection guide and limits](docs/PROTECTION.md) before relying on enforcement.

macOS is the primary platform for the app, Endpoint Security telemetry and DMG distribution. The daemon, CLI and collector also build on Linux with `CGO_ENABLED=0`, using `/proc` for process/network sampling. See [Linux and headless setup](docs/GETTING_STARTED.md#linux-and-headless-nodes).

## Documentation and contributing

The [documentation index](docs/README.md) links every guide and reference, including [Configuration](docs/CONFIGURATION.md), [API](docs/API.md), [Architecture](docs/ARCHITECTURE.md) and the threat models.

For development and pull requests, read [Contributing](CONTRIBUTING.md). Report vulnerabilities through the [security policy](SECURITY.md).

Distributed under the [MIT License](LICENSE).
