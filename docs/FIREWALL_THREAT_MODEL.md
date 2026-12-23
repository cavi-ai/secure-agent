# Egress Secret-Leak Firewall — Threat Model

[Documentation](README.md) · [Project home](../README.md)

This document states plainly what the firewall defends against, what it does not,
and the trust assumptions it makes. An honest boundary is part of the security
guarantee: a tool that overstates its coverage is worse than one that names its
blind spots.

## What it defends against (in scope)

Accidental exfiltration of the user's real secrets in agent-originated egress —
a known secret or a well-typed credential leaving in a request header, body, or
query to a destination where it does not belong. This is the class of mistake
that forces repeated key rotation.

Concretely, the firewall inspects agent HTTPS traffic that transits its local
proxy and flags (monitor mode) or blocks (a promoted rule) when it sees:

- a **registered secret** (matched by salted-HMAC fingerprint, even through
  base64 in any alphabet or padding, url, gzip, JSON, hex and decimal or `0x`
  byte-list encodings) leaving to any non-vendor destination;
- a **typed credential** (Anthropic, OpenAI, GitHub, AWS, Google, Stripe, Slack,
  JWT, bearer token, private key) going to a non-vendor host, or appearing in a
  request body / query / non-auth header rather than the expected auth header.

A credential in the expected auth header to its own vendor host is treated as
legitimate, not a leak. That distinction is what makes blocking safe.

### Transcript scanning

The daemon runs the fingerprint and typed-pattern layers over every line it
tails from harness transcripts (Claude Code, Codex, Grok Build, Antigravity) and
the hook activity log. The entropy layer is not used here: transcripts are
dense with ids and encoded blobs.

- A hit yields a `transcript-hit` event and a `secret-in-transcript` flag that
  carry the rule or fingerprint id, the transcript path, and the session id —
  never the matched text. Repeats of the same path, layer, rule and priority
  collapse: one event per 10 minutes, one flag per 15 minutes. A later stronger
  match remains actionable.
- Severity: a registered secret (fingerprint layer) is 3; a typed pattern is 2.
- A typed-pattern flag carries a `test-value` evidence item: the value-free
  reasons its value looks like a test, dummy or sentinel value (a published
  sample, a placeholder word, a test-mode prefix, a low-entropy value, a value
  that decodes to a placeholder credential, a sample JWT; or only context: a
  test or example file in the same record, test code or dummy wording within
  240 bytes). A line where any match has no reason yields none. The local
  advisor and the local agent's review weigh it. Low entropy or a test-mode
  prefix does not confirm a dummy value. A typed match with low entropy and
  explicit test context stays in history at review/MEDIUM priority; low
  entropy alone, context alone and incomplete evidence retain High priority.
  Registered secrets remain Critical. A current assessment can lower an older
  single High report's displayed priority without rewriting its saved report;
  aggregate, Critical and rotation evidence retain their priority.
- Limit: only files the daemon tails are scanned. Lines appended to a tracked
  transcript while the daemon is stopped are scanned on the next start (tail
  offsets persist); a transcript first created while it is stopped is picked
  up from its end, so its existing content is not scanned.

### Local inference gateways

Configured inference gateways reuse the firewall's current registry, patterns,
rule modes and encrypted request buffer before forwarding any request bytes.
Monitor-mode matches still forward; block-mode matches refuse. Gateway
credentials are stripped before inspection. The gateway limits wire uploads to
16 MiB and refuses capture, replay-storage and decoding failures, unsupported
content encodings, and gzip expansion beyond 64 MiB. This differs from the
routing proxy's fail-open behavior below. Both share the scanner's window,
overlap and decoding limits. No prompts or responses enter the activity records.
Direct access to the raw backend remains outside this protection. See
[local model gateways](LOCAL_MODELS.md#track-requests-through-an-ollama-gateway).

### Credential brokering and MCP Shield

The [credential broker](CONFIGURATION.md#brokered_secrets-list) substitutes registered placeholders in headers only for inspected requests to matching, verified HTTPS hosts. A registered placeholder detected in an inspected request to a disallowed host is blocked with `403`. Broker startup requires valid entries and readable owner-only secret files.

For stdio MCP servers wrapped with `secure-agent mcp-proxy`, `tools/list` catalogs are SHA-256 TOFU-pinned by default. Pinning rejects unapproved additions and changes to tool definitions and permits removals. The wrapper scans each server's tool descriptions and schema text for known injection patterns.

## What it does NOT defend against (out of scope)

- **A determined malicious agent.** An agent that actively wants to exfiltrate
  can encrypt or steganograph a payload, or route egress around the proxy. The
  firewall raises the cost and catches accidents and low-effort exfil; it does
  not claim to stop a motivated adversary.
- **TLS-pinned traffic.** A client that pins its certificate cannot be
  intercepted by the local MITM proxy. The firewall fails **open** (never blocks
  what it cannot inspect) and records the connection as uninspected, rather than
  breaking the agent.
- **Non-proxied egress.** An agent that ignores the proxy environment connects
  directly. Such connections are counted in the `uninspected_egress` status
  metric so the blind spot is visible, not silent.
- **Bounded request inspection.** Before forwarding, the proxy captures up to
  64 MiB of request data and scans 1 MiB windows with up to 64 KiB of overlap
  at token boundaries. URL, JSON, base64, hex and byte-list views expose encoded fingerprints
  and typed patterns. Gzip request bodies are scanned after decompression,
  with a separate 64 MiB expansion budget. Larger requests retain their full
  original bytes for forwarding, with a `proxy-inspection-incomplete:body-limit`
  warning for the uninspected suffix. Multi-window scans raise
  `proxy-inspection-incomplete:body-window`: tokens larger than a window and
  custom patterns spanning more than the overlap can be missed. Anchored custom
  patterns are skipped in partial windows to avoid fabricated boundary matches.
  Body read, replay-storage and decoding failures raise `body-read`,
  `body-buffer` and `body-decode` warnings under the same prefix. Unsupported
  content encodings also raise `body-decode`. These warnings do not assert a
  leak or block by themselves; uncovered secrets may pass under the fail-open
  policy. Response injection inspection remains limited to the first 1 MiB of
  the body. Every response header value is scanned too; a header the
  detector matches is reported and removed before the response reaches the
  agent. A header addressed to agents (`X-AI`, `X-LLM`) whose text the keyword
  detector does not recognize passes through.
- **Filesystem / directory access.** Guarding what an agent reads or writes on
  disk is handled separately by the harness hooks, not by this firewall.
- **Secrets the user never registered and that match no pattern.** Fingerprints
  cover registered secrets; typed patterns cover known shapes; entropy is a
  low-confidence backstop. A novel, unregistered, pattern-less secret can slip.
  Canary files (`secure-agent canary plant`) are registered secrets nothing
  legitimate uses, so any match is a leak.
- **Encodings beyond one level.** Decoding is one level deep: base64 of hex, a
  byte list split across requests, or an encryption the agent applies is not
  undone.

## Trust assumptions

- The daemon and its CA private key are trusted and run as the user. The CA key
  is written `0600` and is local to the install; uninstalling removes it.
- Routing is **opt-in and scoped to the shell** the user configures. The
  firewall never installs a CA into the system trust store and never edits a
  shell rc; it writes a snippet the user chooses to source.
- The HMAC salt is per-install and never exported, so fingerprints are not
  portable across machines and cannot act as a shared secret oracle.

## Handling of secret material

- Registered secrets are stored **only** as `HMAC-SHA256(salt, value)` plus type
  and length. Plaintext is discarded during ingest and never persisted.
- Findings and events carry a secret's **type** and the matching rule/fingerprint
  **id** — never the secret value.
- Request replay retains at most 1 MiB in memory before spilling to an
  immediately unlinked `0600` temporary file. File records use authenticated
  encryption with a fresh per-request key held only in memory. Closing the
  request releases the file, including on blocked requests and forwarding errors.
  Capture adds upload latency before any upstream request is sent; existing
  connection read deadlines bound stalled clients.
- On any inspection error, timeout, or un-decodable payload the firewall allows
  the request and records a finding; it never fails closed.

## Posture

Every rule ships in `monitor` mode: leaks are reported, nothing is blocked. An
operator promotes a rule to `block` only after its per-rule stats
(`would_block` with zero confirmed false positives) show it is safe. This is the
whole reason the firewall can be trusted to enforce without breaking agents.
