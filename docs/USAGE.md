# Use the console and CLI

[Documentation](README.md) · [Project home](../README.md)

Start with [installation and setup](GETTING_STARTED.md). Keep Secure Agent running while using an agent, then open **Open console** from the menu bar. The console is available when the local proxy listener is enabled; the menu bar passes its separate console credential automatically.

- [Move around the console](#move-around-the-console)
- [Review findings](#review-findings-and-incidents)
- [Inspect session history](#inspect-session-history)
- [Manage resources](#manage-session-resources)
- [Manage worktrees and disk space](#manage-worktrees-and-disk-space)
- [Use local analysis](#use-local-analysis)
- [Use the CLI](#use-the-cli)

## Move around the console

The sidebar holds five tabs: **Live**, **Sessions**, **Rules & Secrets**, **Local Models** and **Clean**.

### Command palette

Press `⌘K` or `Ctrl+K`, or click the button beside the search field, to open the command palette. The button shows `⌘K` on wide screens and **Commands** on narrow screens. Type to filter the list, move with `↑` and `↓`, press `↵` to run the selected command, and press `Esc` or click outside the palette to close it. Pressing the shortcut again also closes it. The shortcut is ignored while a confirmation dialog is open.

| Group | Commands |
|---|---|
| Navigation | The five tabs. |
| Live agents | Up to eight active or idle sessions with their harness and status. Running one opens that session in **Sessions**. |
| Actions | **Refresh telemetry**; **Toggle theme**, which steps through System, Light and Dark; **Open config**, which opens the active config file; **Notification preferences**; and **Search telemetry**, which moves focus to the search field. |

### Live agents

Under the tabs, **Live agents** lists up to six active or idle agent sessions: active sessions first, then the most recently active. Each row shows the session's state, title and harness. Click a row to open that session in **Sessions**. Infrastructure processes such as Claude Desktop, the Grok Build IDE, Ollama and LM Studio are not listed. The list is hidden when no session is live and when the window is 1099 px wide or narrower.

### Notification list

The bell in the header lists up to 20 recent brief notifications, such as action confirmations and errors, newest first and each with its age. A dot on the bell marks messages that arrived while the list was closed. Opening the list clears the dot. **Clear** empties the list. To change notification rules, click **Preferences**, then scroll to the **Notifications** panel in **Rules & Secrets → Rules & permissions**. Reloading the console empties the list.

## Review findings and incidents

Home shows decisions that need your attention. Open the selected finding's evidence before deciding whether to acknowledge it, change policy or report remediation. History remains available in Findings even when an item does not page you.

The **Attention overview** separates waiting access/resource decisions, security
reviews, and monitoring problems. Counts and the first item in each category
come from the daemon's existing queue; the queue keeps its original priority
and actions. Monitoring gaps are counted separately from queued items. Unknown
item types remain visible under Other attention. Zero queued items is not a
safety verdict.

Home links to the exact queued request or evidence and to monitoring details.
The menu bar shows the same category counts. Failed refreshes label retained
observations as last known, including critical headlines. Category links wait
for fresh telemetry; the retained queue and its evidence remain available.
Missing or invalid summaries leave the existing queue and headline intact.

The web console shows active AI agent process trees, secret-exposure incident reports, correlated security flags, and proxy payload inspection streams. Its **Attention** view groups resource approvals, blocked guard requests, critical findings and incidents, and uninspected egress by complete session, with workspace, memory, CPU, process count, and scoped actions in one queue.

Individual security flags open an evidence drawer with the local advisor's plan and actions. **Inspect file details** shows supported `.env` variable names without values. **Send to local agent review** routes the selected finding into the Agent recommendation queue. Expected-read exceptions cover an exact host; test/non-secret `.env` exceptions cover one exact file for the named agent and are reversible under Policy. Cloud/CDN identity is infrastructure context, not proof of secret transmission.

On the **Agent** page, **Analyze activity** asks local Ollama to review stored flags and operator actions; its recommendation waits in a review queue for an explicit local-command confirmation or a saved harness plan.

Updates are pushed over SSE (`/events/stream`) with a polling fallback. The console's telemetry endpoints on the proxy port are gated by a per-install **console token** (0600, `~/.config/secure-agent/console-token`) — a credential agents never receive, so a routed agent can't turn its proxy token into telemetry reads or guard self-approval. The menubar's **Open console** passes the token automatically.

The correlation engine joins process file activity with network egress. It raises security flags when an agent process reads a sensitive file (e.g. `~/.aws/credentials` or `.env`) followed by an outbound socket connection to a domain outside its pre-approved vendor allowlist.

Incident reports list suggested remediation steps and recorded control outcomes. Report individual steps completed or mark them pending in the console; these reports remain unverified and do not resolve the incident. Later evidence is shown beside earlier reports. Credential rotation and revocation are external work and are never performed automatically.

### Notifications and exceptions

Only **severity-3 criticals page you** by default (confirmed secret leaks, direct read-then-connect activity, TCC tampering, keychain CLI execs, agent background item and trust changes, XProtect detections); warnings queue silently in the popover and console.

A secret file read and later connection by unrelated sibling processes in one agent family remains a severity-2 finding for review, because timing alone does not show that the reader sent the bytes. Model-visible tool reads remain critical. Routine keychain-DB file opens are informational (severity 1) — legitimate tooling touches them constantly, so they never page unless you opt in.

Use **Dismiss this flag class** for a rule-level mute, reversible from Settings → Exceptions. Settings → Notifications and the console's **Notifications** panel (bell → **Preferences**) offer per-rule overrides: critical-only by default, **Always** or **Never** (`/notify/rules`), shared by both UIs.

### Coverage and evidence health

Home lists a decision only when you must act: a pending guard prompt or resource intervention, an open high or critical incident, or a critical finding. Everything else stays in the Findings history log.

Coverage shows each live session's supported paths and its own observations, joined by session identity and process start time. A sibling session's activity, a handshake, and an inspection failure cannot count as guard or inspection evidence. Payload inspection remains dependent on proxy routing and reliable attribution.

Setup can check each installed Claude or Grok Build hook's inert round trip to the daemon; that manual check does not prove a running agent invokes the hook or change guard policy. Configuration changes invalidate the result.

Dropped event deliveries and failed core evidence writes appear in posture and Doctor. Successful writes clear the active storage fault for that operation, while the failure count remains for the daemon run: recovery cannot restore missing evidence.

The native app keeps last-known data when an endpoint fails, marks it stale, and requires a successful refresh of that endpoint to clear the warning.

Session cards in the menu bar open that same session in the console. Finding and remediation links open the selected evidence or incident, with a return to its session when the daemon knows that identity. Missing records stay unavailable; links never substitute a new process with the same PID. The console retains record identifiers when removing the handoff credential from the address bar.

For installation checks and missing telemetry, use [Troubleshooting](GETTING_STARTED.md#troubleshooting). Guard and firewall enforcement limits are in [Protection](PROTECTION.md).

**Act on session coverage.** Current session status keeps Guard, recorded activity, and payload inspection separate. Use **View recorded session events** for retained evidence, **Review guard setup** for the selected harness's guarding path, and **Review activity sources** when activity is missing. No observation alone establishes a broken setup. Unsupported paths explain available alternatives, and failed refreshes retain labeled last-known observations with a retry action.

**Review Traffic settings** opens machine-wide Traffic with an explicit scope label. Those observations do not establish the selected session's payload coverage. **Back to session** and browser Back/Forward preserve the originating session view and reading context. Opening guidance or Traffic does not enable routing, change policy, or install hooks. Guard installation and hook-completion reporting remain separate integrations.

## Inspect session history

**Revisit recent work from Home.** Recent work shows up to six active, idle, or ended sessions ordered by their recorded activity time. Each row names the workspace and harness and offers **Review results** for that session. **Back to Home** and browser Back restore your search, session filters, focus, and reading position. **View all sessions** includes ended sessions. The list uses loaded history; an ended session does not establish that its task succeeded.

Secure Agent parses agent-semantic trace events (tool calls, model calls, turns) from Claude Code, Codex, Grok Build, Antigravity (agy), opencode, OpenClaw, and Hermes Agent records. The semantic trace contains metadata only (names, durations, models, tokens; never message or tool-call content). opencode stores its trace in SQLite and is read by a read-only, watermarked poller. See the [per-harness coverage table](ARCHITECTURE.md#collectors).

- `/costs` and `secure-agent cost`: model-call spend by repo, branch, harness, session, model, provider, or local day at the `tz` / `--tz` offset, across every traced harness.
- Session export: `secure-agent session <id>` prints what an agent did — tools, models, cost, files, hosts, guard decisions, findings — as a Markdown report; the console's Export button copies the same.

**Export recorded session history.** Session reports include the latest saved review decisions, the evidence revisions they apply to, residual risk, and intervention/remediation results. Missing source history and export limits are explicit. Copying a partial report shows a warning; an export does not establish task completion or current permission.

The CLI accepts a full session ID or a unique prefix of at least six characters. Prefix lookup searches all retained sessions, including older ended sessions. Ambiguous prefixes show candidates and require a longer prefix or full ID.

**See decisions and results in the session.** The Results view keeps saved reviews, process-control receipts, and reported incident actions together. Applied controls, later observations, and unverified external actions remain distinct. Source failures retain the last known receipts with a retry message; bounded and expired history stay visible as limits.

Results opens with **Needs follow-up**: newer evidence after a saved decision, process actions whose result needs checking, reported incident actions, and permissions linked to saved decisions. Expand a group to inspect evidence or current permission scope and expiry. Permission status is read separately; missing records remain unknown. Refresh results to update the snapshot. These groups describe retained records, not a safety verdict or proof that an external action succeeded.

**Review follow-up from the terminal.** Run `secure-agent session <id-or-prefix> --follow-up` for those same groups, or add `--json` for a compact structured result. The output includes the session ID, read time, source availability and record limits. Linked permission IDs have unknown current status until their records are read separately. Reported remediation remains unverified.

A successful follow-up read can be partial: JSON consumers must check `partial` and `sources`. An unavailable source or a reached record limit does not mean there is no work to review. Empty retained results do not establish task completion or safety. Read errors and unsupported older daemons exit nonzero; ordinary session exports remain available. Follow-up sources are read independently, so the timestamp describes the assembled view rather than an atomic snapshot. The command does not perform actions or change permissions.

Add `--inspect-permissions` to read the saved permission records linked by that session’s follow-up: `secure-agent session <id-or-prefix> --follow-up --inspect-permissions [--json]`. Run this from your own terminal; agent-classified callers are refused by the existing permission endpoint. The inspection shows only the linked IDs, their recorded resources and identity, expiry, revocation, and the daemon’s applicability label. Those labels describe saved records and do not establish that a future request will be allowed.

With JSON, this option returns `schema_version: 1`, `follow_up`, and `permission_inspection`. Inspect `follow_up.partial` and its sources as usual. Permission inspection includes its separate `read_at` time, `at_limit`, `limit`, and one `records` entry per linked ID. A missing record is `null` and its status remains unknown, including when the permission list reaches its 10,000-record limit. With no linked IDs, inspection is `not_needed` and no permission read occurs. A refused, failed, or malformed permission read exits nonzero without JSON output. These are separate reads, not an atomic snapshot; this option does not grant or revoke access.

**Inspect hook findings and history.** Current session status and the Hooks view show repeated execution errors with a repair action, plus evidence-qualified advisories for repeated blocks, slow foreground callbacks and substantial context contributions. Findings require stable handler identity and the relevant measurements from a connected host. Live-session repair findings appear in Attention. History keeps errors separate from cancellations, distinguishes unknown measurements from zero, and shows cumulative runtime. Hook output text is never stored. An empty history does not establish that no hooks ran. See [hook history and host forwarding](HOOKS.md).

**Inspect the permissions from a decision.** View permissions in Results opens only the scope IDs saved with that decision, with their exact resources, recipients, expiry, and revocation records. Missing records have unknown status; failed refreshes retain labeled last-known data and disable revocation. Revocation requires confirmation and a matching saved response. It does not undo past access or remaining exposure, and other permissions or standing policies may still allow access. Back returns to the same session result.

**Review saved permissions for a workspace.** In Protection → Rules & permissions, use **Saved permissions** to choose an exact recorded workspace and status. Records without workspace identity have their own option. Session and timed permissions, unknown status, expired records, and revoked records remain distinguishable. The last successful read is shown; failed refreshes retain labeled records and disable revocation. These records do not establish current access. **Inspect session** opens a record's associated session when its identity is recorded. **Revoke** confirms one permission; other permissions and policies may still apply. Broader policies and expectations remain visible below and are not filtered by workspace.

From a session, **Workspace permissions** opens its recorded workspace. **Back to session** and browser Back restore the session view and reading position; Forward restores the permission filters. Opening the review or changing filters does not change policy.

**Review an access request before answering.** Home and the menu bar show the requested operation, full resource path, workspace, matched rule, and observed executable path before consent. Missing identity stays unknown; a rule match does not establish file contents or the agent's intent. **Inspect session** opens the recorded session without answering or extending the request's timeout. Console inspection requires the session in loaded history; **Back to Home** restores your reading position and request control when it remains available. Native inspection requires a recorded session and an available console. In the menu bar, future access is chosen in the prompt's duration picker, which states what Allow grants; the popover's Future access menu opens the prompt with that duration selected. The console opens a separate confirmation with the selected lifetime and recorded identity; cancelling it leaves the request unanswered. File approval does not authorize network access, and executable signatures are not verified.

**Follow a guard answer.** Home and the menu bar distinguish an answer submitted
to a waiting request from an unconfirmed response. Submission does not prove
that the tool received the answer or completed access. Session Results includes
retained guard outcomes, including timeout and withdrawn requests. Newly recorded
session and timed approvals link to their exact saved permission IDs. Older
records without those IDs cannot establish current permission status. After a
lost response, check Results and permissions before deciding again.

**Return to the session after investigating.** Session evidence and resource drawers keep a session Back link. Findings history and resource Events preserve the originating view, reading position, and evidence filters through Back to session and browser Back/Forward. Clearing evidence filters retains the return path; changing sessions or credentials discards the old context.

Finding and incident titles in the session's **Evidence** view open their retained evidence or report directly. Back returns to the same view, reading position, and title. Missing sources are labeled unavailable; a retained summary does not reconstruct expired evidence. **Results** shows saved decisions and action receipts; **Trace** shows recorded tool and model calls.

The sidebar controls stay at the edge of the window while you scroll. **Hide navigation** collapses the main navigation; **Show navigation** restores it, and the console remembers that choice. With a session selected, **Hide session list** gives it more reading space and **Show session list** restores the list without clearing the selection or filters. On narrow screens, the session control switches between the list and the selected session.

Home keeps Recent work separate from the scrollable Needs you queue. Work rows lead with the workspace and branch; status and activity times update without reordering the list. Use the refresh control beside Recent work to apply the latest activity order. Its dot indicates that the displayed order can be updated.

**Inspect recorded session activity.** View session events reads matching retained events for that session in pages of up to 200 records, including ended sessions without a live process family. Use the paging controls to inspect earlier records and return to a newer page. Event and time filters query retained records directly; changing filters starts a new page history. A failed page request retains the current page so you can retry the same control. The end of retained records does not establish complete coverage; older activity may have expired. Back restores the originating session view and event filters. See the [paged event API](API.md#paged-session-events).

## Manage session resources

Open a session's resource view to inspect its complete process family and host conditions before selecting an action.

Resource actions reserve a durable intent before changing processes and record applied, partial, failed, or unknown results.

Approvals bind to the captured family and budget context; changed identities require a new decision. Missing or partial results cannot silently replay the operation, including after restart.

Results retain up to three existing resource samples within 15 seconds and show agent and host metrics separately. A successful process call is applied, not recovered; termination verification means the captured family was absent in a later sample.

Pause may stop growth without freeing memory, priority changes address CPU contention, and termination can lose unsaved work. The console, native glance, and session export retain these limits. Configured budgets still apply on a healthy host; high use alone does not prove host damage.

Resource tracking attributes live resident memory and CPU to complete agent sessions—root process plus helpers—so one runaway child cannot hide behind a harmless-looking parent.

Whole-machine context shows available and free memory, compression, swap, CPU split between agents and everything else, memory pressure, thermal state, and a conservative headroom score.

The console ranks sessions by pressure, charts one hour of history, explains heavy memory, full-core CPU, rapid growth, idle retention, runaway children, and orphan drift, and opens the entire process family before any terminate action. The native menu bar shows machine headroom and family totals and adds an **Impact** sort for quick daily triage.

A bounded local flight recorder keeps pressure episodes, their captured host conditions, process attribution, and the ten-minute lead-up available for post-mortem review after a session exits. Each episode correlates redacted process, tool call, model call, file, network, guard, and security activity with the steepest observed memory rise while clearly distinguishing temporal correlation from proven causation.

Optional session budgets add a sustained-breach grace period, cooldown, and
a graduated `notify → lower priority → pause → terminate` ladder. `observe`
reports only, `prompt` notifies automatically and requires approval for
state-changing steps, and `terminate` executes the configured ladder
automatically. Paused session families can be resumed from the console. The
default is `observe` with both limits disabled.

See [resource policy configuration](CONFIGURATION.md#resource_control-map) for budgets, intervention stages and workspace overrides.

## Manage worktrees and disk space

`secure-agent worktrees` lists every Git worktree found through agent sessions, agent worktree directories and a saved repo list, each marked remove, review, keep or prune with the reasons. The console's **Clean** tab shows these worktrees and disk usage per project, including what cleanups have reclaimed (`secure-agent cleanup log`).

“Ask <harness>” appears only for a live, resumable agent session; “Ask advisor” requests an advisory note; “Discuss” puts the question to the agent in a panel docked beside the page. A clean review worktree can offer **Review permanent deletion…**: its ignored `.tmp` scratch files go with the folder, freeing space while its branch and committed source stay in Git. Uncommitted source, local secrets, agent state, active sessions and locks prevent this action. Other reviewed folders can move to Trash while keeping the Git branch, commits and stashes; conflicts and partly staged files prevent that move.

Start with the inventory before removing anything:

```bash
secure-agent worktrees --refresh
secure-agent cleanup
secure-agent cleanup log
```

`secure-agent worktrees add <repository>` saves a repository for discovery; `hide` hides it from reports. `remove <path>` acts only on a fresh `remove` verdict without `--force`, leaving the branch intact. `prune <repository>` removes Git records for missing worktree directories. The console separately supports reviewed permanent deletion for clean folders and reviewed Trash moves for folders holding local files. Both recheck the displayed inspection before proceeding.

`secure-agent cleanup remove <path>` permanently deletes a regenerable repository cache and frees its space without moving it to Trash. The console offers **Delete cache** for the same action. Git must ignore the cache and track none of its files; active agent workspaces and running Unity editors are protected. Unity `Library` caches are included when the directory belongs to a Unity project. `cleanup trash <path>` moves other inventoried items to Trash; `cleanup clean <tool>` uses the tool's own cache-clean command. `cleanup advise <repository|machine>` requests a local advisory plan before action. See [worktree configuration](CONFIGURATION.md#worktrees-map) and the [API contracts](API.md).

Repository clutter is removable only when Git confirms the folder is ignored and contains no tracked files, and no agent session is active there. A failed Git check reports its cause and keeps removal unavailable until a successful rescan. Canceled refreshes retain the previous inventory. Each removal rechecks eligibility before moving the folder to Trash.

## Use local analysis

### Local chat and confirmed commands

Turn on **Settings → Secure Agent → Chat → Enable chat**, then click **Ask Agent** in the menu bar popover. Chat goes directly to your own Ollama. For local work, the model proposes an exact shell command and folder; you review and confirm it before it runs, either headless or in Terminal for passphrases. Commands run with your account's file and network access.

An optional **Harness handoff** section saves separate plans for Claude Code, Codex, OpenClaw, Hermes Agent, or Pi runner; it never changes where chat goes. Pi is terminal-only because it has no built-in sandbox.

Messages and output are masked by the firewall; `/agent/*` routes refuse agent processes. See [`docs/SYSTEM_AGENT.md`](SYSTEM_AGENT.md).

### Local advisor

With a local model serving the endpoint above, every flag gets an advisory
triage verdict (`advisor: benign / suspicious / malicious` chip on the flag
card, with the rationale as its tooltip). The posture banner and menubar hero
summarize how many critical flags look benign, and each incident card gains a
plain-English narrative. On request, it also writes a one-line note on a
worktree from the console's **Clean** tab or `secure-agent worktrees advise`,
and a short cleanup plan for a project's worktrees and clutter from the same tab
or `secure-agent cleanup advise`; neither changes a verdict or an action. The advisor runs asynchronously. If the model is unavailable, detection and enforcement continue independently; advisor health and retry state show why recommendations are unavailable.

Each advisor task starts with fresh context and can call read-only tools for
its evidence, its finding's session activity, and similar operator judgments.
An optional local classifier helps choose which context to inspect; its output
cannot clear findings or change enforcement. The Agent page reports the active
task, evidence tool, elapsed time, queue depth and retry state. See
[advisor boundaries](ADVISOR_THREAT_MODEL.md) for context and cache limits.

## Use the CLI

See the [generated CLI command reference](reference/CLI.md) for the full help from this checkout.

Install the CLI from Setup's Optional capabilities. A source build places it at `bin/secure-agent`; use that path if it is not on your `PATH`. Commands query `~/.config/secure-agent/daemon.sock`; set `SECURE_AGENT_SOCK` to query another socket.

| Task | Command |
|---|---|
| See command help | `secure-agent help` |
| Check daemon and coverage | `secure-agent status`, `secure-agent doctor` |
| Assess local model metadata exposure | `secure-agent local-services [--json]` |
| Review findings and incidents | `secure-agent flags`, `secure-agent incidents` |
| Read raw events or policy audit | `secure-agent events --limit 20`, `secure-agent audit --limit 20` |
| Check the findings log for changes | `secure-agent verify-mirror` |
| Review checkout changes and CI evidence | `secure-agent integrity [--base ref]` |
| Run an agent inside the OS sandbox | `secure-agent run --sandbox -- <cmd>` |
| Inspect stdio MCP traffic and pin tool catalogs | `secure-agent mcp-proxy --server <name> -- <cmd>` |
| List sessions | `secure-agent sessions` |
| Export one retained session | `secure-agent session <id-or-prefix>` |
| Review decisions and actions to check | `secure-agent session <id-or-prefix> --follow-up [--json]` |
| Review model-call spend | `secure-agent cost --by repo`, `secure-agent cost --by day --tz 0` |
| Inspect worktrees or cleanup history | `secure-agent worktrees`, `secure-agent cleanup log` |
| Inspect remembered guard decisions | `secure-agent guard list` |
| Inspect fingerprint sources | `secure-agent firewall sources` |
| Export team policy or preview a policy file | `secure-agent policy export --output <file>`, `secure-agent policy import --dry-run <file>` |
| Plant decoy credentials | `secure-agent canary plant <file>` |
| Show this node's fleet identity | `secure-agent fleet` |
| Inspect the macOS headless service | `secure-agent service status` |
| Stop a daemon the app does not run (service or foreground) | `secure-agent stop` |

`secure-agent kill <PID>` terminates an agent process tree and can lose unsaved work. Inspect the family first. The [protection guide](PROTECTION.md) covers `fingerprint`, firewall modes and guard revocation; [Fleet](FLEET.md) covers enrollment; [Getting started](GETTING_STARTED.md) covers telemetry repair and service installation.

For automation, see the [Unix socket API](API.md). Its peer roles and mutation restrictions also apply to CLI requests.

### Check the findings log

The daemon writes every finding to `~/.local/state/secure-agent/events.jsonl` as well as to its database. Each record holds the SHA-256 hash of the record before it, so `verify-mirror` can check that the file still matches what was written:

```bash
secure-agent verify-mirror
secure-agent verify-mirror --path <copy-of-events.jsonl> --expected-head <sha256>
```

A passing check prints the number of entries and the head hash, and exits 0. An edited or reordered record, or a gap, prints `FAIL` with the line number and exits 1. Add `--json` for the same result as JSON.

- If `jsonl_path` in your configuration points to another file, pass that file with `--path`.
- A log that lost its newest records, or was rewritten from the start, still passes. To detect that, store the head hash somewhere else and compare it with `--expected-head`. Every new finding changes the head, so compare a copy or the rotated file.
- The log rotates to `events.jsonl.1` at 8 MiB. Each file starts its own chain.
- The daemon keeps a log without hashes, or one that fails the check, as `events.jsonl.unverified-*` when it starts.

### Share team policy

`policy export` writes this machine's allowlist, expected connections, firewall modes and the `firewall.patterns` from `config.yaml` to one YAML file with a checksum:

```bash
secure-agent policy export --name platform-team --output policy.yaml
secure-agent policy import --dry-run policy.yaml
```

`policy import` requires `--dry-run`. It checks the file and counts the rules it would add, change or leave as they are; it does not apply them. It refuses a file with a wrong checksum, an unknown field, an invalid pattern, or a host that is local, a wildcard or includes a port.

Expected connections include the program and file path recorded on this machine. Read the exported file before you share it.

### Review local model servers

Open the **Local Models** tab to watch local inference: loaded models, client connections, requests in progress and gateways for Ollama, MLX and llama.cpp servers. **Refresh activity** reloads that view. **Check servers & hardening** assesses visible listeners and metadata exposure in the same tab; the same check runs from **Check local model servers** in **Monitoring** and from `secure-agent local-services`. Follow [Local model
protection](LOCAL_MODELS.md) to set up private MLX analysis, review hardening of
an existing service, read verification receipts or restore original settings
with the service stopped. The guide also covers API-key client configuration,
Ollama's browser-only scope and unsupported service managers.
