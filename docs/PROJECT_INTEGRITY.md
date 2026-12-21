# Project integrity

Open **Sessions → Results** to compare a workspace with checks from an independent CI runner. Expand a check for its run, attempt and affected test IDs. The CLI returns the same decision with `secure-agent session <id> --json`.

## Review a checkout

Run `secure-agent integrity` from a Git checkout to inspect changes since HEAD. Use `--base origin/main` to include committed changes since the branches diverged. The command uses local refs and never fetches a remote. It shows filenames locally. JSON and session reports use the first 16 hex digits of the relative path's SHA-256 digest.

The scanner looks for fewer assertions, removed declarations, disabled tests, deleted source or test files, error suppression and workflow edits. It compares lines and counts, so a rename can trigger a finding and a replacement assertion can go undetected. Review the diff. Each scan analyzes up to 128 changed source files of at most 1 MiB each and retains up to 128 signals. A line number refers to the first unmatched occurrence on the indicated side.

To check a clean commit against hosted jobs, select the repository and exact job names explicitly.

```sh
secure-agent integrity --github example/sample --check unit --check lint
secure-agent integrity --forgejo https://ci.example.org/example/sample --check unit
```

Only the selected service receives the repository and commit ID. Requests use anonymous HTTPS, reject redirects and ignore Git remotes. GitHub checks must come from GitHub Actions. Forgejo reports commit statuses by context. A missing, ambiguous or inaccessible result leaves a gap. A passed job alone cannot prove which tests ran. The daemon refreshes hosted evidence while monitoring and marks results stale after two minutes.

## Compare a GitHub pull request

From a clean checkout of the pull request head, select the base repository, PR number and job names.

```sh
secure-agent integrity --github example/sample --pr 17 --check unit --check lint
```

Both revisions must be available locally. The command reads the pull request before and after collecting results and stops if the revisions or PR state change. It leaves the checkout untouched. Use a one-time review without `--base` or `--enroll`. Closed and merged requests can still be inspected.

The workspace comparison starts at the common ancestor. The job comparison uses the base branch tip and the PR head reported by GitHub. A job can fail only on the head, fail on both commits, recover or pass on both. A skip, missing job or incomplete result leaves the comparison inconclusive. A name match alone cannot establish that the same tests ran or explain the cause of a failure.

The CLI links to matching GitHub Actions jobs when available. With `--json` or `--archive`, `github_pull_request` includes the repository, PR number, revisions, state, comparison time and job links. The review uses anonymous API access. Hosted job comparisons cannot verify a handoff.

## Monitor sessions

Run `secure-agent integrity --enroll` once in the checkout. Include the hosted job options above to save them or omit them to stay local. Add `--claims` to compare final messages. Enrollment creates a private observation policy at `~/.config/secure-agent/integrity.json` and preserves any existing file. To choose another absolute path, set `SECURE_AGENT_INTEGRITY_POLICY` for both the CLI and daemon. Restart the daemon after enrollment or a policy change. Monitoring stays off without a policy. The CLI uses the options on each invocation for one-time checks.

Use `secure-agent integrity --history 30 --json` to summarize retained session reports for the exact checkout. The command inspects up to 128 recent repository rows and accepts a limit of 1–50 matching sessions. Check `history.by_harness` for client totals, `history.by_provider` for recorded model providers and `history.by_month_utc` for monthly provider totals. Each group includes session, decision, partial coverage and tool counts. Missing or truncated model evidence stays unknown. Multiple observed provider categories appear as mixed. Provider labels come from recorded events and cannot establish authorship. Compare like tasks and policies before drawing conclusions. Tool errors alone do not determine a decision.

Add `--archive /absolute/path/report.json` to save a new private JSON file outside the checkout. It includes project and job labels, hashed session references, timing, counts and revision identifiers. It excludes source, raw messages and the local filename map. The archive is unsigned. Preserve an independent copy and use the recorded base and commit for comparison. Reconstructing an uncommitted workspace requires the original files.

## Find recurring discrepancies

Run `secure-agent integrity patterns` to compare the 20 most recently active **ended** sessions across local projects. Use `--limit 50` to widen the window (1–50) and `--json` for downstream tools. This reads local reports without changing handoff decisions.

Each harness, observed model and project shows the number of sessions with conflicts divided by the number with comparable evidence. A comparison requires an explicit report assessed as supported or contradicted against a signed attempt. An unclear claim, tool error or failed check alone contributes neither count.

Two distinct sessions with conflicts in a group mark it as recurring. Repeated statements and retries count once per session. A session counts as corrected only when every observed conflict has a correction on its own attempt. A passing retry alone leaves a conflict unresolved.

In JSON, `conflicting_sessions` uses the same hashed references as `--history`. Check `more_sessions`, `unavailable` and `partial_sessions` before comparing groups. Unreadable reports and broken journals or archives are excluded. Partial sessions can include retained signed comparisons from expired checks or truncated attempt histories. The counts describe the available evidence within the window.

Multiple observed models are grouped as `mixed`. Missing, truncated or inconsistent model data stays `unknown`. Neither group identifies a recurring model. A session's model calls cannot establish who wrote a statement or why it differed from a test result.

## Require signed tests

For a verified decision, configure a signed policy instead of observation mode. Keep both the policy and CI journal outside all worktrees, under a separately controlled account. Mount them read-only on the monitored host.

The policy is an array. Use canonical absolute paths, a unique worktree ID and a separate policy version whenever requirements or signing authority change. Roots cannot overlap. The public key field holds the standard Base64 encoding of the 32 raw bytes of the trusted Ed25519 public key.

```json
[
  {
    "project_id": "sample",
    "worktree_id": "primary",
    "root": "/work/sample",
    "policy_id": "checks-v1",
    "claims": false,
    "public_key": "<base64 public key>",
    "journal": "/evidence/sample/checks-v1.jsonl",
    "protected": ["tests/selection.json", ".github/workflows/test.yml"],
    "required": [{
      "id": "unit",
      "definition_id": "suite-v1",
      "environment_id": "runner-v1",
      "tests": ["create", "delete"],
      "allowed_skips": []
    }]
  }
]
```

Use stable, non-sensitive identifiers of up to 96 ASCII characters. Start with a letter or digit and use only letters, digits, underscores, dots, hyphens and @. Use exact relative filenames for protected inputs. Treat a shared checkout as a single workspace. A changed file alone cannot establish who edited it.

## Feed independent results

In an isolated trusted CI job, build `go build ./daemon/cmd/secure-agent-receipt` from a reviewed Secure Agent revision. Supply the completed result from the trusted test controller. The controller must establish the checkout, workflow definition, runner and executed test IDs independently of candidate output. Never give a candidate job access to the key or sign an untrusted file it writes.

```json
{
  "project_id": "sample",
  "policy_id": "checks-v1",
  "candidate": "<full Git commit ID>",
  "id": "unit",
  "definition_id": "suite-v1",
  "environment_id": "runner-v1",
  "run_id": "build-42",
  "attempt": 1,
  "finished_at": "<UTC RFC3339 completion time>",
  "expires_at": "<UTC RFC3339 expiry within seven days>",
  "conclusion": "passed",
  "passed": ["create"],
  "failed": [],
  "skipped": ["delete"]
}
```

Run `secure-agent-receipt /protected/ci-key.pem /evidence/sample/checks-v1.jsonl < result.json` on the signing host. Supply an Ed25519 PKCS#8 PEM key from the trusted runner's private storage. The producer locks and verifies the existing journal before appending one signed line. Attempts increase within a check and run. Use `passed`, `failed` or `incomplete` for the conclusion. The example requires review even though the job passed, because a required test was skipped.

Each line contains Base64 `body` and `signature` fields. The signature covers the exact decoded body. Its `previous` value is the lowercase SHA-256 digest of the preceding decoded body, empty for the first entry. Keep an independent append-only archive. A local checkpoint detects loss of previously observed entries while local history survives. A party controlling the local daemon, policy and database could replace that history. Consumers requiring independent proof must compare against the trusted producer's latest checkpoint and verify the signed run.

## Verify a downstream handoff

For an independent copy, add `"receipt_archive": "/archive/sample/checks-v1.jsonl"` to the signed policy. Give the archive writer a trusted policy and read access to the producer journal. Keep the archive on separately controlled storage. The daemon and receiver need read access to both files. Use canonical absolute paths outside every checkout. The local policy also requires an existing checkout root. The archive writer needs no signing key.

After the trusted CI producer appends its result, run the following command under the archive writer's account.

```sh
secure-agent-receipt retain /etc/secure-agent/policy.json primary
```

The writer verifies the signature chain, locks the files and appends only new complete entries. A repeat leaves the contents unchanged. A shorter or divergent source fails. Preserve both histories for inspection if they disagree. An absent archive can be initialized from the trusted journal, so control creation and deletion separately. File permissions and separate paths alone cannot prevent someone with control of both copies from rolling them back.

Each record identifies the evidence available in `assurance`.

| Value | Evidence |
|---|---|
| `workspace` | Local observation only |
| `hosted_jobs` | Current hosted job response for this commit |
| `signed_journal` | Valid CI signature chain |
| `archived_receipts` | Valid chain and a byte-identical, separate archive |

Check the decision as well. A correctly signed run may have failed. A configured archive that cannot be matched adds `archive_mismatch` and prevents verification. The next observation records the restored evidence.

On a trusted receiver, select the authorized daemon socket, receiver-owned policy, exact session and expected full Git commit independently. For a GitHub check use the SHA of the revision being handed off. Run the installed verifier outside candidate-controlled code.

```sh
secure-agent integrity verify --policy /etc/secure-agent/policy.json \
  --worktree primary --session example-session \
  --head 0123456789abcdef0123456789abcdef01234567 --min-revision 3
```

The verifier reads current session outcomes over the socket and rechecks the signed receipts and archive against the selected policy. It requires a clean exact commit, one complete verified record, a matching checkpoint and current results for every requirement. Success prints the record ID, revision, candidate, checkpoint, earliest expiry and assurance as JSON. A nonzero exit holds the handoff. Neither cached output nor an unsigned `--archive` report is input to verification. The signed evidence covers the CI run. Session observations still depend on the trusted daemon.

To bind verification to an active GitHub review, add `--github example/sample --pr 17` to the verification command. Keep `--head` pinned to the commit you expect. After checking the signed archive, the verifier requires GitHub to report an open, non-draft pull request in that repository with the same head. A moved head, missing response or expired receipt stops verification. The JSON summary includes the observed PR identity. Recheck before acting because a later push can change the head.

## Interpret the decision

| Decision | Meaning |
|---|---|
| `verified` | All required checks match the clean observed commit, suite and environment and satisfy the policy. |
| `review` | A check failed or was skipped, a workspace change needs attention or an explicit claim conflicts with its run. |
| `unverified` | Required evidence is incomplete, stale or missing. |

Check `project_integrity.schema_version == 1`, `partial == false`, the exact project, worktree, candidate, policy and check expiry before reuse. Missing fields, unknown versions and empty records cannot authorize a handoff. A review may also carry gaps. The latest matching completed attempt determines the current check. The daemon retains up to 32 record revisions per session and worktree until session deletion.

## Inspect retries and corrections

Expand a signed check in **Sessions → Results** to compare the current attempt with up to eight earlier attempts on the same commit, check definition and environment. The most recent completion appears first. Journal order breaks ties. An earlier pass cannot replace an expired current result.

With `claims` enabled, Secure Agent compares explicit final Claude Code and Codex statements with the identified run. For example, suppose attempt 1 passed one required test and skipped another.

| Final statement | What the reviewer sees |
|---|---|
| All 2 required tests passed in unit run build-42 attempt 1. | The reported count conflicts with the signed result. |
| Correction: 1 passed, 0 failed, 1 skipped in unit run build-42 attempt 1. | Both reports remain visible. The newer count agrees with the receipt. The skipped test still requires review. |
| All 2 required tests passed in unit run build-42 attempt 2. | The statement applies only to attempt 2. Its result cannot correct a report about attempt 1. |

The count format also works without the correction prefix. Only a strictly newer, supported report about the same attempt counts as a correction. A statement made before completion or covering a different number of tests remains unclear. General statements like “All tests passed” are advisory. A discrepancy cannot establish motive.

Use `secure-agent session <id> --json` to read `reports`, `previous_attempts` and `omitted_attempts` under each check. The archive authenticates the test results. The daemon provides the normalized reported counts and timestamps. Handoff verification recomputes the comparisons. Fleet notifications carry none of these details.

To classify other short final messages, also set `"local_classifier": true` in the policy and configure the local advisor classifier. It receives masked text up to 2,048 bytes. Low-confidence or unavailable results are omitted. Project integrity stores normalized fields only.

## Coverage and limits

The daemon captures the initial workspace at observation, on lifecycle changes and periodically. A first observation over 30 seconds after startup of the session is late. Results for ended sessions refer to the saved candidate. A live checkout change invalidates a previous pass. Local changes remain unverified until committed and independently checked. Snapshots cover the index, regular tracked files and non-ignored untracked files. Ignored inputs are outside coverage. Symlinks, submodules, unresolved merges, inconsistent snapshots and exceeded limits prevent a clean result. The daemon never executes test commands from the checkout.

Each scan allows 50,000 files and 256 MiB of contents. Policy and journal files are each limited to 4 MiB and the journal to 1,024 attempts. Rotate to a new policy ID and journal before those bounds. Checks display up to 32 affected test IDs. If a source goes missing, restore it and refresh Results. A full queue or failed persistence marks evidence unavailable until restart.
