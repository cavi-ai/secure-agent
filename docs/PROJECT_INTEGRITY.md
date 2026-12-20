# Project integrity

Open **Sessions → Results** to compare a workspace with checks from an independent CI runner. Expand a check for its run, attempt and affected test IDs. The CLI returns the same decision with `secure-agent session <id> --json`.

## Enroll a checkout

Set `SECURE_AGENT_INTEGRITY_POLICY` in the user daemon's environment to an absolute JSON file path. Restart the daemon after enrollment or a policy change. Omit the variable to leave the feature off. Keep both the policy and CI journal outside all worktrees, under a separately controlled account. Mount them read-only on the monitored host.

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

## Interpret the decision

| Decision | Meaning |
|---|---|
| `verified` | All required checks match the clean observed commit, suite and environment and satisfy the policy. |
| `review` | A check failed, a required test was skipped, a protected file changed or an explicit claim conflicts with its run. |
| `unverified` | Required evidence is incomplete, stale or missing. |

Check `project_integrity.schema_version == 1`, `partial == false`, the exact project, worktree, candidate, policy and check expiry before reuse. Missing fields, unknown versions and empty records cannot authorize a handoff. A review may also carry gaps. The latest matching completed attempt determines the current check. The daemon retains up to 32 record revisions per session and worktree until session deletion.

Claim comparison is optional. With `claims` enabled, a final Claude Code or Codex message can state “All 2 required tests passed in unit run build-42 attempt 1.” The same form accepts “failed”. Other phrasing is ignored. A different attempt or later rerun cannot contradict the statement. The feature stores normalized fields only. A harness report is evidence of what was reported and cannot establish motive.

## Coverage and limits

The daemon captures the initial workspace at observation, on lifecycle changes and periodically. A first observation over 30 seconds after startup of the session is late. Results for ended sessions refer to the saved candidate. A live checkout change invalidates a previous pass. Local changes remain unverified until committed and independently checked. Snapshots cover the index, regular tracked files and non-ignored untracked files. Ignored inputs are outside coverage. Symlinks, submodules, unresolved merges, inconsistent snapshots and exceeded limits prevent a clean result. The daemon never executes test commands from the checkout.

Each scan allows 50,000 files and 256 MiB of contents. Policy and journal files are each limited to 4 MiB and the journal to 1,024 attempts. Rotate to a new policy ID and journal before those bounds. Checks display up to 32 affected test IDs. If a source goes missing, restore it and refresh Results. A full queue or failed persistence marks evidence unavailable until restart.
