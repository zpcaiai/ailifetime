# Project Agent Governance bootstrap

This draft contains a project verifier and a separate review-only test workflow.
It is awaiting the first independently installed trust baseline.

## Project policy

- Changes to main go through pull requests. Protected governance changes require
  independent approval and exact committed preimages and postimages.
- The privileged workflow runs only the controller and scanner from the trusted
  base checkout. Candidate Git blobs are data. Same-repository event identity,
  exact base/head, clean checkouts and read-only GitHub permissions are required.
- The scan compares committed trees and covers changed UTF-8 Python and JS/JSX/
  TS/TSX/MJS/CJS source across the repository. It rejects changed links and
  submodules, and lists deletions and non-source files separately. Candidate
  configuration does not select the profile or widen path, size or count
  budgets. The API profile requires a reviewed parser profile for JSX/TSX
  changes. In the Web profile, trusted Babel parses JS-family code before the
  upstream strict evaluator scans it. Product builds, lint, test suites and
  browser checks remain in the existing CI workflows.
- Files in the governance source directory and the upstream evaluator are
  verified by digest. New unpinned files in that directory are refused. Every
  PR retains this policy reference in AGENTS.md. The human verifier is copied
  unchanged and restricts signed changes to its original path allowlist;
  adding new protected paths, changing the project profile or rotating the
  public anchor requires an independent trust migration.

## Initial installation (organization and repository administrators)

1. Review the bootstrap PR and confirm successful **Agent Governance Bootstrap
   Review** fixtures. Compare the upstream controller, signer verifier and
   evaluator to `zpcaiai/elmos@42d1cc8c90be12af8b0fb8dba11433657b3dbd7d`. Review
   the project profile and the trusted workflow on the exact candidate commit.
   The Web parser is Babel 7.29.2 from the package-lock digest, with npm archive
   SHA-512 `4GgRzy/+fsBa72/RZVJmGKPmZu9Byn8o4MoLpmNe1m8ZfYnz5emHLQz3U4gLud6Zwl0RZIcgiLD7Uq7ySFuDLA==`.
2. In repository **Settings → Actions → General**, confirm GitHub Actions runs
   the reviewed workflows on ephemeral GitHub-hosted `ubuntu-24.04` Linux x64
   runners with read-only `GITHUB_TOKEN` permissions (`contents: read`,
   `pull-requests: read`) and `persist-credentials: false`. Require Python 3.12,
   OpenSSH, and Node 20 or later on PATH for the Web parser. Do not expose
   production secrets or signing keys to the governance workflow.
3. Independently approve the first baseline. Add an explicit reviewed
   `certification/governance-human-allowed-signers` entry using an independently
   controlled Ed25519 public key. Keep the private key outside CI and the
   builder workspace. In the exact reviewed installation tree, generate the
   manifest using the command below. Review every path and digest, obtain
   independent approval and install this baseline through the organization's
   approved initial trust procedure. This bootstrap draft supplies neither the
   anchor nor a live manifest. The command emits reviewable JSON to stdout.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'
import hashlib
import json
import sys
from pathlib import Path
sys.path.insert(0, "scripts/agent_governance")
from check_governance import JSX_REQUIRED, PROFILE, REQUIRED, human
root = Path.cwd()
profile = json.loads((root / PROFILE).read_bytes())
anchor = human.read_regular(root / human.ANCHOR)
issuer = next(row.split()[0] for row in anchor.decode("ascii").splitlines()
              if row.strip() and not row.startswith("#"))
human.validate_anchor(anchor, issuer)
paths = REQUIRED | (JSX_REQUIRED if profile["jsx"] else set())
pins = {path: "sha256:" + hashlib.sha256(
    human.read_regular(root / path, 1024 * 1024)).hexdigest() for path in sorted(paths)}
print(json.dumps({"schema": 1, "pinned": pins}, indent=2))
PY
```

4. Install only the reviewed exact tree. After installation run the trusted
   workflow manually on the new main to verify its baseline, then update/reopen
   each existing feature PR against that base for a fresh `pull_request_target`
   event. Check the controller receipt for exact candidate and base SHA, PR,
   exit code 0 and process-group absence. Configure the organization's required
   workflow rule where supported, in addition to ordinary required CI.
   Merging onto `main` triggers the repository `verify` workflow (including
   `b123-github-provenance`) and the synthetic album test fixture preview.
   Production API and Kubernetes workflows remain manual and gated.

Sources: [upstream trust installation](https://github.com/zpcaiai/elmos/blob/42d1cc8c90be12af8b0fb8dba11433657b3dbd7d/docs/agent-governance/HUMAN_DIGEST_ACCEPTANCE.md),
[GitHub-hosted runners](https://docs.github.com/en/actions/using-github-hosted-runners/using-github-hosted-runners/about-github-hosted-runners).
