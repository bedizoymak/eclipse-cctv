# Handover security scan (before the first push to GitHub)

Date: 2026-12-10. Scope: the **entire Git history** (every commit, blob, tree and commit message, including unreachable objects) and the working tree. Purpose: make sure nothing sensitive is uploaded when the repository is pushed to a private GitHub repository for independent review.

## Result

**No secret, credential, private key, token, real camera footage, recording or database dump was found anywhere in the history.** No history rewrite was necessary, so the development history is preserved unchanged. **No credential rotation is required.**

## Checks

| # | Check | Method | Result |
|---|---|---|---|
| 1 | Repository integrity | `git fsck --full`; clean working tree; single branch `main`; no remotes before handover | OK, no errors |
| 2 | Real camera password | The password is taken from the server vault into a process environment and never printed or placed in argv. It is compared against the full byte stream of `git cat-file --batch-all-objects --batch` (492 objects, 7.6 MB). Forms checked: plain, URL-encoded, Base64, Base64 of `user:password` (RTSP/HTTP Basic). | **0 hits.** Positive control with a known string in the repository: 15 hits, so the scanner works. |
| 3 | Generic secrets in history | gitleaks v8.24.2 (`gitleaks git`, all commits, redacted output: `gitleaks-history.json`) | 1 finding, a **false positive**: `services/internal/proto/testdata/vectors.json` `pair.secret_b64url`. It is the fixed test vector `00 11 22 … ff` used by the Go, web, TV and mobile cross-language pairing tests. It has never been a real pairing secret. |
| 4 | Token and key patterns | `git grep` over all revisions for GitHub/OpenAI/AWS/Slack token prefixes, `BEGIN … PRIVATE KEY`, MAC addresses | 0 hits. `AGE-SECRET-KEY` occurs only as a search pattern inside `scripts/secret-scan.ps1`. |
| 5 | Footage, recordings, dumps, key files | List of every path ever committed (226, the same set as the current tree; no file was ever deleted from history) | No video (`.mp4/.mkv/.mov/.h264/.h265`; the `.ts` files are TypeScript), no recordings (`.age`, `.ecr.age`), no `.jpg`, no `.pem/.key/.agekey`, no `.env`, no database dump. The only `.sql` file is the schema migration `001_init.sql`. |
| 6 | Images | All **31** PNG revisions in history (15 screenshots, some in 2–3 versions) were extracted and inspected visually | Every image shows the web UI with **synthetic test-pattern video** ("SYNTHETIC CAM … No real footage") and placeholder identities. No real camera image. |
| 7 | Ignored sensitive files on disk | `git status --ignored`; search for key, token and password files | Gateway key, recording key, admin token, lab and dev secrets all exist **only** in ignored paths (`data/`, `secrets/`, `infrastructure/lab/.secrets/`). None is tracked. |
| 8 | `.gitignore` | Rules for secrets, keys, footage, recordings and dumps tested with `git check-ignore` | Gaps closed in the handover commit: `.env.*` (except `.env.example`), `.pem/.p12/.pfx/.jks/.keystore`, SSH keys, more video and image formats, `.age`, dumps and SQLite. A rule that negated nothing was removed. No tracked file became ignored. |
| 9 | `.env.example` | Read | Placeholders and defaults only. It states that no secrets belong in it, and it has no default passwords. |

## Information that is present and was judged not secret

These items are in the repository **on purpose**. They are not credentials, but a reviewer should know about them:

| Item | Where | Why it is there | Risk |
|---|---|---|---|
| Camera **user name** (not the password) and the cameras' LAN addresses 192.168.1.201–218, models and firmware versions | `config/gateway.real.json`, `CAMERA_INVENTORY.*`, reports | Needed for the real-camera configuration and the compatibility report | LOW: private LAN addresses, not reachable from the Internet; the password is in the vault only |
| The developer's Windows user directory and the local vault script path (`C:\Users\<user>\Documents\Kasa\kasa.ps1`) | `scripts/start-real-gateway.ps1`, `scripts/camera-inventory.ps1`, `scripts/secret-scan.ps1`, reports | Site-specific scripts for the development server | LOW: a path, not a secret; the vault itself is not in the repository |
| Gateway and device IDs (`gw_…`, `dev_…`) | Reports, screenshots, test vectors | Public-key fingerprints, public by design | None |
| Commit author `Eclipse CCTV Agent` / `Eclipse Agent A` with non-routable e-mail addresses (`*.local`, `*.invalid`) | Git metadata | Commits were made by the development agents | None |
| Name of an unrelated Docker network on the development server (`eclipseiso_egress`, 192.168.0.0/20) | Docs (KI-02) | Explains why the real-camera gateway runs natively | LOW |

## What the push contains

- All source code: `services/` (Go), `apps/web`, `apps/mobile`, `apps/tv`, `infrastructure/`, `scripts/`, `config/`.
- All documents: README, ARCHITECTURE, THREAT_MODEL, SECURITY, NETWORK_ISOLATION, CAMERA_INVENTORY, CAMERA_COMPATIBILITY_REPORT, API_DOCUMENTATION, DEPLOYMENT, TEST_REPORT, PERFORMANCE_REPORT, DECISION_LOG, SUPERVISOR_REVIEW and `docs/supervisor/01–03`, DEPENDENCY_REPORT, KNOWN_ISSUES, PRODUCTION_CHECKLIST, FINAL_REPORT.
- Evidence under `reports/`: tests, benchmarks, lab, soak, dependencies, and this scan.
- The complete development history (9 mission commits) plus one handover commit.

The handover commit was scanned again with checks 2 and 3 before the push.
