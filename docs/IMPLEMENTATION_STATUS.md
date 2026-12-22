# Implementation Status

Ground truth of what exists. Never mark anything Validated without passing tests and a verified commit. High-level phase tracking lives in `/progress.md`.

Legend: **Not started** · **In progress** · **Implemented** (code exists, not fully verified) · **Validated** (tests + review + commit) · **Blocked**.

## Phase 0 deliverables

| Item | Status | Evidence |
|------|--------|----------|
| Repository inspection and architecture assessment | Validated | `ARCHITECTURE.md` §1 |
| Documentation structure (15 docs) | Validated | `node scripts/check-docs.mjs` |
| Ten approved decisions recorded | Validated | `DECISIONS.md` ADR-001..010 |
| Unresolved decisions identified | Validated | `progress.md` → Open decisions |
| Roadmap | Validated | `ROADMAP.md` |
| Threat model + acceptance criteria | Validated | `THREAT_MODEL.md`, `CLAUDE.md` Definition of Done |
| CLAUDE.md development rules | Validated | `/CLAUDE.md` |
| progress.md | Validated | `/progress.md` |
| Git repository + local commit | Validated | `git log` |
| Remote push | Validated | `15f8fd4` on `origin/main` |

## Phase 1 units

| Unit | Status | Evidence |
|------|--------|----------|
| 1.1 core-api skeleton, CI, Docker | Validated | `go test` / `go test -race` pass; govulncheck clean; container healthy; endpoints verified with curl |

## Platform capabilities

| Capability | Status |
|-----------|--------|
| core-api service (HTTP skeleton, health, middleware) | Validated (unit 1.1) |
| Local container stack (Docker Engine in WSL2, Compose) | Validated (unit 1.1) |
| CI (docs, vet, race tests, govulncheck, image smoke test) | Implemented — first run verified after push |
| Control-plane DB + migrations | Not started |
| Authentication / MFA / passkeys | Not started |
| Authorization engine | Not started |
| Tenant provisioning and routing | Not started |
| Audit log | Not started |
| Rate limiting | Not started |
| Administration workspaces | Not started |
| AI runtime | Not started |
| Communication gateway | Not started |
| Workflow Studio | Not started |
| Healthcare module | Not started |
| Frontend workspaces | Not started |
| Billing | Not started |
| Observability | Not started |

## Known limitations

- Only the core-api HTTP skeleton exists; everything else beyond ADR-001..010, 017, 018 is Proposed.
- `go test -race` needs cgo, unavailable on the Windows host; it runs in CI and in the Linux container instead.
- `.wslconfig` `instanceIdleTimeout=-1` takes effect after the next WSL restart; until then a `wsl` process must stay open for containers to keep running.
- Repository is inside a OneDrive-synced folder (ADR-016).
