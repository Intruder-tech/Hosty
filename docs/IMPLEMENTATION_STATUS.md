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
| Remote push | **Blocked** | No remote/branch authorized yet |

## Platform capabilities

| Capability | Status |
|-----------|--------|
| core-api service | Not started |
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

- No code exists; all architecture beyond ADR-001..010 is Proposed, not validated.
- Docker and PostgreSQL are not installed on the development machine.
- Repository is inside a OneDrive-synced folder (ADR-016).
