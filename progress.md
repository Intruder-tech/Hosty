# Progress

Single-page progress tracker. **Updated at the end of every logical unit and every phase** as a mandatory step of the development loop (see `CLAUDE.md` → "Progress tracking"). Detailed per-capability status: `docs/IMPLEMENTATION_STATUS.md`.

Last updated: 2026-12-22 · Current phase: **Phase 0 complete (local)** · Next: **Phase 1, unit 1.1 — awaiting approval**

## Phase overview

| Phase | Name | Status | Completed | Commit |
|-------|------|--------|-----------|--------|
| 0 | Repository and architecture foundation | Complete (local), push blocked | 2026-12-22 | see `git log --oneline -- progress.md` |
| 1 | Core backend foundation | Not started — awaiting approval | — | — |
| 2 | Administration | Not started | — | — |
| 3 | AI runtime | Not started | — | — |
| 4 | Communication | Not started | — | — |
| 5 | Workflow Studio | Not started | — | — |
| 6 | Healthcare | Not started | — | — |
| 7 | Adaptive workspaces | Not started | — | — |
| 8 | Billing | Not started | — | — |
| 9 | Production hardening | Not started | — | — |
| 10 | Controlled launch | Not started | — | — |

Status values: Not started · In progress · Complete (local) · Complete (pushed) · Blocked.

## Current phase units

Phase 1 units (from `docs/ROADMAP.md`):

| Unit | Scope | Status |
|------|-------|--------|
| 1.1 | core-api skeleton, config, logging, health, CI | Proposed next |
| 1.2 | PostgreSQL + control-plane migrations | Blocked: Docker/PostgreSQL not installed |
| 1.3 | Platform-admin authentication + sessions | Not started |
| 1.4 | MFA (TOTP, passkeys) | Not started |
| 1.5 | Authorization core (default deny) | Not started |
| 1.6 | Tamper-evident audit log | Not started |
| 1.7 | Secret store integration | Not started |
| 1.8 | Tenant provisioning | Not started |
| 1.9 | Tenant routing + isolation tests | Not started |
| 1.10 | Distributed rate limiting | Not started |

## Blockers

| # | Blocker | Affects | Needed from |
|---|---------|---------|-------------|
| B-1 | No authorized git remote/branch | Push for every phase | Owner: repository URL + branch |
| B-2 | Docker / PostgreSQL not installed locally | Unit 1.2 onward | Owner: install Docker Desktop, Podman, or native PostgreSQL |

## Open decisions

| # | Decision | Needed by |
|---|----------|-----------|
| D-1 | Approve proposed ADR-011..016 (`docs/DECISIONS.md`) | Unit 1.1 |
| D-2 | Move repo out of OneDrive (ADR-016) | Before unit 1.1 (recommended) |
| D-3 | Migration tool (ADR-013) | Unit 1.2 |
| D-4 | Identity approach: build on vetted libraries vs adopt identity server (e.g. Ory Kratos, Zitadel, Keycloak) | Unit 1.3 |
| D-5 | Production hosting provider and India region | Phase 2 (before staging) |
| D-6 | AI model providers approved per data class and region | Phase 3 |
| D-7 | Communication providers (WhatsApp Cloud API vs BSP, SMS with DLT, voice) | Phase 4 |
| D-8 | n8n commercial licensing (only if exposed to customers) | Phase 5 |
| D-9 | Payment provider, GST invoicing, plans and prices | Phase 8 |
| D-10 | Legal/compliance review (DPDP Act and Rules, CERT-In, telemedicine, ABDM) | Before any real patient data |
| D-11 | Product name; software license (proprietary assumed) | Before public release |

## Log

### 2026-12-22 — Phase 0

- Inspected workspace: empty except `.claude/settings.local.json`; no git repo; Go 1.26.5, Node 24.13.0, Python 3.14.2, Git 2.52; no Docker or PostgreSQL.
- Created `docs/` (15 documents), root `CLAUDE.md`, `README.md`, `progress.md`, `.gitignore`, `.gitattributes`, `scripts/check-docs.mjs`.
- Recorded ADR-001..010 (approved) and ADR-011..016 (proposed).
- Initialized git repository on branch `main`; committed locally. Push not performed (no authorized remote).
