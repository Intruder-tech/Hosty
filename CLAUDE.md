# CLAUDE.md

Persistent development instructions for this repository. Read before every task.

## Project

Multi-tenant **Universal AI Business Operating System** with independently configurable AI employees. Healthcare is the first industry module; the core stays industry-independent. Full context: `docs/PRODUCT.md`, `docs/ARCHITECTURE.md`.

## Binding decisions

ADR-001..010 in `docs/DECISIONS.md` are approved and must not be changed without explicit owner approval. Proposed ADRs are not binding until approved.

## Development loop (every task)

DISCOVER → PLAN → VALIDATE → IMPLEMENT → TEST → SECURITY REVIEW → FIX → VERIFY → DOCUMENT → UPDATE PROGRESS → COMMIT → PUSH

- Work in the smallest complete logical unit. Do not implement a whole phase in one pass.
- Inspect existing code before creating or modifying files. Preserve working implementations unless replacement is approved.
- Validate against approved ADRs; ask only for consequential or irreversible decisions.
- Do not retry the same failing approach without changing it; stop and report genuine blockers.
- Verify real behavior (run it), not just compilation.

## Progress tracking (mandatory)

- At the end of **every logical unit**: update the unit row in `progress.md` and the matching rows in `docs/IMPLEMENTATION_STATUS.md`.
- At the end of **every phase**: update the phase overview row (status, date, commit), the "Current phase units" table for the next phase, blockers, open decisions, and append a dated entry to the Log.
- The `progress.md` update is part of the same commit as the work it describes. A phase is not complete if `progress.md` is stale.
- `node scripts/check-docs.mjs` must pass before every commit.

## Definition of done (per logical unit)

- Functional requirements implemented; no placeholder presented as complete.
- Relevant tests pass (unit, integration, authorization, tenant isolation, regression) — output actually observed.
- Authorization enforced server-side; default deny.
- Tenant isolation verified where applicable.
- Error handling, timeouts and resource limits implemented.
- No secrets or sensitive data in code, logs, fixtures or commits.
- Docs reflect actual behavior; `progress.md` updated.
- No unrelated changes or regressions.
- Verified local commit exists; authorized push succeeded (when authorized).

## Hard rules

- Never hardcode credentials, production endpoints, tenant ids or secrets. Use env vars and the secret store; commit only `.env.example`.
- Never trust a tenant id from the client; derive from the authenticated principal.
- Never let AI output act directly: all AI actions go through the pipeline in `docs/AI_ENGINE.md`.
- Never use floating point for money; integer minor units.
- No autonomous diagnosis, prescription or treatment logic in healthcare features.
- No destructive operations, force-pushes, history rewrites or production deploys without explicit authorization.
- No sub-agents or parallel agents unless explicitly requested.
- Do not install the full proposed stack up front; add a component only in the unit that needs it, after checking compatibility.
- Use official documentation for uncertain APIs. Never fabricate dependencies, APIs, benchmarks or test results.
- Keep communication concise.

## Git

- Branch: `main` (local). Remote: **not authorized yet** — do not push until the owner provides repository URL and branch, then record them here.
- Conventional commits: `feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`, `ci:`.
- Never commit `.env*` (except `.env.example`), `.claude/settings.local.json`, credentials, keys or customer data.

## Repository layout

Target layout in directive §6 / `docs/ARCHITECTURE.md`. Directories are created only when their unit starts (ADR-011, proposed). Current contents:

```text
CLAUDE.md  README.md  progress.md
docs/      architecture, security, database, API, AI, workflows, modules, frontend,
           billing, infrastructure, roadmap, status, decisions, threat model
scripts/   check-docs.mjs (documentation integrity check)
```

## Commands

- Docs check: `node scripts/check-docs.mjs`

## Environment notes

- Windows 11; Go 1.26.5, Node 24.13.0, Python 3.14.2 via `py` (no `python` alias), Git 2.52.
- Docker and PostgreSQL not installed (blocker for unit 1.2).
- Repo is under OneDrive; moving it out is recommended (ADR-016).
