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

- Authorized remote: `origin` = `https://github.com/Intruder-tech/Hosty.git`, branch `main` (authorized 2026-12-22). The repository is **public**: never push secrets, customer data or anything not meant to be public.
- Verify every push with `git ls-remote origin main` and check the CI run (`gh run list --limit 1`).
- Conventional commits: `feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`, `ci:`.
- Never commit `.env*` (except `.env.example`), `.claude/settings.local.json`, credentials, keys or customer data.

## Repository layout

Target layout in directive §6 / `docs/ARCHITECTURE.md`. Directories are created only when their unit starts (ADR-011, proposed). Current contents:

```text
CLAUDE.md  README.md  progress.md  go.work  .env.example
.github/workflows/ci.yml
docs/                     architecture, security, database, API, AI, workflows, modules,
                          frontend, billing, infrastructure, roadmap, status, decisions, threat model
infrastructure/docker/    compose.yaml (local stack), postgres/init, openbao/init.sh
scripts/                  check-docs.mjs (documentation integrity check)
packages/contracts/       openapi/platform.yaml (platform API contract), redocly.yaml
services/core-api/        Go modular monolith (cmd/core-api, internal/{app,audit,authz,config,database,health,httpserver,identity,invitation,migrate,org,ratelimit,secrets,tenancy,tenanttest,testdb}, migrations/{controlplane,tenant})
```

## Commands

- Docs check: `node scripts/check-docs.mjs`
- API contract (from `packages/contracts`): `npx --yes @redocly/cli@2.98.0 lint openapi/platform.yaml`. Every new route needs its `platform.yaml` entry (the `internal/app` contract tests fail otherwise).
- core-api (from `services/core-api`): `gofmt -l .`, `go vet ./...`, `go test -count=1 ./...`, `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`
- Integration tests: set `CORE_API_TEST_DATABASE_URL` (see `.env.example`) with the Compose stack running; without it they are skipped.
- Migrations: add `services/core-api/migrations/<set>/NNNNN_name.sql` (forward-only, explicit GRANTs); never edit a pushed migration.
- Race tests and Docker commands: see `docs/INFRASTRUCTURE.md` (Docker runs inside WSL: prefix with `wsl -d Ubuntu --cd . --`).

## Environment notes

- Windows 11; Go toolchain go1.26.12 (auto-selected by `toolchain` directive; system Go is 1.26.5), Node 24.13.0, Python 3.14.2 via `py`, Git 2.52.
- Docker Engine 29.1.3 + Compose 2.40.3 inside WSL2 Ubuntu (ADR-017). No native PostgreSQL; use the Compose stack.
- Repo is under OneDrive; moving it out is recommended (ADR-016).
