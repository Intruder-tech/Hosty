# Infrastructure

Status: **Proposed**. Nothing provisioned. No production deployment without explicit authorization.

## Local development (Phase 1)

- Docker + Docker Compose for PostgreSQL (and later Valkey, OpenBao dev mode). **Blocker:** Docker is not installed on the current dev machine. Alternatives: Docker Desktop, Podman, or a native PostgreSQL install.
- Compose files in `infrastructure/docker/`. Images pinned by version (digest pinning in Phase 9).
- Config via environment variables; `.env.example` documents names only.

## Environments (Proposed)

`local` → `ci` → `staging` → `production`. Staging mirrors production topology at smaller scale. Production requires explicit launch approval (Phase 10).

## Hosting (Pending)

India region required. Candidates to evaluate: AWS (Mumbai, Hyderabad), Azure (Central/South India), GCP (Mumbai, Delhi), Indian providers. Evaluation criteria: managed PostgreSQL with per-DB isolation and PITR, region-local backups, KMS, egress costs, support for dedicated tenant clusters, compliance attestations.

## CI/CD (Proposed, Phase 1)

GitHub Actions: lint, test, `go vet`, `govulncheck`, dependency audit, secret scanning, contract drift check, docs check (`node scripts/check-docs.mjs`). Deployment pipelines added in Phase 10.

## Observability

Structured JSON logs (`log/slog`) with request id, tenant id (opaque), principal type — never secrets, patient data or prompt contents. OpenTelemetry traces and metrics; Prometheus/Grafana/Loki stack added progressively. Liveness and readiness endpoints on every service.

## Reliability (Phase 9 validation)

Backup policy, restore drills, RPO/RTO targets (Pending numbers), incident response runbook, dependency failure tests.
