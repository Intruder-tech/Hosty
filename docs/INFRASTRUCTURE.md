# Infrastructure

Status: **Proposed**. Nothing provisioned. No production deployment without explicit authorization.

## Local development (Phase 1)

- **Validated:** Docker Engine 29.1.3 + Compose 2.40.3 run inside WSL2 Ubuntu 26.04 (ADR-017), installed from Ubuntu packages (`docker.io`, `docker-compose-v2`, `docker-buildx`), daemon enabled via systemd, user added to the `docker` group.
- `%UserProfile%\.wslconfig` sets `[general] instanceIdleTimeout=-1`; without it WSL stops the distro (and every container) about 15 s after the last `wsl` process exits. The setting applies after the next `wsl --shutdown` or reboot.
- Compose file: `infrastructure/docker/compose.yaml` (project name `hosty`). Ports bind to `127.0.0.1` only; WSL forwards them to Windows `localhost`.
- Images pinned by version tag (digest pinning in Phase 9).
- Config via environment variables; `.env.example` documents names only.

### Commands (Windows, from repository root)

```powershell
wsl -d Ubuntu --cd . -- docker compose -f infrastructure/docker/compose.yaml up -d --build
wsl -d Ubuntu --cd . -- docker compose -f infrastructure/docker/compose.yaml ps
wsl -d Ubuntu --cd . -- docker compose -f infrastructure/docker/compose.yaml down
curl http://127.0.0.1:8080/healthz
```

Race-enabled tests (needs cgo, so run in the Linux image):

```powershell
wsl -d Ubuntu --cd . -- bash -c 'docker run --rm -v "$PWD/services/core-api":/src -w /src -e GOTOOLCHAIN=local golang:1.26.12 go test -race ./...'
```

### core-api image

Multi-stage build: `golang:1.26.12-alpine` → `gcr.io/distroless/static-debian12:nonroot` (about 16 MB). Runs as non-root with a read-only root filesystem, all capabilities dropped and `no-new-privileges`. `HEALTHCHECK` runs `/core-api healthcheck` against `/healthz`. SIGTERM triggers graceful shutdown (readiness switches to draining, then in-flight requests finish within `CORE_API_SHUTDOWN_TIMEOUT`).

## Environments (Proposed)

`local` → `ci` → `staging` → `production`. Staging mirrors production topology at smaller scale. Production requires explicit launch approval (Phase 10).

## Hosting (Pending)

India region required. Candidates to evaluate: AWS (Mumbai, Hyderabad), Azure (Central/South India), GCP (Mumbai, Delhi), Indian providers. Evaluation criteria: managed PostgreSQL with per-DB isolation and PITR, region-local backups, KMS, egress costs, support for dedicated tenant clusters, compliance attestations.

## CI/CD (Proposed, Phase 1)

`.github/workflows/ci.yml` (unit 1.1). Jobs:

- `docs`: runs `node scripts/check-docs.mjs`.
- `core-api`: `gofmt`, `go vet`, `go test -race`, `govulncheck`.
- `core-api-image`: builds the image, then smoke-tests `/healthz` on a read-only, capability-dropped container.

Workflow token is read-only, actions are pinned to commit SHAs and checkout does not persist credentials.

Planned additions: dependency audit, secret scanning, contract drift check (Phase 2). Deployment pipelines come in Phase 10.

## Observability

Structured JSON logs (`log/slog`) with request id, tenant id (opaque), principal type — never secrets, patient data or prompt contents. OpenTelemetry traces and metrics; Prometheus/Grafana/Loki stack added progressively. Liveness and readiness endpoints on every service.

## Reliability (Phase 9 validation)

Backup policy, restore drills, RPO/RTO targets (Pending numbers), incident response runbook, dependency failure tests.
