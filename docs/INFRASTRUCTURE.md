# Infrastructure

Status: **Proposed**. Nothing provisioned. No production deployment without explicit authorization.

## Local development (Phase 1)

- **Validated:** Docker Engine 29.1.3 + Compose 2.40.3 run inside WSL2 Ubuntu 26.04 (ADR-017), installed from Ubuntu packages (`docker.io`, `docker-compose-v2`, `docker-buildx`), daemon enabled via systemd, user added to the `docker` group.
- `%UserProfile%\.wslconfig` (validated 2026-12-22):
  - `[general] instanceIdleTimeout=-1`: without it, WSL stops the distro and every container about 15 s after the last `wsl` process exits.
  - `[wsl2] memory=4GB`, `swap=2GB`: caps the VM, which by default takes 50% of host RAM. On the 16 GB dev machine, the running stack measured about 1.7 GB for `vmmemWSL`, including page cache; containers use core-api ~11 MB and postgres ~42 MB.
  - Changes apply after `wsl --shutdown` or a reboot.
  - To free the memory entirely, run `wsl --shutdown`; the next `wsl` command restarts Docker and the stack (`restart: unless-stopped`).
- Compose file: `infrastructure/docker/compose.yaml` (project name `hosty`). Ports bind to `127.0.0.1` only; WSL forwards them to Windows `localhost`.
- Images pinned by version tag (digest pinning in Phase 9).
- Config via environment variables; `.env.example` documents names only.

### Local stack (unit 1.2)

| Service | Image | Role |
|---------|-------|------|
| `postgres` | `postgres:18.7-alpine` | Control-plane database and local tenant cluster; data in volume `pgdata`; read-only root FS with tmpfs for socket and `/tmp`; bootstrap scripts create the control-plane roles and `control_plane` (`01`), and the non-superuser `tenant_provisioner` (`02`, unit 1.8) |
| `core-api-migrate` | core-api image, `migrate` command | One-shot job; runs migrations as `cp_migrator`; must exit 0 before `core-api` starts |
| `openbao` | `openbao/openbao:2.7.4` | Secret store in dev mode (in memory, unsealed, KV v2 at `secret/`), port 8200 on 127.0.0.1 |
| `openbao-init` | `openbao/openbao:2.7.4` | One-shot job (`openbao/init.sh`): AppRole and read-only policy for core-api, writes `core-api/control-plane-db` and `core-api/mfa` from `.env`, puts the role id and secret id in volume `openbao-approle` |
| `valkey` | `valkey/valkey:9.2.2-alpine` | Shared rate-limit state (unit 1.10). Password auth (`VALKEY_PASSWORD`, written to a config file on tmpfs, never on the command line); no persistence; `maxmemory 64mb` with `noeviction`, so memory pressure makes fail-closed limits refuse instead of resetting buckets; non-root, read-only root FS, no capabilities. Host port **6380** (6379 is often taken by a native Redis/Valkey) |
| `core-api` | core-api image | Server as runtime role `cp_app`; reads its database password, the MFA key, the provisioner password and the Valkey password from OpenBao, so its environment holds no credential. Provisions tenant databases on the same PostgreSQL server (`CORE_API_TENANT_CLUSTER_URL`) |

First-time setup: create `infrastructure/docker/.env` from `infrastructure/docker/.env.example` with random values. For example, from WSL: `{ for k in POSTGRES_PASSWORD CP_MIGRATOR_PASSWORD CP_APP_PASSWORD TENANT_PROVISIONER_PASSWORD VALKEY_PASSWORD OPENBAO_DEV_ROOT_TOKEN; do echo "$k=$(openssl rand -hex 24)"; done; echo "MFA_ENCRYPTION_KEY=$(openssl rand -base64 32)"; } > infrastructure/docker/.env`. An existing file needs only the missing lines appended (`OPENBAO_DEV_ROOT_TOKEN` since unit 1.7, `TENANT_PROVISIONER_PASSWORD` since unit 1.8, `VALKEY_PASSWORD` since unit 1.10). On an existing volume, also create the provisioner role once (idempotent): `wsl -d Ubuntu --cd . -- docker compose -f infrastructure/docker/compose.yaml exec postgres sh /docker-entrypoint-initdb.d/02-tenant-provisioner.sh`. `CP_APP_PASSWORD` and `MFA_ENCRYPTION_KEY` go only to `openbao-init`, which stores them in OpenBao on every start (the dev server forgets everything when it stops); core-api refuses to start without them. Changing the MFA key invalidates enrolled authenticators. Passkeys default to RP ID `localhost` and origin `http://localhost:3000` (the future local admin app); override with `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGINS` in `.env`. The file is git-ignored. The bootstrap script runs only on an empty volume; after changing passwords, recreate the volume (`down -v`) — this deletes local data.

Integration tests use `CORE_API_TEST_DATABASE_URL` (a role able to create databases and roles). They create and drop throwaway `test_*` databases and `app_*` roles and are skipped when the variable is unset. CI uses an ephemeral PostgreSQL service with a per-run throwaway password; password authentication (not trust) is required so the rotation test can see a retired password refused. The OpenBao integration test needs `CORE_API_TEST_OPENBAO_ADDR` and `CORE_API_TEST_OPENBAO_TOKEN` (a dev server's root token; locally `http://127.0.0.1:8200` and `OPENBAO_DEV_ROOT_TOKEN`); it creates and removes its own policy, AppRole and `test-*` secrets. CI runs an OpenBao dev service for it.

> On Windows, `wsl.exe` re-parses command lines; run multi-step Docker commands from a script file (`wsl -d Ubuntu -- bash script.sh`) instead of inline `bash -c` with `$VARS`.

### Commands (Windows, from repository root)

```powershell
wsl -d Ubuntu --cd . -- docker compose -f infrastructure/docker/compose.yaml up -d --build
wsl -d Ubuntu --cd . -- docker compose -f infrastructure/docker/compose.yaml ps
wsl -d Ubuntu --cd . -- docker compose -f infrastructure/docker/compose.yaml down
curl http://127.0.0.1:8080/healthz
```

Manage platform admins (runs as the schema owner; the password is read from the first line of stdin):

```powershell
wsl -d Ubuntu --cd . -- docker compose -f infrastructure/docker/compose.yaml run --rm -T core-api-migrate admin create -email ops@example.com
# actions: create | set-password | disable | enable | reset-mfa  (all but create revoke the admin's sessions;
# reset-mfa deletes the admin's authenticator, recovery codes and passkeys so they enroll again at next login)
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
- `core-api`, continued: integration tests against an ephemeral PostgreSQL 18.7 service container.
- `compose-stack`: generates throwaway passwords, starts the full Compose stack with `--wait`, and checks that `/readyz` reports `control_plane_db: ok`.

Workflow token is read-only, actions are pinned to commit SHAs and checkout does not persist credentials.

Planned additions: dependency audit, secret scanning, contract drift check (Phase 2). Deployment pipelines come in Phase 10.

## Observability

Structured JSON logs (`log/slog`) with request id, tenant id (opaque), principal type — never secrets, patient data or prompt contents. OpenTelemetry traces and metrics; Prometheus/Grafana/Loki stack added progressively. Liveness and readiness endpoints on every service.

## Reliability (Phase 9 validation)

Backup policy, restore drills, RPO/RTO targets (Pending numbers), incident response runbook, dependency failure tests.
