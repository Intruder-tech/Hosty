# Security

Status: **Approved requirements** — nothing implemented. Threat analysis in `THREAT_MODEL.md`.

## Principles

1. Default deny. Every request is unauthorized until a policy decision allows it.
2. Backend authorization only. Frontend visibility never substitutes for a server check.
3. Tenant context comes from the authenticated principal and is re-validated on every request.
4. Platform governance is centralized: organization admins assign roles inside platform policy, never change enforcement.
5. Least privilege for humans, AI employees and services; short-lived credentials.
6. Untrusted input includes model output, retrieved documents, inbound messages and webhook bodies.
7. Fail closed for security-critical and financially sensitive operations.

## Identity classes

Platform administrator · Organization owner · Organization administrator · Branch administrator · Department manager · Human employee · AI employee · Customer · Internal service identity.

Platform administrator identities live in a separate realm (separate login surface, separate session cookie scope, mandatory phishing-resistant MFA). Proposed: platform admin app served on a separate origin.

## Required controls (implementation phase)

| Control | Phase |
|---------|-------|
| Password hashing (Argon2id), session lifecycle, revocation | 1 |
| Mandatory MFA for privileged identities (TOTP first, passkeys/WebAuthn) | 1 |
| RBAC + ABAC, resource-level checks, default deny | 1 |
| Scoped API tokens, short-lived service credentials | 1 |
| Tenant-scoped DB credentials via secret store | 1 |
| Tamper-evident audit trail (ADR-015) | 1 |
| Distributed rate limiting (see below) | 1 |
| Privileged action re-verification (step-up auth) | 2 |
| AI action pipeline (`AI_ENGINE.md`) | 3 |
| Signed webhook verification, replay protection | 4 |
| Module signing and sandboxing | Later (post-MVP) |
| Independent security review, pentest | 9 |

## Rate limiting (Approved requirement, thresholds Pending)

Dimensions: global, IP/network risk, auth attempts, organization, user, API credential, endpoint, AI employee, model consumption, tool invocations, workflow executions, concurrent jobs, channels, storage/compute, financial expenditure.

Mechanism: atomic counters / token buckets in Valkey (Lua scripts for atomicity). Per-endpoint failure mode documented: auth, payments, AI spend, outbound messages **fail closed** when the limiter backend is unavailable; read-only low-risk endpoints may degrade to a local in-process limiter. Backpressure, bounded retries with jitter, circuit breakers, timeouts and concurrency caps on every outbound dependency.

Production thresholds will be set from load tests and provider limits; none are invented here.

## Secrets

- No secrets in git, ever. `.env` files are git-ignored; only `.env.example` with placeholder names is committed.
- Production secrets live in OpenBao (or an approved equivalent). Tenant DB credentials are per-tenant and rotatable.
- Logs must never contain secrets, tokens, patient data or full prompt contents.

## Platform admin access to tenant data

Purpose-limited, time-boxed, explicitly approved, fully audited "break-glass" access. No standing access.

## Compliance (Pending validation — legal review required before real patient data)

To validate with qualified counsel: Digital Personal Data Protection Act 2023 and its Rules; CERT-In directions (incident reporting, log retention); Telemedicine Practice Guidelines; applicable state Clinical Establishments rules; ABDM requirements if integrating ABHA; TRAI DLT rules for commercial SMS; Meta WhatsApp Business policies. This list is a starting point, not legal advice.
