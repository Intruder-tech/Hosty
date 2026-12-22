# Modules

Status: **Approved** model (ADR-006), **Proposed** contract. Nothing implemented.

## Module contract (manifest)

Each module declares: id and semantic version · platform compatibility range · dependencies · data schemas · tenant DB migrations · required permissions · API extensions · event contracts (published/consumed) · AI employee templates · workflow templates · dashboard extensions · policy extensions · lifecycle hooks (install, enable, upgrade, disable, uninstall).

Rules:

- A module touches only its own tables and other domains' public interfaces.
- Migrations are namespaced per module and tracked per tenant.
- Permissions requested by a module are granted by platform policy, not self-assigned.

## Distribution stages

1. Internal platform modules (MVP — only stage implemented).
2. Approved development partners.
3. Private organization-specific modules.
4. Verified public marketplace.

External modules later require signed packages, sandboxing, permission declarations, compatibility checks and emergency revocation. No unrestricted marketplace in MVP.

## Healthcare module (first module, Phase 6)

Capabilities: clinics/branches, doctor profiles and availability, patient registration, appointment scheduling/cancel/reschedule, waiting lists, reminders, AI receptionist, human receptionist workspace, communication history, operational reporting, billing integration.

Non-negotiables:

- Internal appointment engine is the source of truth; external calendars are optional sync targets.
- Double-booking prevented by DB constraints (exclusion constraint on doctor + time range), transactions and idempotency, plus application checks.
- Patient identity verification and consent records before sharing or changing patient data.
- No autonomous diagnosis, prescription generation or treatment decisions. Clinical actions require qualified human supervision.
- Emergency escalation policy with clear AI interaction disclaimers.
- Legal/compliance validation before any real patient data is processed (see `SECURITY.md`).
