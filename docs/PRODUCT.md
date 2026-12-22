# Product

Status: **Approved requirement** (scope) — no features implemented yet.

## What it is

A multi-tenant **AI Business Operating System**. Organizations deploy and govern an **AI workforce**: AI employees with their own identity, role, permissions, budgets, schedule, channels and audit history, working alongside human staff. The work runs through the platform's own workflow engine, communication gateway and industry modules.

Working name: *Universal AI Business Operating System* (final product name is a pending decision).

## What it is not

- Not a conventional chatbot.
- Not an n8n wrapper (n8n is optional, peripheral infrastructure; see `WORKFLOWS.md`).
- Not a healthcare-only management application. Healthcare is the **first industry module**.

## Users and workspaces

| Workspace | Users | Purpose |
|-----------|-------|---------|
| Platform Control Center | Platform administrators | Tenant lifecycle, security governance, module registry, billing operations |
| Organization Command Center | Org owners/admins, branch admins, department managers | Workforce (human + AI), permissions, workflows, channels, reporting |
| Employee Workspace | Human employees | Daily operations, approvals, human takeover of AI conversations |
| Customer Experience | Customers (e.g. patients) | Self-service, chat, bookings, communication preferences |

## First commercial vertical: healthcare (India-first)

Clinic/branch management, doctor availability, patient registration, appointment booking/cancellation/rescheduling, waiting lists, reminders, AI receptionist, human receptionist workspace, communication history, operational reporting, billing integration.

Hard limits: no autonomous diagnosis, prescription or treatment decisions; emergency escalation; human clinical supervision. See `MODULES.md`.

## Commercial model

Subscription + usage-based hybrid. Prices are **not defined** (pending decision). See `BILLING.md`.

## Pending product decisions

- Product name and brand.
- Launch customer profile (single clinic vs multi-branch hospital group).
- Initial channel priority after web chat (WhatsApp vs voice vs SMS).
- Pricing and plan structure.
