# Frontend

Status: **Approved** requirements, **Proposed** stack (validate before installing). Nothing implemented. No frontend work in Phase 0.

## Applications

| App | Path | Audience | Notes |
|-----|------|----------|-------|
| Platform Control Center | `apps/platform-admin` | Platform admins | Separate origin and deployment from org-facing apps |
| Organization Command Center | `apps/organization-admin` | Org/branch/department admins | |
| Employee Workspace | `apps/employee-workspace` | Human employees | Approvals, human takeover |
| Customer Experience | `apps/customer-workspace` | Customers/patients | Mobile-first |

## Stack (Proposed)

Next.js (App Router), TypeScript strict, Tailwind CSS, shadcn/ui, React Flow (workflows), React Grid Layout or validated equivalent (dashboards). Shared UI in `packages/ui`, generated API client in `packages/api-client`.

## Design language (Approved)

Obsidian foundation · black/white/neutral gray palette · modular bento layouts · clean typography · responsive desktop and mobile · custom SVG icons · purposeful motion · accessible (WCAG 2.2 AA target) · no static emojis · no decorative noise · no horizontal overflow.

## Rules

- Frontend hides what users cannot do, but the backend is the only authority.
- Use real backend contracts; no disconnected demo screens presented as features.
- Security indicators and mandatory alerts cannot be removed by dashboard customization.
- Validate mobile and desktop layouts for every screen.
