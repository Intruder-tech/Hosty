# Workflow Studio

Status: **Approved** requirements (ADR-005), **Proposed** design. Implementation: Phase 5.

## Authoring modes

1. Manual visual construction (React Flow, after integration validation).
2. Natural-language generation (AI produces a draft definition).
3. Reusable industry templates (shipped by modules).

All three produce the **same** versioned JSON definition validated by the same schema.

## Node categories

Triggers · Conditions · Actions · AI operations · Human approvals · Delays · Schedules · Branches · Iterations · Sub-workflows · Error handlers.

Actions may only reference tools registered in the tool registry and permitted for the tenant. No arbitrary code nodes.

## Lifecycle

```text
Draft → Validate → Simulate → Approve → Publish → Execute → Monitor → Version or Rollback
```

- Published versions are immutable. Edits create a new draft version.
- Validation: schema, graph checks (reachability, no unbounded loops without iteration limits), tool permission checks, budget estimates.
- AI-generated workflows always go through Validate and Approve; they cannot publish themselves.

## Execution (Proposed: Temporal)

Durable execution, cancellation, retries with bounded policies, timeouts, idempotency keys per action, compensation steps, execution budgets (steps, wall time, cost). Workflow workers run with per-execution scoped credentials. Temporal integration requirements (persistence DB, namespaces per tenant vs shared with tenant search attributes) are **Pending** validation.

## n8n boundaries (Approved)

Optional infrastructure only.

Permitted: integration prototyping, internal ops automation, non-critical notifications, external system sync, early healthcare workflow validation.

Prohibited: core authentication, tenant isolation, security enforcement, financial ledger, primary AI employee runtime, critical appointment consistency, core authorization, production DB administration.

n8n talks only to restricted, authenticated, rate-limited APIs; never direct production DB access. **Licensing:** n8n is distributed under the Sustainable Use License; embedding, white-labeling or exposing it to customers requires validating commercial terms first (Pending).
