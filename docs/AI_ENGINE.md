# AI Engine

Status: **Approved** requirements, **Proposed** design. Nothing implemented. Implementation: Phase 3.

## Components

Model provider registry · model routing engine · prompt management (versioned) · conversation context manager · knowledge retrieval (pgvector, tenant DB) · AI employee runtime · tool registry · tool authorization gateway · memory management · structured output validation · cost/token metering · fallback/retry policies · human escalation · execution tracing · evaluation framework.

## Placement

- `services/ai-runtime` (Python, FastAPI): model adapters, prompt assembly, retrieval, structured output parsing.
- `core-api` (Go): AI employee records, permissions, budgets, **tool authorization gateway** and execution of actions. The AI runtime never touches databases or external systems directly; it proposes actions to core-api.

## Provider independence

- Adapter interface per capability (chat, embeddings, speech). Business logic references model **profiles** (e.g. `reasoning-high`, `fast-cheap`), not vendor model ids.
- Routing inputs: task type, latency budget, cost budget, data sensitivity class, **approved processing regions** for the tenant.
- Fallback only to providers approved for the same sensitivity class and region. If none, fail and escalate; never downgrade data protection.

## AI employee model

Unique service identity · owning organization · role and responsibilities · versioned instructions · approved model profile · knowledge scope · isolated memory · authorized tools · resource permissions · channels · working schedule · execution budgets · approval requirements · lifecycle state (draft, deployed, suspended, retired) · metrics · audit history.

Autonomy levels (Proposed): L0 Observer · L1 Assistant · L2 Supervised operator · L3 Autonomous within pre-authorized limits · L4 Autonomous coordinator within enforced policies. Levels only *restrict*; they never grant authority beyond backend permissions. An AI employee cannot change its own permissions, security policies, or delegate actions the delegate is not itself authorized for.

## Action pipeline (Approved)

```text
Proposal → structured input validation → identity + tenant verification
→ tool/resource authorization → risk + budget evaluation
→ human approval (if required) → authorized execution
→ result validation → audit record → response generation
```

- Parameters validated against the tool's JSON Schema in core-api, independent of the model.
- Idempotency key per state-changing action.
- No unrestricted shell, SQL or network access for AI-generated instructions. Tools are narrow, typed, pre-registered operations.

## Prompt-injection controls (layered)

1. Retrieved/external content passed as data with provenance, never merged into system instructions.
2. Tool authorization independent of model output (the model cannot "talk its way" into permissions).
3. High-risk tools require human approval regardless of autonomy level.
4. Retrieval filtered by tenant and knowledge scope **before** ranking.
5. Output validation and egress filtering (no cross-tenant identifiers, no secrets).
6. Evaluation suite with injection test cases (Phase 3 acceptance).

## Healthcare limits

No diagnosis, prescription or treatment decisions. Emergency keywords/intents trigger escalation and display of emergency guidance. See `MODULES.md`.
