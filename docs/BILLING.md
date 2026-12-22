# Billing

Status: **Approved** model (ADR-009), **Proposed** design. Implementation: Phase 8 (entitlement checks earlier where needed). No prices defined.

## Capabilities

Subscription plans · resource allowances · usage metering · AI consumption · communication consumption · workflow usage · workforce capacity · premium modules · dedicated runtime charges · credit balances · entitlements · invoices · payment reconciliation · revenue and cost reporting · budget controls and spend ceilings.

## Design rules

- Two layers: **usage events** (append-only, per tenant, idempotent by event id) and **ledger transactions** (finalized, double-entry, immutable; corrections are reversing entries).
- Integer minor units (`bigint` paise for INR) + currency code. No floating point anywhere in authoritative calculations.
- Payment webhooks: signature verification, replay protection, idempotent processing, reconciliation job against provider reports.
- Spend ceilings enforced before cost-incurring actions (AI calls, outbound messages); fail closed when the budget service is unavailable.
- Entitlements cached but authoritative in control plane.

## Pending

- Payment provider (India: candidates include Razorpay, Cashfree, Stripe India — validate RBI rules for recurring payments/e-mandates).
- GST invoicing requirements.
- Plan structure and prices (never invented in code).
