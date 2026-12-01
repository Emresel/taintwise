# Playbook: business-logic — Business logic flaws

**Pre-scan rules:** none (pattern-blind) · **CWE:** 840, 841, 20, 1284, 639, 799 · **OWASP:** A04

## What these are (and are not)

They **are** abuses of legitimate features where each line of code is "secure" but
the rules of the domain can be broken: paying less, getting more, skipping steps,
doing things more times than allowed, or doing them as someone else.

They are **not** injection, XSS, missing auth on a route, or generic hardening —
those belong to other playbooks. Overlap with `race-conditions.md` is expected:
report timing-dependent issues there.

## Phase 1 — Threat model the domain

Read `.taintwise/map.md` and the core models/services. Write down: what has value
(money, credits, stock, seats, votes, quotas, reputation, access), who are the
actors (anonymous, user, seller, admin, partner, webhook), and the state machines
(order: cart → pending → paid → shipped → refunded). Then generate concrete attack
scenarios using the categories below — only those that fit this app.

## Categories

1. **Price & payment manipulation** — price/total/currency/discount/tax/shipping
   taken from the client; amount in the payment intent ≠ order total; currency
   mismatch; free-order edge cases; trusting client-side "payment succeeded";
   webhook not verified or not tied to the right order.
2. **Quantity & numeric limits** — negative/zero/fractional quantities, integer
   overflow, float money, rounding per item, max-per-order not enforced server-side.
3. **Workflow bypass** — calling a later step directly (confirm without pay, ship
   without approval, publish without review, skip email/phone/KYC verification),
   state transitions not validated, re-entering completed steps.
4. **Coupons, discounts, vouchers** — reuse beyond limit, stacking, applying after
   price change, applying to excluded items, guessable codes, per-user limits keyed
   on changeable attributes.
5. **Refunds & chargebacks** — refund more than paid, refund after use/consumption,
   refund to a different method, partial refunds that exceed total, keeping benefits
   after refund.
6. **Rewards, referrals, loyalty** — self-referral, fake accounts, points for
   cancelled orders, earning on refunded purchases, transferring points across users.
7. **Subscriptions & entitlements** — premium features checked only in UI, downgrade
   keeps access, trial reset via new account/email aliasing, seat limits, plan
   changes without payment, entitlement cached after cancellation.
8. **Auctions & bidding** — bidding after close, retracting, shill bidding, minimum
   increment bypass, reserve price exposure.
9. **Inventory & stock** — overselling, holding stock without paying (cart
   reservation abuse), negative stock.
10. **Time & dates** — client-supplied timestamps/time zones, expired offers still
    accepted, booking in the past, timezone gaps, deadlines enforced client-side.
11. **Transfers & balances** — transfer to self, negative amounts, missing balance
    check, double-entry not atomic, currency conversion rounding abuse.
12. **Invites, sharing & roles** — accepting invites meant for another email,
    inviting into other orgs, role elevation via invite parameters, removing the last owner.
13. **Rate & quota limits** — per-user limits bypassed by multiple accounts, API keys,
    or parallelism; limits keyed on spoofable headers.

## Phase 2 — Verify each scenario

For each scenario, read the concrete code path and decide: does the server enforce
the rule (validation, recomputation, state check, DB constraint, transaction)?
Record the exact request sequence that breaks it.

## Phase 3 — Report

Logic findings need: preconditions, step-by-step requests, the unfair outcome, and
business impact. Use `likely` when one step depends on external systems (payment
provider behavior). Do not report "theoretical" scenarios without a code path.

## Severity

Direct financial loss or free paid goods → high/critical. Entitlement bypass →
medium/high. Abuse needing many accounts with small gain → low/medium.
