# Playbook: logic

**Hotspot categories:** none (no pattern can find these) · **CWEs:** 840, 841, 362, 367, 20, 1284

Bugs where every line is "safe" but the rules of the business can be broken.
Read the domain first: what is valuable here (money, credits, seats, votes,
invitations, inventory, quotas, reputation)?

## Questions to ask per valuable action

- **Trusting the client:** price, total, discount, currency, quantity, user ID,
  role, plan or "paid" flag taken from the request instead of recomputed server-side.
- **Number handling:** negative quantities/amounts, zero, huge values (overflow),
  floats for money, rounding exploited by many small transactions, currency mix-ups.
- **Workflow order:** can step 3 be called without step 2 (checkout without payment,
  shipping without verification, publishing without approval)? Are state transitions
  validated server-side (`pending → paid` only via the payment webhook)?
- **Race conditions (TOCTOU):** check-then-act without a transaction/lock/unique
  constraint — redeeming a coupon twice, double withdrawals, exceeding limits by
  parallel requests, signup with the same email twice. Look for `find` → `if` →
  `update` sequences outside a transaction or without `SELECT ... FOR UPDATE` /
  atomic increments.
- **Replay & idempotency:** payment/webhook handlers without signature checks or
  idempotency keys; one-time tokens not invalidated.
- **Limits:** free-tier quotas enforced only in the UI; rate limits keyed by
  spoofable headers (`X-Forwarded-For`).
- **Invites, referrals, sharing:** self-referral, inviting yourself into other
  orgs, accepting an invite meant for another email.
- **Webhooks:** Stripe/GitHub/etc. signatures verified with the raw body and
  a constant-time compare? Event fetched back from the provider?

## Evidence

Logic findings need an explicit scenario: preconditions, request sequence and
the resulting unfair outcome. Prefer `likely` unless every step is visible in code.
