# Playbook: race-conditions — Concurrency & TOCTOU

**Pre-scan rules:** none · **CWE:** 362, 367, 366, 1223

## It is a race when

A check and the action it protects are not atomic, so parallel requests (or a
request racing a background job) pass the check multiple times:

- Redeem coupon/gift card/invite once → redeemed N times.
- Withdraw/transfer with balance check → overdraft.
- "One per user" actions (vote, like, trial, signup bonus, referral) → many.
- Rate limits / OTP attempt counters read-then-write → bypass.
- Stock reservation → oversell.
- File checks then use (`exists` then `open`), temp files with predictable names.
- Unique constraints enforced only in code (duplicate accounts with the same email
  → account takeover in some flows).

## It is not when

- The operation is a single atomic statement (`UPDATE accounts SET balance =
  balance - :x WHERE id = :id AND balance >= :x` and the affected row count is checked).
- A DB unique constraint / conditional write prevents duplicates
  (`INSERT ... ON CONFLICT DO NOTHING`, DynamoDB `ConditionExpression`,
  Mongo `findOneAndUpdate` with the condition in the filter).
- Proper locking: `SELECT ... FOR UPDATE` inside a transaction, serializable
  isolation with retries, advisory/distributed locks (Redis `SET NX` with TTL and
  correct release), optimistic locking with a version column, idempotency keys.

## Patterns to hunt

```
x = find(...)            # read
if x.used / balance < n: # check
    error
x.used = True / balance -= n
save(x)                  # write — separate statement, no lock, no transaction
```

ORM equivalents: Django `obj = Model.objects.get(); obj.count += 1; obj.save()`
(use `F()` / `select_for_update`), Mongoose `findOne` → modify → `save()`, Prisma
`findUnique` → `update` without `$transaction` + conditional `where`, Rails
`find` → `update` without `lock!`, Sequelize without `transaction` + `lock`.

Also: Redis `GET` → `SET` instead of `INCR`/Lua; in-memory counters in multi-instance
deployments; Node async gaps (`await` between check and write).

## Recon

Start from business-logic assets (money, coupons, quotas, one-time tokens, stock),
then find their check-then-write paths.

**Gate:** no shared-state mutations with checks → empty file, stop.

## Dynamic test

Send 20–50 identical requests concurrently (single-packet attack / `xargs -P`,
Turbo Intruder) and compare the end state with the allowed maximum.

## Severity

Money/credit duplication → high. One-time token or OTP-limit bypass → high.
Votes/likes inflation → low.
