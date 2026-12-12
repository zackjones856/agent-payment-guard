# Security policy and threat model

**Status: developer experiment, NOT suitable for live payments.**
This repository cannot intercept, execute, or block an unauthorized payment
unless a separate, trusted payment backend enforces the decision. There is
no deployed backend, authenticated human approval UI, payment gateway adapter,
or independent external penetration test.

## November 21 hardening: direct dual-guard testing and provider receipts

- The offline combined test now requires separately signed, request-bound
  **synthetic customer consent on every simulated payment**, even if the
  legacy checker would otherwise allow a below-threshold payment.
  Approval generation remains a **test fixture**: there is still no live
  identity service, verified user session, or trustworthy approval UI.
- The combined tests use a shared durable SQLite payment ledger, including
  reopening after a checker reset, concurrent budget requests, and simulated
  provider rejections/unknown outcomes. This is NOT a distributed deployment.
- The reference boundary only counts a typed `ProviderReceipt(status="accepted",
  reference="...")` as *acknowledged submission*; it does NOT imply settlement.
  Malformed, rejected, pending, exception, and unverified results are not success.
  All reservations remain retained until a future trusted reconciliation system.
- An externally provided callback is **not authenticated** by this Python code.
  A real adapter must verify provider identity, response integrity and provider
  transaction identifiers before creating a `ProviderReceipt`.
- The actual provider adapter, human approval service, authorization/capture,
  refunds, reconciliation, chargebacks and cross-service audit remain unbuilt.
  Do not deploy this for real payments.

## Protected assets
- Actual payment-provider credentials and ability to initiate transfers
- Human authorization identity and exact amount/payee/currency
- Approval signing key, budget policy, replay ledger, and transaction audit
- Provider account IDs / destination identities

## Attacker assumptions
- AI agent can supply arbitrary text, amounts, request IDs and tokens.
- Agent may lie about having human consent and may repeat or modify requests.
- Agent may attempt to change payee IDs, swap tokens, exhaust budgets, replay
  an earlier approval, and race many parallel requests.
- Agent must NOT possess signing keys, policy write access, payment credentials
  or direct unguarded provider API access. These are trust-boundary requirements,
  not guarantees of this Python package.

## Implemented controls
1. Exact provider payee-ID allowlist; reject non-allowlisted recipients.
2. Signed, short-expiry approval bound to exact payee, USD amount, currency,
   request ID, nonce, and expiration; ignore an agent-controlled boolean.
3. Independent verification of HMAC under a backend-only key with domain
   separation (an approval signature must not be reused in another protocol).
4. Rejection of malformed/fractional-cent/negative/non-finite input, including
   arbitrary floats and strings.
5. Per-transaction maximum plus daily budget reservations, fail closed when
   policy is missing or cap unset.
6. Unique nonce + request ID and atomic reservation in a SQLite file.
7. Tests for concurrency, process/store reopening, tampering, expired tokens,
   mismatched payee/amount/request, repeated payments and failure modes.

## Serious unsolved risks
- **No authenticated human approval service**. The helper `sign_approval`
  is not proof that a human agreed. A trusted approval service must authenticate,
  display exact payment details, log explicit confirmation, rate-limit approvals,
  and sign only after verified consent. Keep secrets out of agent context,
  prompts, environment visible to agent, and repository.
- **No mandatory integration**. Call the guard at a locked-down provider
  boundary. Prevent bypass paths and never let the agent call provider APIs
  directly. A denied decision alone cannot halt a payment.
- **No provider lifecycle reconciliation**. Current spending reservations are
  conservative, never automatically released, and are not captures. Implement
  provider idempotency and durable reconciliation for pending/failed/refunded
  outcomes without weakening replay protection.
- **SQLite is single-host only**. All workers for one payment account must use
  the same local filesystem database. Do not place it on NFS/network storage,
  run it across hosts, or put it in an ephemeral container volume.
  Multi-host services require a separately audited transactional database.
- **Single spending scope**. Each ledger database must correspond to exactly
  one payment account/policy scope. Separate ledgers by tenant and payment
  account. The library now enforces the account part: a ledger records the
  account that first reserves against it (or the `account_id` passed to
  `SQLiteReplayStore`) and refuses every other account, including after a
  restart. It cannot detect a ledger file that was deleted or swapped for an
  empty one, and it does not partition by policy within one account.
- **Ledger integrity is checked, not guaranteed**. On open and inside every
  reservation's write transaction, `SQLiteReplayStore` refuses a database
  that holds any trigger, lacks the expected columns, or whose constraints
  don't actually stop a duplicate request ID, a duplicate nonce, a zero or
  negative amount, or a second account row (checked with probe rows inside a
  savepoint that is always rolled back). A ledger made by an older build
  without those constraints is refused rather than silently trusted. This
  catches a weakened schema; it does not stop someone with write access from
  deleting or editing rows, which still needs the audit trail below.
- **Approvals live at most 5 minutes**. `sign_approval` refuses an expiry
  that is not within 5 minutes of signing, and `authorize` still refuses any
  token that is expired or expires more than 5 minutes ahead of its clock.
- **No secret lifecycle**. Add KMS/HSM-backed key custody, key rotation and
  revocation, environment separation, incident response and recovery procedures.
- **Audit trail is tamper-evident, not immutable**. With
  `SQLiteReplayStore(path, account_id, audit_key=...)` every reservation also
  writes an audit row in the same transaction, chained by HMAC-SHA256 over its
  content and the previous row's MAC under a key only the backend holds
  (domain-separated from approval signing; use a different key anyway).
  `verify_audit()` reports edited, deleted, inserted or reordered audit rows,
  reservation rows changed or removed after they were written, and rows added
  without an audit entry. Reservations stop when the newest audit row fails
  its MAC, and a worker opened without the key cannot add rows to an audited
  ledger. Turning it on adopts existing reservations under a genesis entry.
  Limits: someone with file access can still delete the newest rows together,
  or replace the whole file, and the chain alone stays consistent. Copy
  `audit_head()` somewhere the ledger host cannot rewrite after each
  reservation and pass it to `verify_audit(expected_head=...)` to catch that.
  Anyone holding the audit key can rewrite the whole chain, so it needs the
  same custody as the approval key. Nothing alerts on a failed check yet;
  call `verify_audit()` on a schedule and treat a failure as an incident.
- **Emergency brake stops new reservations, not money already moving**.
  `store.engage_brake(reason, now)` sets a flag in the ledger file, so every
  worker refuses all new reservations, across restarts, until
  `store.release_brake(token, secret, reason, now)` gets a token from
  `sign_brake_release(account_id, generation, expires_at, secret, now=...)`.
  Engaging needs no key (anyone with the store, including the agent's own
  process, may stop payments). A release token lasts at most 5 minutes and
  names the account and the engagement (`generation`), so an old token cannot
  lift a later brake. Keep its secret with the backend, separate from the
  approval and audit keys. A missing brake row keeps payments stopped, even
  after reopening. With an audit key, every brake change is an audit entry,
  and a brake row edited in the file to "released" is refused at reserve time
  and reported by `verify_audit()`. Limits: without an audit key, someone with
  write access to the file can clear the flag. The brake cannot cancel a
  payment the provider already accepted. It covers one ledger (one account),
  and the in-memory demo `ReplayStore` has no brake. A brake engaged by a
  worker without the audit key works at once, but `verify_audit()` reports it
  as an unaudited change until the keyed backend releases or re-engages it.
- **No identity/legal/compliance work**. Add secure authentication, payment
  provider integration, data privacy controls, PCI/financial compliance review,
  and independent security assessment before real-money use.

## Operational requirements
- Generate signing keys from a cryptographically secure RNG (>= 32 bytes).
- Never commit a live secret or log a signed approval token.
- Run the payment-control backend outside the model's permission boundary.
- Protect the SQLite database file with restrictive filesystem permissions
  and durable backups; validate permissions during deployment.
- Keep time synchronized; expiry verification depends on backend clock.
- Use the same provider idempotency key as the guard request_id.
- Do not have an automated retries path that evades the guard or changes IDs.
- Do not use a denied request to teach the agent secrets or policy contents.
- Do not use real customer information or money in prototype tests.

## Reporting
Open a private security advisory on GitHub for exploitable security problems
rather than posting live payment credentials, approval tokens, or secrets.
Development feedback with fake data can go in regular GitHub issues.
