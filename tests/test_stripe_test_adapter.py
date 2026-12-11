"""Offline tests for the Stripe TEST-mode adapter. Synthetic events only."""
import hashlib
import hmac
import json
import os
import tempfile
import unittest
from decimal import Decimal
from unittest.mock import patch

from durable_store import SQLiteReplayStore
from Payment_guard import Policy, sign_approval
from payment_boundary import guarded_dispatch
from reconciliation import ProviderOutcomeJournal
from stripe_test_adapter import (ingest_webhook, receipt_from_payment_intent,
                                 verify_webhook)

WHSEC = "whsec_fake_test_secret_for_unit_tests_only"
NOW = 1795280000
PI = "pi_fake_0001"


def sign(payload, t=NOW, secret=WHSEC):
    mac = hmac.new(secret.encode(), str(t).encode() + b"." + payload, hashlib.sha256).hexdigest()
    return f"t={t},v1={mac}"


def event(etype, eid="evt_fake_1", livemode=False, obj=None):
    obj = obj if obj is not None else {
        "object": "payment_intent", "id": PI, "amount": 2000, "currency": "usd",
        "metadata": {"request_id": "req-1"}}
    return json.dumps({"id": eid, "type": etype, "livemode": livemode,
                       "data": {"object": obj}}).encode()


class SignatureTests(unittest.TestCase):
    def test_valid_signature(self):
        body = event("payment_intent.succeeded")
        self.assertTrue(verify_webhook(body, sign(body), WHSEC, NOW))

    def test_tampered_body_wrong_secret_stale_and_future(self):
        body = event("payment_intent.succeeded")
        header = sign(body)
        self.assertFalse(verify_webhook(body.replace(b"2000", b"9000"), header, WHSEC, NOW))
        self.assertFalse(verify_webhook(body, sign(body, secret="whsec_other_secret_value"), WHSEC, NOW))
        self.assertFalse(verify_webhook(body, header, WHSEC, NOW + 301))
        self.assertFalse(verify_webhook(body, sign(body, t=NOW + 301), WHSEC, NOW))

    def test_rotation_accepts_any_matching_v1(self):
        body = event("payment_intent.succeeded")
        good = sign(body).split("v1=")[1]
        self.assertTrue(verify_webhook(body, f"t={NOW},v1={'0' * 64},v1={good}", WHSEC, NOW))

    def test_malformed_headers_never_raise(self):
        body = event("payment_intent.succeeded")
        good = sign(body).split("v1=")[1]
        for header in (None, "", "garbage", f"v1={good}", f"t=abc,v1={good}",
                       f"t={NOW},t={NOW},v1={good}", f"t={NOW},v0={good}",
                       f"t={NOW},v1={good[:-1]}", "x" * 5000):
            self.assertFalse(verify_webhook(body, header, WHSEC, NOW), header)
        self.assertFalse(verify_webhook("text", sign(body), WHSEC, NOW))
        self.assertFalse(verify_webhook(body, sign(body), "short", NOW))


class IngestTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "guard.sqlite")
        self.store = SQLiteReplayStore(path)
        self.assertTrue(self.store.reserve("req-1", "nonce-1", "acct_fake", "2026-11-21",
                                           Decimal("20"), Decimal("25"), NOW)[0])
        self.journal = ProviderOutcomeJournal(path)

    def ingest(self, body, **kw):
        return ingest_webhook(self.journal, body, sign(body), WHSEC, NOW, **kw)

    def test_test_mode_lifecycle_is_recorded(self):
        self.assertEqual(self.ingest(event("payment_intent.processing", "evt_1")), (True, "Recorded pending"))
        self.assertEqual(self.ingest(event("payment_intent.succeeded", "evt_2")), (True, "Recorded accepted"))
        self.assertEqual(self.journal.lookup("req-1"), {"reference": PI, "status": "accepted"})

    def test_live_mode_and_unmarked_events_refused(self):
        self.assertFalse(self.ingest(event("payment_intent.succeeded", livemode=True))[0])
        body = json.dumps({"id": "evt_x", "type": "payment_intent.succeeded",
                           "data": {"object": {"object": "payment_intent", "id": PI,
                                               "metadata": {"request_id": "req-1"}}}}).encode()
        self.assertEqual(self.ingest(body), (False, "Live-mode or unmarked event refused"))
        self.assertIsNone(self.journal.lookup("req-1"))

    def test_bad_signature_never_reaches_journal(self):
        body = event("payment_intent.succeeded")
        ok, reason = ingest_webhook(self.journal, body, sign(body, secret="whsec_attacker_secret_x"),
                                    WHSEC, NOW)
        self.assertFalse(ok)
        self.assertIsNone(self.journal.lookup("req-1"))

    def test_replayed_event_and_unreserved_request_refused(self):
        body = event("payment_intent.succeeded", "evt_1")
        self.assertTrue(self.ingest(body)[0])
        self.assertFalse(self.ingest(body)[0])
        other = event("payment_intent.succeeded", "evt_2", obj={
            "object": "payment_intent", "id": "pi_fake_2", "metadata": {"request_id": "never"}})
        self.assertFalse(self.ingest(other)[0])

    def test_unmapped_and_malformed_events_ignored(self):
        self.assertEqual(self.ingest(event("customer.created")), (False, "Event type not mapped; ignored"))
        self.assertEqual(self.ingest(b"[1,2]"), (False, "Malformed event"))
        self.assertEqual(self.ingest(b"{not json"), (False, "Malformed event"))
        no_ref = event("payment_intent.succeeded", obj={"object": "payment_intent", "id": "ch_x",
                                                        "metadata": {"request_id": "req-1"}})
        self.assertEqual(self.ingest(no_ref), (False, "Missing PaymentIntent reference"))

    def test_refund_before_settlement_is_refused_not_guessed(self):
        self.assertTrue(self.ingest(event("payment_intent.succeeded", "evt_1"))[0])
        refund = event("charge.refunded", "evt_2", obj={
            "object": "charge", "id": "ch_fake", "payment_intent": PI,
            "amount": 2000, "amount_refunded": 2000, "metadata": {"request_id": "req-1"}})
        ok, reason = self.ingest(refund)
        self.assertFalse(ok)
        self.assertIn("illegal transition", reason)
        self.assertEqual(self.journal.lookup("req-1")["status"], "accepted")

    def test_partial_refund_and_lookup_after_settlement(self):
        self.assertTrue(self.ingest(event("payment_intent.succeeded", "evt_1"))[0])
        # Settlement comes from a separate trusted reconciliation, not a webhook.
        self.assertTrue(self.journal.record(event_id="recon-1", request_id="req-1",
                                            reference=PI, status="settled"))
        partial = event("charge.refunded", "evt_2", obj={
            "object": "charge", "id": "ch_fake", "payment_intent": PI,
            "amount": 2000, "amount_refunded": 500})
        bogus = event("charge.refunded", "evt_3", obj={
            "object": "charge", "payment_intent": PI, "amount": 2000, "amount_refunded": 9000,
            "metadata": {"request_id": "req-1"}})
        self.assertEqual(self.ingest(bogus), (False, "Event type not mapped; ignored"))
        self.assertEqual(self.journal.lookup("req-1")["status"], "settled")
        self.assertFalse(self.ingest(partial)[0])  # no request id, no lookup
        self.assertEqual(self.ingest(partial, request_id_lookup={PI: "req-1"}.get),
                         (True, "Recorded partially_refunded"))

    def test_refund_never_restores_budget(self):
        self.assertTrue(self.ingest(event("payment_intent.succeeded", "evt_1"))[0])
        self.journal.record(event_id="recon-1", request_id="req-1", reference=PI, status="settled")
        full = event("charge.refunded", "evt_2", obj={
            "object": "charge", "payment_intent": PI, "amount": 2000, "amount_refunded": 2000,
            "metadata": {"request_id": "req-1"}})
        self.assertEqual(self.ingest(full), (True, "Recorded refunded"))
        self.assertFalse(self.store.reserve("req-2", "nonce-2", "acct_fake", "2026-11-21",
                                            Decimal("10"), Decimal("25"), NOW)[0])


class ReceiptTests(unittest.TestCase):
    def pi(self, **over):
        base = {"object": "payment_intent", "id": PI, "amount": 1250, "amount_received": 1250,
                "currency": "usd", "livemode": False, "status": "succeeded",
                "metadata": {"request_id": "r1"}}
        base.update(over)
        return base

    def test_matching_succeeded_is_accepted(self):
        r = receipt_from_payment_intent(self.pi(), request_id="r1", amount_usd="12.50")
        self.assertEqual((r.status, r.reference), ("accepted", PI))

    def test_any_mismatch_is_unknown(self):
        for over in ({"livemode": True}, {"amount": 1251}, {"currency": "eur"},
                     {"metadata": {"request_id": "other"}}, {"metadata": None},
                     {"amount_received": 0}, {"status": "weird"}):
            r = receipt_from_payment_intent(self.pi(**over), request_id="r1", amount_usd="12.50")
            self.assertEqual(r.status, "unknown", over)
        self.assertEqual(receipt_from_payment_intent({"id": "x"}, request_id="r1",
                                                     amount_usd="12.50").status, "unknown")
        self.assertEqual(receipt_from_payment_intent(self.pi(), request_id="r1",
                                                     amount_usd="bad").status, "unknown")

    def test_pending_and_canceled(self):
        for status in ("processing", "requires_action", "requires_capture"):
            r = receipt_from_payment_intent(self.pi(status=status), request_id="r1", amount_usd="12.50")
            self.assertEqual(r.status, "pending")
        r = receipt_from_payment_intent(self.pi(status="canceled"), request_id="r1", amount_usd="12.50")
        self.assertEqual(r.status, "rejected")

    def test_end_to_end_with_guarded_dispatch(self):
        secret = b"development-test-key-32-bytes-0123456789"
        policy = Policy(frozenset({"acct_fake"}), Decimal("20"), max_daily_usd=Decimal("25"),
                        account_id="fake-source-a")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = SQLiteReplayStore(os.path.join(tmp.name, "g.sqlite"))

        def fake_stripe(*, payee_id, amount_usd, idempotency_key):
            # Stands in for a test-mode PaymentIntent create+confirm response.
            return receipt_from_payment_intent(
                self.pi(metadata={"request_id": idempotency_key}),
                request_id=idempotency_key, amount_usd=amount_usd)

        with patch("Payment_guard.time.time", return_value=NOW):
            token = sign_approval("acct_fake", "12.50", "r1", "n1", NOW + 60, secret,
                                  account_id="fake-source-a")
            result = guarded_dispatch("acct_fake", "12.50", policy, request_id="r1",
                                      approval_token=token, approval_secret=secret,
                                      replay_store=store, provider_submit=fake_stripe)
            replay = guarded_dispatch("acct_fake", "12.50", policy, request_id="r1",
                                      approval_token=token, approval_secret=secret,
                                      replay_store=store, provider_submit=fake_stripe)
        self.assertTrue(result.submitted)
        self.assertEqual(result.provider_response.reference, PI)
        self.assertFalse(replay.submitted)


if __name__ == "__main__":
    unittest.main()
