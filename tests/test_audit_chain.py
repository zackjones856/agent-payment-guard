"""Tamper-evident audit chain on the reservation ledger. Simulated funds, fictional IDs.

SECURITY.md listed "no immutable audit trail": anyone with write access to the
SQLite file could delete or edit a reservation row and nothing would notice.
With an audit key (held by the payment backend, never the agent), every
reservation also writes an HMAC-chained audit row in the same transaction.
These tests tamper with the file the ways an attacker with file access could,
and check that verify_audit() reports it, and that reservations stop when the
chain's last row no longer verifies.
"""
import os
import sqlite3
import tempfile
import threading
import unittest
from decimal import Decimal
from unittest.mock import patch

from Payment_guard import Policy, authorize, sign_approval
from durable_store import SQLiteReplayStore

SECRET = b"development-test-key-32-bytes-0123456789"
AUDIT_KEY = b"audit-test-key-not-the-approval-key-0123"
OTHER_KEY = b"a-different-audit-key-for-tests-98765432"
PAYEE = "acct_fake_payee"
ACCOUNT = "fake-source-a"
NOW = 1795280000


def pay(store, request_id, nonce, amount="10.00"):
    token = sign_approval(PAYEE, amount, request_id, nonce, NOW + 120, SECRET, account_id=ACCOUNT)
    policy = Policy(frozenset({PAYEE}), Decimal("50"), max_daily_usd=Decimal("1000"), account_id=ACCOUNT)
    return authorize(PAYEE, amount, policy, request_id=request_id, approval_token=token,
                     approval_secret=SECRET, replay_store=store)


class AuditChainTests(unittest.TestCase):
    def setUp(self):
        clock = patch("Payment_guard.time.time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "guard.db")

    def store(self, key=AUDIT_KEY):
        return SQLiteReplayStore(self.path, ACCOUNT, audit_key=key)

    def sql(self, statement, params=()):
        conn = sqlite3.connect(self.path)
        try:
            with conn:
                return conn.execute(statement, params).fetchall()
        finally:
            conn.close()

    def three(self):
        store = self.store()
        for i in range(3):
            self.assertTrue(pay(store, f"req-{i}", f"nonce-{i}").allowed)
        return store

    # --- normal operation ---------------------------------------------

    def test_each_reservation_writes_one_chained_entry(self):
        store = self.three()
        report = store.verify_audit()
        self.assertTrue(report.ok, report.reason)
        self.assertEqual(report.head_seq, 4)  # genesis + 3 reservations
        self.assertEqual(store.audit_head(), (report.head_seq, report.head_mac))
        kinds = [k for (k,) in self.sql("SELECT kind FROM audit_chain ORDER BY seq")]
        self.assertEqual(kinds, ["genesis", "reserved", "reserved", "reserved"])

    def test_refused_reservations_write_nothing(self):
        store = self.three()
        self.assertFalse(pay(store, "req-0", "nonce-new").allowed)  # replay
        self.assertFalse(pay(store, "req-big", "nonce-big", "60.00").allowed)  # over limit
        self.assertEqual(store.verify_audit().head_seq, 4)

    def test_chain_survives_reopen_and_keeps_verifying(self):
        self.three()
        again = self.store()
        self.assertTrue(pay(again, "req-9", "nonce-9").allowed)
        report = again.verify_audit()
        self.assertTrue(report.ok, report.reason)
        self.assertEqual(report.head_seq, 5)

    def test_concurrent_reservations_keep_one_unbroken_chain(self):
        store = self.store()
        results = []

        def worker(n):
            results.append(pay(SQLiteReplayStore(self.path, ACCOUNT, audit_key=AUDIT_KEY),
                               f"req-c{n}", f"nonce-c{n}").allowed)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count(True), 12)
        report = store.verify_audit()
        self.assertTrue(report.ok, report.reason)
        self.assertEqual(report.head_seq, 13)

    def test_enabling_audit_adopts_existing_reservations(self):
        plain = SQLiteReplayStore(self.path, ACCOUNT)
        self.assertTrue(pay(plain, "req-old", "nonce-old").allowed)
        audited = self.store()
        kinds = [k for (k,) in self.sql("SELECT kind FROM audit_chain ORDER BY seq")]
        self.assertEqual(kinds, ["genesis", "adopted"])
        self.assertTrue(audited.verify_audit().ok)

    def test_audit_key_must_be_long_enough(self):
        for bad in (b"short", "a string key of more than thirty-two chars"):
            with self.assertRaises(ValueError):
                SQLiteReplayStore(self.path, ACCOUNT, audit_key=bad)

    # --- tampering with the ledger ------------------------------------

    def test_deleted_reservation_row_is_reported(self):
        store = self.three()
        self.sql("DELETE FROM reservations WHERE request_id = 'req-1'")
        report = store.verify_audit()
        self.assertFalse(report.ok)
        self.assertIn("missing from the ledger", report.reason)

    def test_edited_reservation_amount_is_reported(self):
        store = self.three()
        self.sql("UPDATE reservations SET cents = 1 WHERE request_id = 'req-2'")
        self.assertIn("differs", store.verify_audit().reason)

    def test_reservation_written_around_the_store_is_reported(self):
        store = self.three()
        self.sql("INSERT INTO reservations VALUES('req-sneaky', 'n-sneaky', ?, '2026-11-21', 500, ?)",
                 (PAYEE, NOW))
        self.assertIn("without an audit entry", store.verify_audit().reason)

    # --- tampering with the chain itself -------------------------------

    def test_edited_audit_body_is_reported(self):
        store = self.three()
        body = self.sql("SELECT body FROM audit_chain WHERE seq = 2")[0][0].replace('"cents":1000', '"cents":1')
        self.sql("UPDATE audit_chain SET body = ? WHERE seq = 2", (body,))
        self.sql("UPDATE reservations SET cents = 1 WHERE request_id = 'req-0'")
        self.assertIn("altered", store.verify_audit().reason)

    def test_deleted_middle_entry_is_reported(self):
        store = self.three()
        self.sql("DELETE FROM audit_chain WHERE seq = 3")
        self.sql("DELETE FROM reservations WHERE request_id = 'req-1'")
        self.assertFalse(store.verify_audit().ok)

    def test_reordered_entries_are_reported(self):
        store = self.three()
        self.sql("UPDATE audit_chain SET seq = seq + 100 WHERE seq IN (2, 3)")
        self.sql("UPDATE audit_chain SET seq = 3 WHERE seq = 102")
        self.sql("UPDATE audit_chain SET seq = 2 WHERE seq = 103")
        self.assertFalse(store.verify_audit().ok)

    def test_wrong_key_cannot_open_or_verify(self):
        self.three()
        with self.assertRaises(ValueError):
            self.store(OTHER_KEY)

    def test_reservations_stop_when_last_entry_is_tampered(self):
        store = self.three()
        self.sql("UPDATE audit_chain SET mac = ? WHERE seq = 4", ("0" * 64,))
        decision = pay(store, "req-next", "nonce-next")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "Audit chain failed integrity check")
        self.assertEqual(self.sql("SELECT COUNT(*) FROM reservations WHERE request_id='req-next'"), [(0,)])

    def test_worker_without_key_cannot_add_unaudited_reservations(self):
        self.three()
        keyless = SQLiteReplayStore(self.path, ACCOUNT)
        decision = pay(keyless, "req-keyless", "nonce-keyless")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "Ledger requires its audit key")

    def test_cut_off_tail_needs_the_saved_head(self):
        store = self.three()
        head = store.audit_head()
        # Remove the newest reservation and its audit entry together: the
        # remaining chain is internally consistent...
        self.sql("DELETE FROM audit_chain WHERE seq = 4")
        self.sql("DELETE FROM reservations WHERE request_id = 'req-2'")
        self.assertTrue(store.verify_audit().ok)
        # ...but not against the head saved elsewhere.
        report = store.verify_audit(expected_head=head)
        self.assertFalse(report.ok)
        self.assertIn("shorter than the saved head", report.reason)

    def test_replaced_ledger_fails_against_saved_head(self):
        store = self.three()
        head = store.audit_head()
        os.remove(self.path)
        fresh = self.store()
        self.assertTrue(pay(fresh, "req-a", "nonce-a").allowed)
        self.assertTrue(pay(fresh, "req-b", "nonce-b").allowed)
        self.assertTrue(pay(fresh, "req-c", "nonce-c").allowed)
        report = fresh.verify_audit(expected_head=head)
        self.assertFalse(report.ok)
        self.assertIn("differs from the saved head", report.reason)

    def test_verify_fails_closed(self):
        store = self.three()
        self.assertFalse(store.verify_audit(expected_head=("4", "x")).ok)
        self.assertFalse(SQLiteReplayStore(self.path, ACCOUNT).verify_audit().ok)  # no key
        self.sql("DROP TABLE audit_chain")
        self.assertFalse(store.verify_audit().ok)

    def test_no_secret_or_token_in_audit_rows(self):
        self.three()
        dump = " ".join(" ".join(map(str, r)) for r in self.sql("SELECT * FROM audit_chain"))
        self.assertNotIn(SECRET.decode(), dump)
        self.assertNotIn(AUDIT_KEY.decode(), dump)


if __name__ == "__main__":
    unittest.main()
