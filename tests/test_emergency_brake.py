"""Emergency brake on the SQLite ledger. Simulated funds, fictional IDs.

The "AI Emergency Brake" piece of the SafeGuard suite: one call stops every
new reservation for the account, across workers and restarts, until the
backend signs a short-lived release for that exact engagement. Engaging needs
no key (stopping is the safe direction); releasing does. These tests also
tamper with the file to check that the brake cannot be quietly lifted.
"""
import os
import sqlite3
import tempfile
import threading
import unittest
from decimal import Decimal
from unittest.mock import patch

from Payment_guard import Policy, authorize, sign_approval
from durable_store import SQLiteReplayStore, sign_brake_release

SECRET = b"development-test-key-32-bytes-0123456789"
RELEASE_SECRET = b"brake-release-test-key-not-approval-0123"
AUDIT_KEY = b"audit-test-key-not-the-approval-key-0123"
PAYEE = "acct_fake_payee"
ACCOUNT = "fake-source-a"
OTHER_ACCOUNT = "fake-source-b"
NOW = 1795280000


def pay(store, request_id, nonce, amount="10.00"):
    token = sign_approval(PAYEE, amount, request_id, nonce, NOW + 120, SECRET, account_id=ACCOUNT)
    policy = Policy(frozenset({PAYEE}), Decimal("50"), max_daily_usd=Decimal("1000"), account_id=ACCOUNT)
    return authorize(PAYEE, amount, policy, request_id=request_id, approval_token=token,
                     approval_secret=SECRET, replay_store=store)


def release_token(generation, account=ACCOUNT, expires=NOW + 120, secret=RELEASE_SECRET):
    return sign_brake_release(account, generation, expires, secret, now=NOW)


class BrakeTestBase(unittest.TestCase):
    audit_key = None

    def setUp(self):
        clock = patch("Payment_guard.time.time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "guard.db")

    def store(self, key="default"):
        return SQLiteReplayStore(self.path, ACCOUNT, audit_key=self.audit_key if key == "default" else key)

    def sql(self, statement, params=()):
        conn = sqlite3.connect(self.path)
        try:
            with conn:
                return conn.execute(statement, params).fetchall()
        finally:
            conn.close()


class EmergencyBrakeTests(BrakeTestBase):
    def test_new_ledger_starts_released(self):
        store = self.store()
        status = store.brake_status()
        self.assertIs(status.engaged, False)
        self.assertEqual(status.generation, 0)
        self.assertTrue(pay(store, "req-1", "nonce-1").allowed)

    def test_engaged_brake_refuses_every_reservation_and_consumes_nothing(self):
        store = self.store()
        status = store.engage_brake("agent looped on refunds", NOW)
        self.assertTrue(status.engaged)
        self.assertEqual(status.generation, 1)
        decision = pay(store, "req-1", "nonce-1")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "Emergency brake engaged")
        self.assertEqual(self.sql("SELECT COUNT(*) FROM reservations")[0][0], 0)

    def test_brake_holds_across_restarts_and_other_workers(self):
        self.store().engage_brake("stop", NOW)
        other_worker = self.store()
        self.assertTrue(other_worker.brake_status().engaged)
        self.assertEqual(pay(other_worker, "req-1", "nonce-1").reason, "Emergency brake engaged")

    def test_signed_release_resumes_and_request_ids_are_still_fresh(self):
        store = self.store()
        store.engage_brake("stop", NOW)
        self.assertFalse(pay(store, "req-1", "nonce-1").allowed)
        ok, message = store.release_brake(release_token(1), RELEASE_SECRET, "owner checked the agent", NOW)
        self.assertTrue(ok, message)
        self.assertIs(store.brake_status().engaged, False)
        # The refused attempt did not burn its request id or nonce.
        self.assertTrue(pay(store, "req-1", "nonce-1").allowed)

    def test_release_refusals(self):
        store = self.store()
        store.engage_brake("stop", NOW)
        good = release_token(1)
        data, _, mac = good.rpartition(".")
        cases = {
            "wrong secret": (release_token(1, secret=b"x" * 40), RELEASE_SECRET),
            "other account": (release_token(1, account=OTHER_ACCOUNT), RELEASE_SECRET),
            "other engagement": (release_token(2), RELEASE_SECRET),
            "tampered generation": (data.replace('"generation":1', '"generation":2') + "." + mac, RELEASE_SECRET),
            "mac flipped": (data + "." + ("0" if mac[0] != "0" else "1") + mac[1:], RELEASE_SECRET),
            "no mac": (data, RELEASE_SECRET),
            "garbage": ("not a token", RELEASE_SECRET),
            "non-string": (None, RELEASE_SECRET),
            "short secret": (good, b"short"),
            "secret as str": (good, RELEASE_SECRET.decode()),
        }
        for why, (token, secret) in cases.items():
            with self.subTest(why):
                ok, _ = store.release_brake(token, secret, "try", NOW)
                self.assertFalse(ok)
                self.assertTrue(store.brake_status().engaged)
        self.assertFalse(store.release_brake(good, RELEASE_SECRET, "", NOW)[0])
        self.assertTrue(store.brake_status().engaged)

    def test_release_token_expires_and_cannot_be_long_lived(self):
        store = self.store()
        store.engage_brake("stop", NOW)
        token = release_token(1, expires=NOW + 60)
        self.assertEqual(store.release_brake(token, RELEASE_SECRET, "late", NOW + 60),
                         (False, "Release token expired"))
        with self.assertRaises(ValueError):
            sign_brake_release(ACCOUNT, 1, NOW + 301, RELEASE_SECRET, now=NOW)
        with self.assertRaises(ValueError):
            sign_brake_release(ACCOUNT, 0, NOW + 60, RELEASE_SECRET, now=NOW)
        self.assertTrue(store.brake_status().engaged)

    def test_old_release_token_cannot_lift_a_later_engagement(self):
        store = self.store()
        store.engage_brake("first", NOW)
        token = release_token(1)
        self.assertTrue(store.release_brake(token, RELEASE_SECRET, "ok", NOW)[0])
        status = store.engage_brake("second", NOW + 1)
        self.assertEqual(status.generation, 2)
        self.assertEqual(store.release_brake(token, RELEASE_SECRET, "replay", NOW + 2),
                         (False, "Release token is for a different engagement"))
        self.assertTrue(store.brake_status().engaged)

    def test_engaging_twice_keeps_generation_so_pending_release_still_matches(self):
        store = self.store()
        store.engage_brake("first", NOW)
        self.assertEqual(store.engage_brake("again", NOW + 1).generation, 1)
        self.assertTrue(store.release_brake(release_token(1), RELEASE_SECRET, "ok", NOW + 2)[0])

    def test_release_when_not_engaged_is_refused(self):
        store = self.store()
        self.assertEqual(store.release_brake(release_token(1), RELEASE_SECRET, "x", NOW),
                         (False, "Emergency brake is not engaged"))

    def test_engage_requires_reason(self):
        store = self.store()
        for reason in ("", "   ", None, "x" * 501):
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                store.engage_brake(reason, NOW)
        self.assertIs(store.brake_status().engaged, False)

    def test_deleted_brake_row_keeps_payments_stopped_even_after_reopen(self):
        store = self.store()
        self.sql("DELETE FROM emergency_brake")
        self.assertEqual(pay(store, "req-1", "nonce-1").reason, "Emergency brake state missing")
        reopened = self.store()
        self.assertIsNone(reopened.brake_status().engaged)
        self.assertEqual(pay(reopened, "req-2", "nonce-2").reason, "Emergency brake state missing")

    def test_dropped_brake_table_blocks_reserve(self):
        store = self.store()
        self.sql("DROP TABLE emergency_brake")
        decision = pay(store, "req-1", "nonce-1")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "Reservation ledger failed integrity check")

    def test_weakened_brake_table_is_refused_at_open(self):
        self.store()
        self.sql("DROP TABLE emergency_brake")
        self.sql("CREATE TABLE emergency_brake (singleton INTEGER PRIMARY KEY, engaged INTEGER NOT NULL, "
                 "generation INTEGER NOT NULL, reason TEXT NOT NULL, changed_at INTEGER NOT NULL)")
        with self.assertRaises(ValueError):
            self.store()

    def test_pre_brake_ledger_gets_a_released_brake(self):
        conn = sqlite3.connect(self.path)
        conn.execute("""CREATE TABLE ledger_scope (singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                        account_id TEXT NOT NULL)""")
        conn.execute("""CREATE TABLE reservations (request_id TEXT PRIMARY KEY, nonce TEXT UNIQUE,
                        payee_id TEXT NOT NULL, utc_day TEXT NOT NULL,
                        cents INTEGER NOT NULL CHECK(cents > 0), created_at INTEGER NOT NULL)""")
        conn.commit()
        conn.close()
        store = self.store()
        self.assertIs(store.brake_status().engaged, False)
        self.assertTrue(pay(store, "req-1", "nonce-1").allowed)

    def test_engage_races_with_many_workers(self):
        store = self.store()
        self.assertTrue(pay(store, "warm", "warm-n").allowed)
        results, barrier = [], threading.Barrier(9)

        def worker(i):
            barrier.wait()
            results.append(pay(self.store(), f"req-{i}", f"nonce-{i}"))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        barrier.wait()
        store.engage_brake("stop now", NOW)
        for t in threads:
            t.join()
        # Whatever got in before the brake is in the ledger; nothing after it.
        allowed = sum(1 for r in results if r.allowed)
        self.assertEqual(self.sql("SELECT COUNT(*) FROM reservations")[0][0], 1 + allowed)
        for i in range(8, 12):
            self.assertEqual(pay(store, f"req-{i}", f"nonce-{i}").reason, "Emergency brake engaged")


class EmergencyBrakeWithAuditTests(BrakeTestBase):
    audit_key = AUDIT_KEY

    def test_brake_changes_are_audited_and_verify(self):
        store = self.store()
        self.assertTrue(pay(store, "req-1", "nonce-1").allowed)
        store.engage_brake("stop", NOW)
        self.assertTrue(store.release_brake(release_token(1), RELEASE_SECRET, "ok", NOW)[0])
        kinds = [k for (k,) in self.sql("SELECT kind FROM audit_chain ORDER BY seq")]
        self.assertEqual(kinds, ["genesis", "reserved", "brake", "brake"])
        report = store.verify_audit()
        self.assertTrue(report.ok, report.reason)

    def test_direct_update_cannot_release_the_brake(self):
        store = self.store()
        store.engage_brake("stop", NOW)
        self.sql("UPDATE emergency_brake SET engaged = 0")
        decision = pay(store, "req-1", "nonce-1")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "Emergency brake state failed integrity check")
        self.assertFalse(store.verify_audit().ok)

    def test_deleting_brake_audit_rows_does_not_release_it(self):
        store = self.store()
        store.engage_brake("stop", NOW)
        self.sql("UPDATE emergency_brake SET engaged = 0")
        self.sql("DELETE FROM audit_chain WHERE kind = 'brake'")
        self.assertFalse(pay(store, "req-1", "nonce-1").allowed)

    def test_forged_brake_audit_entry_is_refused(self):
        store = self.store()
        store.engage_brake("stop", NOW)
        self.sql("UPDATE emergency_brake SET engaged = 0")
        self.sql("UPDATE audit_chain SET body = replace(body, '\"engaged\":1', '\"engaged\":0') WHERE kind = 'brake'")
        decision = pay(store, "req-1", "nonce-1")
        self.assertFalse(decision.allowed)
        # The forged entry is also the chain's newest row, so the tail check sees it first.
        self.assertIn(decision.reason, ("Audit chain failed integrity check",
                                        "Emergency brake audit entry failed integrity check"))
        self.assertFalse(store.verify_audit().ok)

    def test_keyless_worker_can_still_pull_the_brake(self):
        self.store()
        keyless = SQLiteReplayStore(self.path, ACCOUNT)
        keyless.engage_brake("agent misbehaving", NOW)
        keyed = self.store()
        self.assertEqual(pay(keyed, "req-1", "nonce-1").reason, "Emergency brake engaged")
        # An unaudited change is reported until the keyed backend records one.
        self.assertFalse(keyed.verify_audit().ok)
        self.assertEqual(keyless.release_brake(release_token(1), RELEASE_SECRET, "x", NOW),
                         (False, "Ledger requires its audit key"))
        self.assertTrue(keyed.release_brake(release_token(1), RELEASE_SECRET, "ok", NOW)[0])
        self.assertTrue(keyed.verify_audit().ok)
        self.assertTrue(pay(keyed, "req-1", "nonce-1").allowed)

    def test_existing_engaged_brake_is_adopted_into_a_new_chain(self):
        SQLiteReplayStore(self.path, ACCOUNT).engage_brake("before audit", NOW)
        store = self.store()
        report = store.verify_audit()
        self.assertTrue(report.ok, report.reason)
        self.assertEqual(pay(store, "req-1", "nonce-1").reason, "Emergency brake engaged")


if __name__ == "__main__":
    unittest.main()
