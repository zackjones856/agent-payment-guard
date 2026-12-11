"""One ledger = one payment account. Simulated funds and fictional IDs only.

SECURITY.md requires a separate ledger per payment account. These tests check
that the library now enforces it: a ledger binds to the first account that
uses it, and every other account is refused, so a budget and replay history
can never be shared between accounts by a configuration mistake.
"""
import os
import sqlite3
import tempfile
import threading
import unittest
from decimal import Decimal
from unittest.mock import patch

from Payment_guard import Policy, ReplayStore, authorize, sign_approval
from durable_store import SQLiteReplayStore

SECRET = b"development-test-key-32-bytes-0123456789"  # shared by both accounts
PAYEE = "acct_fake_shared_payee"
NOW = 1795280000


def policy(account, daily="100"):
    return Policy(frozenset({PAYEE}), Decimal("50"), max_daily_usd=Decimal(daily), account_id=account)


def pay(store, account, request_id, nonce, amount="40.00", daily="100"):
    token = sign_approval(PAYEE, amount, request_id, nonce, NOW + 120, SECRET, account_id=account)
    return authorize(PAYEE, amount, policy(account, daily), request_id=request_id,
                     approval_token=token, approval_secret=SECRET, replay_store=store)


class LedgerScopeTests(unittest.TestCase):
    def setUp(self):
        clock = patch("Payment_guard.time.time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "guard.db")

    def stores(self):
        return (("memory", ReplayStore()), ("sqlite", SQLiteReplayStore(self.path)))

    def test_second_account_refused_on_shared_ledger(self):
        for name, store in self.stores():
            with self.subTest(store=name):
                self.assertTrue(pay(store, "fake-source-a", "a-1", "a-n1").allowed)
                refused = pay(store, "fake-source-b", "b-1", "b-n1")
                self.assertFalse(refused.allowed)
                self.assertEqual(refused.reason, "Ledger belongs to a different account")
                # The owner keeps working, and its budget is untouched by B.
                self.assertTrue(pay(store, "fake-source-a", "a-2", "a-n2", amount="50.00",
                                    daily="90").allowed)

    def test_refusal_does_not_consume_ids_or_budget(self):
        for name, store in self.stores():
            with self.subTest(store=name):
                self.assertTrue(pay(store, "fake-source-a", "a-1", "a-n1", amount="10.00").allowed)
                self.assertFalse(pay(store, "fake-source-b", "shared-req", "shared-nonce").allowed)
                # Account A can still use the ids B tried, and the full cap remains.
                self.assertTrue(pay(store, "fake-source-a", "shared-req", "shared-nonce",
                                    amount="50.00", daily="60").allowed)

    def test_binding_survives_restart(self):
        self.assertTrue(pay(SQLiteReplayStore(self.path), "fake-source-a", "a-1", "a-n1").allowed)
        reopened = SQLiteReplayStore(self.path)
        self.assertFalse(pay(reopened, "fake-source-b", "b-1", "b-n1").allowed)
        with self.assertRaises(ValueError):
            SQLiteReplayStore(self.path, account_id="fake-source-b")
        SQLiteReplayStore(self.path, account_id="fake-source-a")  # owner may reopen

    def test_constructor_binds_fresh_ledger(self):
        SQLiteReplayStore(self.path, account_id="fake-source-a")
        self.assertFalse(pay(SQLiteReplayStore(self.path), "fake-source-b", "b-1", "b-n1").allowed)
        self.assertTrue(pay(SQLiteReplayStore(self.path), "fake-source-a", "a-1", "a-n1").allowed)

    def test_constructor_rejects_bad_scope(self):
        for bad in ("", "   ", "x" * 257, 7):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                SQLiteReplayStore(self.path, account_id=bad)

    def test_direct_reserve_without_scope_denied(self):
        for name, store in self.stores():
            for scope in (None, "", "  ", 5, "x" * 257):
                with self.subTest(store=name, scope=scope):
                    allowed, reason = store.reserve("r1", "n1", PAYEE, "2026-11-21", Decimal("1"),
                                                    Decimal("10"), NOW, account_id=scope)
                    self.assertFalse(allowed)
                    self.assertEqual(reason, "Ledger account scope required")
            # Nothing was recorded, so a scoped call with the same ids works.
            self.assertTrue(store.reserve("r1", "n1", PAYEE, "2026-11-21", Decimal("1"),
                                          Decimal("10"), NOW, account_id="fake-source-a")[0])

    def test_zero_cap_reason_is_consistent_and_consumes_nothing(self):
        for name, store in self.stores():
            with self.subTest(store=name):
                refused = pay(store, "fake-source-a", "r1", "n1", daily="0")
                self.assertFalse(refused.allowed)
                self.assertEqual(refused.reason, "Daily spending cap not configured")
                self.assertTrue(pay(store, "fake-source-a", "r1", "n1").allowed)

    def test_legacy_ledger_binds_on_first_use_and_keeps_its_spend(self):
        # A database written by the previous version: no scope table, $90 spent.
        with sqlite3.connect(self.path) as conn:
            conn.execute("""CREATE TABLE reservations (
                request_id TEXT PRIMARY KEY, nonce TEXT UNIQUE, payee_id TEXT NOT NULL,
                utc_day TEXT NOT NULL, cents INTEGER NOT NULL CHECK(cents > 0),
                created_at INTEGER NOT NULL)""")
            conn.execute("INSERT INTO reservations VALUES('old-1','old-n1',?, '2026-11-21', 9000, ?)",
                         (PAYEE, NOW - 60))
        store = SQLiteReplayStore(self.path)
        self.assertFalse(pay(store, "fake-source-a", "a-1", "a-n1", amount="20.00").allowed)  # cap
        self.assertTrue(pay(store, "fake-source-a", "a-2", "a-n2", amount="10.00").allowed)
        self.assertFalse(pay(store, "fake-source-b", "b-1", "b-n1", amount="1.00").allowed)
        self.assertFalse(pay(store, "fake-source-a", "old-1", "x").allowed)  # old replay kept

    def test_concurrent_first_use_binds_exactly_one_account(self):
        SQLiteReplayStore(self.path)  # create schema, unbound
        results, barrier = [], threading.Barrier(12)

        def worker(i):
            account = "fake-source-a" if i % 2 else "fake-source-b"
            barrier.wait()
            decision = pay(SQLiteReplayStore(self.path), account, f"r{i}", f"n{i}", amount="1.00")
            results.append((account, decision.allowed))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        winners = {account for account, allowed in results if allowed}
        self.assertEqual(len(winners), 1)
        winner = winners.pop()
        self.assertTrue(all(allowed == (account == winner) for account, allowed in results))
        with sqlite3.connect(self.path) as conn:
            self.assertEqual(conn.execute("SELECT account_id FROM ledger_scope").fetchall(), [(winner,)])
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM reservations").fetchone()[0], 6)


if __name__ == "__main__":
    unittest.main()
