"""A ledger file is checked before it is trusted. Simulated funds, fictional IDs.

CREATE TABLE IF NOT EXISTS keeps whatever table a file already has. A ledger
made by hand, by an old build, or altered later could therefore lack the
constraints that stop replays (PRIMARY KEY / UNIQUE) or over-cap spending
(CHECK(cents > 0)), or carry a trigger that rewrites reservations, while every
query still succeeds. These tests build such files and check that the store
refuses them instead of reporting "allowed".
"""
import os
import sqlite3
import tempfile
import unittest
from decimal import Decimal
from unittest.mock import patch

from Payment_guard import Policy, authorize, sign_approval
from durable_store import SQLiteReplayStore

SECRET = b"development-test-key-32-bytes-0123456789"
PAYEE = "acct_fake_payee"
ACCOUNT = "fake-source-a"
NOW = 1795280000

GOOD_RESERVATIONS = """CREATE TABLE reservations (
    request_id TEXT PRIMARY KEY, nonce TEXT UNIQUE, payee_id TEXT NOT NULL,
    utc_day TEXT NOT NULL, cents INTEGER NOT NULL CHECK(cents > 0),
    created_at INTEGER NOT NULL)"""
GOOD_SCOPE = """CREATE TABLE ledger_scope (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1), account_id TEXT NOT NULL)"""


def pay(store, request_id, nonce, amount="40.00"):
    token = sign_approval(PAYEE, amount, request_id, nonce, NOW + 120, SECRET, account_id=ACCOUNT)
    policy = Policy(frozenset({PAYEE}), Decimal("50"), max_daily_usd=Decimal("100"), account_id=ACCOUNT)
    return authorize(PAYEE, amount, policy, request_id=request_id, approval_token=token,
                     approval_secret=SECRET, replay_store=store)


class LedgerIntegrityTests(unittest.TestCase):
    def setUp(self):
        clock = patch("Payment_guard.time.time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "guard.db")

    def make(self, *statements):
        with sqlite3.connect(self.path) as conn:
            for statement in statements:
                conn.execute(statement)
        conn.close()

    def rows(self):
        conn = sqlite3.connect(self.path)
        try:
            return conn.execute("SELECT request_id FROM reservations ORDER BY request_id").fetchall()
        finally:
            conn.close()

    def test_weakened_schemas_are_refused_at_open(self):
        cases = {
            "nonce not unique": GOOD_RESERVATIONS.replace("nonce TEXT UNIQUE", "nonce TEXT"),
            "nonce typed TEXTUNIQUE (look-alike, no constraint)":
                GOOD_RESERVATIONS.replace("nonce TEXT UNIQUE", "nonce TEXTUNIQUE"),
            "request_id not a key": GOOD_RESERVATIONS.replace("request_id TEXT PRIMARY KEY",
                                                              "request_id TEXT"),
            "no positive-cents check": GOOD_RESERVATIONS.replace(" CHECK(cents > 0)", ""),
            "check allows zero": GOOD_RESERVATIONS.replace("CHECK(cents > 0)", "CHECK(cents >= 0)"),
            "payee may be null": GOOD_RESERVATIONS.replace("payee_id TEXT NOT NULL", "payee_id TEXT"),
            "extra column": GOOD_RESERVATIONS.replace("created_at INTEGER NOT NULL)",
                                                      "created_at INTEGER NOT NULL, note TEXT)"),
        }
        for why, table in cases.items():
            with self.subTest(why):
                if os.path.exists(self.path):
                    os.remove(self.path)
                self.make(table)
                with self.assertRaises(ValueError) as caught:
                    SQLiteReplayStore(self.path)
                self.assertIn("Refusing ledger", str(caught.exception))

    def test_scope_table_without_singleton_check_is_refused(self):
        self.make(GOOD_RESERVATIONS,
                  "CREATE TABLE ledger_scope (singleton INTEGER PRIMARY KEY, account_id TEXT NOT NULL)")
        with self.assertRaises(ValueError):
            SQLiteReplayStore(self.path)

    def test_any_trigger_is_refused_at_open(self):
        SQLiteReplayStore(self.path)
        self.make("""CREATE TRIGGER forget AFTER INSERT ON reservations
                     BEGIN DELETE FROM reservations WHERE request_id = NEW.request_id; END""")
        with self.assertRaises(ValueError) as caught:
            SQLiteReplayStore(self.path)
        self.assertIn("trigger", str(caught.exception))

    def test_trigger_added_after_open_blocks_reserve(self):
        # Without the check, this trigger erases every reservation, so the same
        # approval could be replayed and the daily cap would never fill.
        store = SQLiteReplayStore(self.path)
        self.assertTrue(pay(store, "r1", "n1").allowed)
        self.make("""CREATE TRIGGER forget AFTER INSERT ON reservations
                     BEGIN DELETE FROM reservations WHERE request_id = NEW.request_id; END""")
        refused = pay(store, "r2", "n2")
        self.assertFalse(refused.allowed)
        self.assertEqual(refused.reason, "Reservation ledger failed integrity check")
        self.assertEqual(self.rows(), [("r1",)])
        self.assertFalse(pay(store, "r1", "n1").allowed)

    def test_constraint_dropped_after_open_blocks_reserve(self):
        store = SQLiteReplayStore(self.path)
        self.assertTrue(pay(store, "r1", "n1", amount="10.00").allowed)
        conn = sqlite3.connect(self.path)
        try:
            conn.executescript(f"""
                BEGIN;
                ALTER TABLE reservations RENAME TO old_reservations;
                {GOOD_RESERVATIONS.replace(" CHECK(cents > 0)", "")};
                INSERT INTO reservations SELECT * FROM old_reservations;
                DROP TABLE old_reservations;
                INSERT INTO reservations VALUES('credit', 'credit-n', 'x', 'x', -100000, {NOW});
                COMMIT;""")
        finally:
            conn.close()
        # The -$1000 row would otherwise make the rolling total negative.
        refused = pay(store, "r2", "n2")
        self.assertFalse(refused.allowed)
        self.assertEqual(refused.reason, "Reservation ledger failed integrity check")

    def test_differently_formatted_but_equal_schema_is_accepted(self):
        self.make(GOOD_SCOPE.replace("\n    ", " ").lower(), GOOD_RESERVATIONS.replace("\n    ", "\n\n  "))
        store = SQLiteReplayStore(self.path)
        self.assertTrue(pay(store, "r1", "n1").allowed)
        self.assertFalse(pay(store, "r1", "n1").allowed)

    def test_probes_leave_no_rows(self):
        store = SQLiteReplayStore(self.path)
        SQLiteReplayStore(self.path)
        self.assertEqual(self.rows(), [])
        self.assertTrue(pay(store, "r1", "n1", amount="10.00").allowed)
        self.assertFalse(pay(store, "r1", "n1", amount="10.00").allowed)
        self.assertEqual(self.rows(), [("r1",)])
        conn = sqlite3.connect(self.path)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ledger_scope").fetchone()[0], 1)
        finally:
            conn.close()
        # Budget is untouched by the probes: $90 more fits under the $100 cap.
        self.assertTrue(pay(store, "r2", "n2", amount="45.00").allowed)
        self.assertTrue(pay(store, "r3", "n3", amount="45.00").allowed)
        self.assertFalse(pay(store, "r4", "n4", amount="0.01").allowed)


if __name__ == "__main__":
    unittest.main()
