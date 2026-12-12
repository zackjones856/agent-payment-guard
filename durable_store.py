"""Atomic, durable, SQLite-backed budget and replay reservations.

This is an integration building block, NOT a payment processor. The caller
must retain sole custody of this database, serialize payment-provider actions
with its own idempotency key, and reconcile settlement independently.
"""
from contextlib import closing
import secrets
import sqlite3
from decimal import Decimal


# The ledger's safety rests on these constraints: PRIMARY KEY and UNIQUE stop
# replays, CHECK(cents > 0) stops a negative row from shrinking the rolling
# total, and the singleton row pins one payment account. CREATE ... IF NOT
# EXISTS keeps whatever table is already there, so an existing file is checked
# against these constraints before it is trusted (see _schema_problem).
_SCOPE_TABLE = """CREATE TABLE IF NOT EXISTS ledger_scope (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                account_id TEXT NOT NULL
            )"""
_RESERVATIONS_TABLE = """CREATE TABLE IF NOT EXISTS reservations (
                request_id TEXT PRIMARY KEY,
                nonce TEXT UNIQUE,
                payee_id TEXT NOT NULL,
                utc_day TEXT NOT NULL,
                cents INTEGER NOT NULL CHECK(cents > 0),
                created_at INTEGER NOT NULL
            )"""
_CREATED_INDEX = "CREATE INDEX IF NOT EXISTS reservations_created ON reservations(created_at)"
_SCHEMA = (_SCOPE_TABLE, _RESERVATIONS_TABLE, _CREATED_INDEX)


# (name, declared type, NOT NULL, primary-key position) per column, as
# PRAGMA table_info reports them.
_EXPECTED_COLUMNS = {
    "ledger_scope": [("singleton", "INTEGER", 0, 1), ("account_id", "TEXT", 1, 0)],
    "reservations": [("request_id", "TEXT", 0, 1), ("nonce", "TEXT", 0, 0),
                     ("payee_id", "TEXT", 1, 0), ("utc_day", "TEXT", 1, 0),
                     ("cents", "INTEGER", 1, 0), ("created_at", "INTEGER", 1, 0)],
}
_PROBE_INSERT = ("INSERT INTO reservations(request_id, nonce, payee_id, utc_day, cents, created_at) "
                 "VALUES(?, ?, 'probe', 'probe', ?, 0)")


class SQLiteReplayStore:
    """Persistent single-host reservation ledger with SQLite write locking.

    Must live on a LOCAL filesystem, not NFS or other distributed mounts.
    All workers serving the same payment account must share the same database.
    For multi-host deployments use a transactional database service instead.

    One database serves exactly one payment account. The account is written
    into the database on first use (or here, when account_id is given) and
    every reservation for any other account is refused, even after restarts.
    """

    def __init__(self, path: str, account_id: str | None = None):
        if not isinstance(path, str) or not path.strip() or path == ":memory:":
            raise ValueError("A durable SQLite file path is required")
        if account_id is not None and not self._valid_account(account_id):
            raise ValueError("Invalid account scope")
        self.path = path
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _SCHEMA:
                    conn.execute(statement)
                problem = self._schema_problem(conn)
                if problem:
                    raise ValueError(f"Refusing ledger: {problem}")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            if account_id is not None:
                conn.execute("BEGIN IMMEDIATE")
                bound = self._bind(conn, account_id)
                conn.execute("COMMIT")
                if bound != account_id:
                    raise ValueError("Ledger belongs to a different account")

    @staticmethod
    def _schema_problem(conn):
        """Return why this database can't be trusted as a ledger, or None.

        Call inside an open write transaction. A ledger made by hand, by an
        older build without these constraints, or altered afterwards could let
        a replay or an over-cap payment through while every query still
        succeeds. So: no triggers anywhere (one could quietly delete or
        rewrite reservations after each insert), the expected columns, and
        then the constraints themselves are exercised with probe rows inside a
        savepoint that is always rolled back. Checking behaviour rather than
        the stored CREATE text accepts any formatting of the same schema and
        catches look-alikes such as a column typed "TEXTUNIQUE".
        """
        triggers = sorted(r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger'"))
        if triggers:
            return "unexpected trigger(s) " + ", ".join(triggers)
        for table, expected in _EXPECTED_COLUMNS.items():
            columns = [(name, str(kind).upper(), notnull, pk) for _, name, kind, notnull, _, pk
                       in conn.execute(f"PRAGMA table_info({table})")]
            if columns != expected:
                return f"table {table} does not have the required columns"
        tag = "probe-" + secrets.token_hex(16)
        must_fail = (
            # (why it must be refused, statement, parameters)
            ("duplicate request_id", _PROBE_INSERT, (tag, tag + "-n2", 1)),
            ("duplicate nonce", _PROBE_INSERT, (tag + "-r2", tag, 1)),
            ("zero cents", _PROBE_INSERT, (tag + "-r3", tag + "-n3", 0)),
            ("negative cents", _PROBE_INSERT, (tag + "-r4", tag + "-n4", -1)),
            ("second scope row", "INSERT INTO ledger_scope(singleton, account_id) VALUES(2, ?)", (tag,)),
        )
        conn.execute("SAVEPOINT ledger_probe")
        try:
            conn.execute(_PROBE_INSERT, (tag, tag, 1))
            for why, statement, params in must_fail:
                try:
                    conn.execute(statement, params)
                except sqlite3.IntegrityError:
                    continue
                return f"ledger accepted a {why}"
            return None
        finally:
            conn.execute("ROLLBACK TO ledger_probe")
            conn.execute("RELEASE ledger_probe")

    @staticmethod
    def _valid_account(account_id) -> bool:
        return isinstance(account_id, str) and bool(account_id.strip()) and len(account_id) <= 256

    @staticmethod
    def _bind(conn, account_id: str) -> str:
        """Within an open write transaction: bind if unbound, return the owner."""
        conn.execute("INSERT OR IGNORE INTO ledger_scope(singleton, account_id) VALUES(1, ?)", (account_id,))
        return conn.execute("SELECT account_id FROM ledger_scope WHERE singleton = 1").fetchone()[0]

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=15000")
        return conn

    @staticmethod
    def _cents(amount: Decimal) -> int:
        value = amount * 100
        # SQLite INTEGER is 64-bit signed. Leave generous headroom for sums.
        if value <= 0 or value > 9_000_000_000_000_000:
            raise ValueError("Out of supported range")
        return int(value)

    def reserve(self, request_id: str, nonce: str | None, payee_id: str,
                utc_day: str, amount: Decimal, daily_cap: Decimal, now: int,
                *, account_id: str | None = None):
        """Atomically reserve against replay and daily cap.

        Returns (allowed, reason). Rejections do not consume money or a nonce.
        A successful reservation cannot be reused even after a process restart.
        Fail closed on database errors; never return an allowance on an error.
        """
        if not self._valid_account(account_id):
            return False, "Ledger account scope required"
        if not isinstance(daily_cap, Decimal) or daily_cap <= 0:
            return False, "Daily spending cap not configured"
        try:
            cents = self._cents(amount)
            cap_cents = self._cents(daily_cap)
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                problem = self._schema_problem(conn)
                if problem:
                    conn.execute("ROLLBACK")
                    return False, "Reservation ledger failed integrity check"
                if self._bind(conn, account_id) != account_id:
                    conn.execute("ROLLBACK")
                    return False, "Ledger belongs to a different account"
                duplicate = conn.execute(
                    "SELECT 1 FROM reservations WHERE request_id = ? OR (nonce IS NOT NULL AND nonce = ?) LIMIT 1",
                    (request_id, nonce),
                ).fetchone()
                if duplicate:
                    conn.execute("ROLLBACK")
                    return False, "Replay or duplicate request"
                total = conn.execute(
                    "SELECT COALESCE(SUM(cents), 0) FROM reservations WHERE created_at > ?",
                    (now - 86400,),
                ).fetchone()[0]
                if total > cap_cents - cents:
                    conn.execute("ROLLBACK")
                    return False, "Daily spending cap exceeded"
                conn.execute(
                    "INSERT INTO reservations(request_id, nonce, payee_id, utc_day, cents, created_at) VALUES(?, ?, ?, ?, ?, ?)",
                    (request_id, nonce, payee_id, utc_day, cents, now),
                )
                conn.execute("COMMIT")
                return True, "Policy reservation passed; backend must enforce payment outcome"
        except (sqlite3.Error, ValueError, TypeError, OverflowError):
            return False, "Reservation ledger unavailable or invalid"
