"""Atomic, durable, SQLite-backed budget and replay reservations.

This is an integration building block, NOT a payment processor. The caller
must retain sole custody of this database, serialize payment-provider actions
with its own idempotency key, and reconcile settlement independently.
"""
from contextlib import closing
from dataclasses import dataclass
import hashlib
import hmac
import json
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
# Emergency brake: one row. While engaged=1 every reservation is refused.
# Anyone with the store may engage it (the safe direction). Releasing needs a
# short-lived token signed by the backend for this account and this engagement
# (generation), so a token cannot release a later engagement. The row is
# created only together with its table: if it goes missing later, reservations
# stay refused rather than being treated as released.
_BRAKE_TABLE = """CREATE TABLE IF NOT EXISTS emergency_brake (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                engaged INTEGER NOT NULL CHECK(engaged IN (0, 1)),
                generation INTEGER NOT NULL CHECK(generation >= 0),
                reason TEXT NOT NULL,
                changed_at INTEGER NOT NULL
            )"""
_SCHEMA = (_SCOPE_TABLE, _RESERVATIONS_TABLE, _CREATED_INDEX, _BRAKE_TABLE)
_BRAKE_FIELDS = ("engaged", "generation", "reason", "changed_at")
_BRAKE_RELEASE_DOMAIN = b"agent-payment-guard/brake-release/v1|"
BRAKE_RELEASE_MAX_LIFETIME_SECONDS = 300
_BRAKE_REASON_MAX = 500


def _brake_release_payload(account_id: str, generation: int, expires_at: int) -> bytes:
    return json.dumps({"action": "release_brake", "account_id": account_id,
                       "generation": generation, "expires_at": expires_at},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sign_brake_release(account_id: str, generation: int, expires_at: int, secret: bytes, *, now: int) -> str:
    """Backend ONLY, after an authenticated human decides to resume payments.

    Binds the release to one account and one engagement (generation, from
    brake_status()), valid for at most 5 minutes. Never give it to an agent.
    """
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError("Signing secret must be at least 32 bytes")
    if not isinstance(account_id, str) or not account_id.strip() or len(account_id) > 256:
        raise ValueError("Invalid account scope")
    if type(generation) is not int or generation < 1:
        raise ValueError("Invalid brake generation")
    if type(now) is not int or type(expires_at) is not int or not now < expires_at <= now + BRAKE_RELEASE_MAX_LIFETIME_SECONDS:
        raise ValueError("Release must expire within 5 minutes of signing")
    data = _brake_release_payload(account_id, generation, expires_at)
    mac = hmac.new(secret, _BRAKE_RELEASE_DOMAIN + data, hashlib.sha256).hexdigest()
    return data.decode("ascii") + "." + mac


@dataclass(frozen=True)
class BrakeStatus:
    """engaged is None when the brake state is missing or unreadable (treat as engaged)."""
    engaged: bool | None
    generation: int = 0
    reason: str = ""
    changed_at: int = 0


# (name, declared type, NOT NULL, primary-key position) per column, as
# PRAGMA table_info reports them.
_EXPECTED_COLUMNS = {
    "ledger_scope": [("singleton", "INTEGER", 0, 1), ("account_id", "TEXT", 1, 0)],
    "reservations": [("request_id", "TEXT", 0, 1), ("nonce", "TEXT", 0, 0),
                     ("payee_id", "TEXT", 1, 0), ("utc_day", "TEXT", 1, 0),
                     ("cents", "INTEGER", 1, 0), ("created_at", "INTEGER", 1, 0)],
    "emergency_brake": [("singleton", "INTEGER", 0, 1), ("engaged", "INTEGER", 1, 0),
                        ("generation", "INTEGER", 1, 0), ("reason", "TEXT", 1, 0),
                        ("changed_at", "INTEGER", 1, 0)],
}
# Optional tamper-evident audit chain (see SQLiteReplayStore audit_key). Each
# row carries an HMAC over its own content and the previous row's MAC, under a
# key only the payment backend holds. Editing, deleting, inserting or
# reordering rows breaks the chain; rows cannot be forged without the key.
_AUDIT_TABLE = """CREATE TABLE IF NOT EXISTS audit_chain (
                seq INTEGER PRIMARY KEY,
                kind TEXT NOT NULL,
                body TEXT NOT NULL,
                prev_mac TEXT NOT NULL,
                mac TEXT NOT NULL
            )"""
_AUDIT_DOMAIN = b"agent-payment-guard/audit/v1|"
_AUDIT_FIELDS = ("request_id", "nonce", "payee_id", "utc_day", "cents", "created_at")


def _audit_canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _audit_mac(key: bytes, seq: int, kind: str, prev_mac: str, body: str) -> str:
    message = _audit_canonical({"seq": seq, "kind": kind, "prev": prev_mac, "body": body})
    return hmac.new(key, _AUDIT_DOMAIN + message.encode("ascii"), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class AuditReport:
    """Result of SQLiteReplayStore.verify_audit(). ok=False means do not trust the ledger."""
    ok: bool
    reason: str
    head_seq: int = 0
    head_mac: str = ""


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

    def __init__(self, path: str, account_id: str | None = None, *, audit_key: bytes | None = None):
        if not isinstance(path, str) or not path.strip() or path == ":memory:":
            raise ValueError("A durable SQLite file path is required")
        if account_id is not None and not self._valid_account(account_id):
            raise ValueError("Invalid account scope")
        if audit_key is not None and (not isinstance(audit_key, bytes) or len(audit_key) < 32):
            raise ValueError("Audit key must be at least 32 bytes")
        self.path = path
        self._audit_key = audit_key
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                brake_existed = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='emergency_brake'").fetchone()
                for statement in _SCHEMA:
                    conn.execute(statement)
                if not brake_existed:
                    conn.execute("INSERT INTO emergency_brake(singleton, engaged, generation, reason, changed_at) "
                                 "VALUES(1, 0, 0, '', 0)")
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
            if audit_key is not None:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    self._audit_open(conn)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise

    # --- audit chain -----------------------------------------------------

    @staticmethod
    def _audit_rows(conn):
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_chain'").fetchone():
            return None
        return conn.execute("SELECT seq, kind, body, prev_mac, mac FROM audit_chain ORDER BY seq").fetchall()

    def _audit_tail_ok(self, conn):
        """(seq, mac) of the last row if its MAC verifies under this key, else None."""
        row = conn.execute(
            "SELECT seq, kind, body, prev_mac, mac FROM audit_chain ORDER BY seq DESC LIMIT 1").fetchone()
        if row is None:
            return None
        seq, kind, body, prev_mac, mac = row
        if type(seq) is not int or not all(isinstance(v, str) for v in (kind, body, prev_mac, mac)):
            return None
        if not hmac.compare_digest(mac, _audit_mac(self._audit_key, seq, kind, prev_mac, body)):
            return None
        return seq, mac

    def _audit_append(self, conn, kind: str, body: dict, tail):
        seq, prev = tail if tail else (0, "")
        text = _audit_canonical(body)
        mac = _audit_mac(self._audit_key, seq + 1, kind, prev, text)
        conn.execute("INSERT INTO audit_chain(seq, kind, body, prev_mac, mac) VALUES(?, ?, ?, ?, ?)",
                     (seq + 1, kind, text, prev, mac))
        return seq + 1, mac

    @staticmethod
    def _reservation_body(row, account_id):
        body = dict(zip(_AUDIT_FIELDS, row))
        body["account_id"] = account_id
        return body

    def _audit_open(self, conn):
        """Within a write transaction: start the chain, or check its last row."""
        conn.execute(_AUDIT_TABLE)
        has_rows = conn.execute("SELECT 1 FROM audit_chain LIMIT 1").fetchone()
        if has_rows:
            if self._audit_tail_ok(conn) is None:
                raise ValueError("Refusing ledger: audit chain does not verify with this key")
            return
        # A new chain adopts reservations already in the ledger, so every
        # reservation row has exactly one audit entry from here on.
        scope = conn.execute("SELECT account_id FROM ledger_scope WHERE singleton = 1").fetchone()
        tail = self._audit_append(conn, "genesis", {"format": 1}, None)
        rows = conn.execute("SELECT " + ", ".join(_AUDIT_FIELDS) + " FROM reservations ORDER BY created_at, request_id")
        for row in rows.fetchall():
            tail = self._audit_append(conn, "adopted", self._reservation_body(row, scope[0] if scope else None), tail)
        brake = conn.execute("SELECT " + ", ".join(_BRAKE_FIELDS) + " FROM emergency_brake WHERE singleton = 1").fetchone()
        if brake is not None and (brake[0] or brake[1]):
            self._audit_append(conn, "brake", dict(zip(_BRAKE_FIELDS, brake)), tail)

    def audit_head(self):
        """(seq, mac) of the newest audit entry, to copy somewhere the ledger's
        host cannot rewrite (another system, a log service, printed). Pass it
        back to verify_audit(expected_head=...) to detect a rolled-back or
        replaced ledger, which the chain alone cannot see. None if unavailable."""
        if self._audit_key is None:
            return None
        try:
            with closing(self._connect()) as conn:
                return self._audit_tail_ok(conn)
        except sqlite3.Error:
            return None

    def verify_audit(self, expected_head=None) -> AuditReport:
        """Check the whole audit chain and that it matches the reservations table.

        Detects edited, deleted, inserted or reordered audit rows, reservation
        rows changed or removed after they were written, and reservations
        written without an audit entry. Cannot detect the newest rows being cut
        off together, or the whole file being replaced, unless expected_head
        (a value from audit_head() kept elsewhere) is given. Fails closed.
        """
        if self._audit_key is None:
            return AuditReport(False, "No audit key configured")
        if expected_head is not None and not (
                isinstance(expected_head, tuple) and len(expected_head) == 2
                and type(expected_head[0]) is int and expected_head[0] > 0
                and isinstance(expected_head[1], str)):
            return AuditReport(False, "Invalid expected head")
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN")
                try:
                    return self._verify(conn, expected_head)
                finally:
                    conn.execute("ROLLBACK")
        except (sqlite3.Error, ValueError, TypeError, KeyError, AttributeError):
            return AuditReport(False, "Audit chain unavailable or invalid")

    def _verify(self, conn, expected_head):
        rows = self._audit_rows(conn)
        if not rows:
            return AuditReport(False, "No audit chain in this ledger")
        prev, audited, seen_head, brake = "", {}, expected_head is None, None
        for index, (seq, kind, body, prev_mac, mac) in enumerate(rows, start=1):
            if seq != index:
                return AuditReport(False, f"Audit entry missing or out of order at {index}")
            if not all(isinstance(v, str) for v in (kind, body, prev_mac, mac)) or prev_mac != prev:
                return AuditReport(False, f"Audit chain broken at entry {seq}")
            if not hmac.compare_digest(mac, _audit_mac(self._audit_key, seq, kind, prev_mac, body)):
                return AuditReport(False, f"Audit entry {seq} was altered or signed with another key")
            if (seq == 1) != (kind == "genesis"):
                return AuditReport(False, f"Unexpected audit entry kind at {seq}")
            if kind in ("reserved", "adopted"):
                fields = json.loads(body)
                if fields["request_id"] in audited:
                    return AuditReport(False, f"Request audited twice at entry {seq}")
                audited[fields["request_id"]] = fields
            elif kind == "brake":
                brake = json.loads(body)
            elif kind != "genesis":
                return AuditReport(False, f"Unknown audit entry kind at {seq}")
            if expected_head is not None and seq == expected_head[0]:
                if not hmac.compare_digest(mac, expected_head[1]):
                    return AuditReport(False, "Audit chain differs from the saved head")
                seen_head = True
            prev = mac
        if not seen_head:
            return AuditReport(False, "Audit chain is shorter than the saved head (rolled back or replaced)")
        scope = conn.execute("SELECT account_id FROM ledger_scope WHERE singleton = 1").fetchone()
        ledger = {}
        for row in conn.execute("SELECT " + ", ".join(_AUDIT_FIELDS) + " FROM reservations"):
            ledger[row[0]] = self._reservation_body(row, scope[0] if scope else None)
        for request_id, fields in ledger.items():
            if request_id not in audited:
                return AuditReport(False, "Reservation without an audit entry")
            if audited[request_id] != fields:
                return AuditReport(False, "Reservation differs from its audit entry")
        if set(audited) - set(ledger):
            return AuditReport(False, "Audited reservation missing from the ledger")
        row = conn.execute("SELECT " + ", ".join(_BRAKE_FIELDS) + " FROM emergency_brake WHERE singleton = 1").fetchone()
        if row is None:
            return AuditReport(False, "Emergency brake state missing")
        if dict(zip(_BRAKE_FIELDS, row)) != (brake or {"engaged": 0, "generation": 0, "reason": "", "changed_at": 0}):
            return AuditReport(False, "Emergency brake state differs from its audit entry")
        return AuditReport(True, "Audit chain verified", rows[-1][0], rows[-1][4])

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
            ("second brake row", "INSERT INTO emergency_brake VALUES(2, 0, 0, ?, 0)", (tag,)),
            ("brake state other than 0 or 1", "INSERT INTO emergency_brake VALUES(3, 2, 0, ?, 0)", (tag,)),
            ("negative brake generation", "INSERT INTO emergency_brake VALUES(4, 0, -1, ?, 0)", (tag,)),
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

    # --- emergency brake ---------------------------------------------------

    def _brake_problem(self, conn):
        """Within a write transaction: why reservations must stop, or None."""
        row = conn.execute("SELECT " + ", ".join(_BRAKE_FIELDS) + " FROM emergency_brake WHERE singleton = 1").fetchone()
        if row is None:
            return "Emergency brake state missing"
        state = dict(zip(_BRAKE_FIELDS, row))
        if self._audit_key is not None:
            # The brake row must match its newest audit entry, so a direct
            # UPDATE of the file cannot quietly release it.
            last = conn.execute("SELECT seq, kind, body, prev_mac, mac FROM audit_chain "
                                "WHERE kind = 'brake' ORDER BY seq DESC LIMIT 1").fetchone()
            if last is None:
                expected = {"engaged": 0, "generation": 0, "reason": "", "changed_at": 0}
            else:
                seq, kind, body, prev_mac, mac = last
                if not isinstance(body, str) or not isinstance(mac, str) or not hmac.compare_digest(
                        mac, _audit_mac(self._audit_key, seq, kind, prev_mac, body)):
                    return "Emergency brake audit entry failed integrity check"
                expected = json.loads(body)
            if state != expected and not (state["engaged"] == 1 and state["generation"] > expected.get("generation", 0)):
                return "Emergency brake state failed integrity check"
        if state["engaged"] != 0:
            return "Emergency brake engaged"
        return None

    def brake_status(self) -> BrakeStatus:
        """Current brake state. engaged=None means missing or unreadable: treat as engaged."""
        try:
            with closing(self._connect()) as conn:
                row = conn.execute("SELECT " + ", ".join(_BRAKE_FIELDS)
                                   + " FROM emergency_brake WHERE singleton = 1").fetchone()
        except sqlite3.Error:
            return BrakeStatus(None)
        if row is None or row[0] not in (0, 1):
            return BrakeStatus(None)
        return BrakeStatus(bool(row[0]), row[1], row[2], row[3])

    def engage_brake(self, reason: str, now: int) -> BrakeStatus:
        """Stop every new reservation until a signed release. Needs no key.

        Engaging an already engaged brake keeps its generation, so an
        outstanding release token still matches. Returns the new state, or
        raises if the brake could not be written (callers should then stop
        payments by other means).
        """
        if not isinstance(reason, str) or not reason.strip() or len(reason) > _BRAKE_REASON_MAX:
            raise ValueError("A short reason is required")
        if type(now) is not int or now < 0:
            raise ValueError("Invalid timestamp")
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT engaged, generation FROM emergency_brake WHERE singleton = 1").fetchone()
                if row is None:
                    raise ValueError("Emergency brake state missing")
                generation = row[1] if row[0] == 1 else row[1] + 1
                state = {"engaged": 1, "generation": generation, "reason": reason, "changed_at": now}
                conn.execute("UPDATE emergency_brake SET engaged = 1, generation = ?, reason = ?, changed_at = ? "
                             "WHERE singleton = 1", (generation, reason, now))
                self._audit_brake(conn, state)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return BrakeStatus(True, generation, reason, now)

    def release_brake(self, release_token: str, secret: bytes, reason: str, now: int):
        """Resume reservations with a token from sign_brake_release().

        Returns (released, message). Refuses a token for another account,
        another engagement, an expired or tampered token, and a ledger that
        fails its integrity checks. Fails closed.
        """
        if not isinstance(reason, str) or not reason.strip() or len(reason) > _BRAKE_REASON_MAX:
            return False, "A short reason is required"
        if type(now) is not int or now < 0:
            return False, "Invalid timestamp"
        if not isinstance(secret, bytes) or len(secret) < 32 or not isinstance(release_token, str) \
                or len(release_token) > 2048:
            return False, "Invalid release token"
        data, _, mac = release_token.rpartition(".")
        try:
            payload = json.loads(data)
            raw = data.encode("ascii")
        except (ValueError, UnicodeError):
            return False, "Invalid release token"
        expected_mac = hmac.new(secret, _BRAKE_RELEASE_DOMAIN + raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, expected_mac):
            return False, "Invalid release token"
        if (not isinstance(payload, dict) or set(payload) != {"action", "account_id", "generation", "expires_at"}
                or payload["action"] != "release_brake" or type(payload["generation"]) is not int
                or type(payload["expires_at"]) is not int or not isinstance(payload["account_id"], str)
                or raw != _brake_release_payload(payload["account_id"], payload["generation"], payload["expires_at"])):
            return False, "Invalid release token"
        if not now < payload["expires_at"] <= now + BRAKE_RELEASE_MAX_LIFETIME_SECONDS:
            return False, "Release token expired"
        try:
            with closing(self._connect()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    if self._schema_problem(conn):
                        conn.execute("ROLLBACK")
                        return False, "Reservation ledger failed integrity check"
                    scope = conn.execute("SELECT account_id FROM ledger_scope WHERE singleton = 1").fetchone()
                    if scope is None or scope[0] != payload["account_id"]:
                        conn.execute("ROLLBACK")
                        return False, "Release token is for a different account"
                    row = conn.execute("SELECT engaged, generation FROM emergency_brake WHERE singleton = 1").fetchone()
                    if row is None:
                        conn.execute("ROLLBACK")
                        return False, "Emergency brake state missing"
                    if row[0] != 1:
                        conn.execute("ROLLBACK")
                        return False, "Emergency brake is not engaged"
                    if row[1] != payload["generation"]:
                        conn.execute("ROLLBACK")
                        return False, "Release token is for a different engagement"
                    if self._audit_key is not None and self._audit_tail_ok(conn) is None:
                        conn.execute("ROLLBACK")
                        return False, "Audit chain failed integrity check"
                    if self._audit_key is None and self._audit_rows_exist(conn):
                        conn.execute("ROLLBACK")
                        return False, "Ledger requires its audit key"
                    state = {"engaged": 0, "generation": row[1], "reason": reason, "changed_at": now}
                    conn.execute("UPDATE emergency_brake SET engaged = 0, reason = ?, changed_at = ? "
                                 "WHERE singleton = 1", (reason, now))
                    self._audit_brake(conn, state)
                    conn.execute("COMMIT")
                    return True, "Emergency brake released"
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
        except (sqlite3.Error, ValueError, TypeError):
            return False, "Reservation ledger unavailable or invalid"

    def _audit_brake(self, conn, state):
        """Record a brake change in the audit chain when this store has the key."""
        if self._audit_key is None or not self._audit_rows_exist(conn):
            return
        tail = self._audit_tail_ok(conn)
        if tail is None:
            # Engaging must still work on a damaged chain; the row change is
            # written and verify_audit() will report the chain as broken.
            return
        self._audit_append(conn, "brake", state, tail)

    @staticmethod
    def _audit_rows_exist(conn) -> bool:
        return bool(conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_chain'").fetchone()
            and conn.execute("SELECT 1 FROM audit_chain LIMIT 1").fetchone())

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
                tail = None
                if self._audit_key is not None:
                    tail = self._audit_tail_ok(conn) if self._audit_rows_exist(conn) else None
                    if tail is None:
                        conn.execute("ROLLBACK")
                        return False, "Audit chain failed integrity check"
                elif self._audit_rows_exist(conn):
                    # A worker without the key must not add unaudited rows.
                    conn.execute("ROLLBACK")
                    return False, "Ledger requires its audit key"
                brake_problem = self._brake_problem(conn)
                if brake_problem:
                    conn.execute("ROLLBACK")
                    return False, brake_problem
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
                if self._audit_key is not None:
                    self._audit_append(conn, "reserved", self._reservation_body(
                        (request_id, nonce, payee_id, utc_day, cents, now), account_id), tail)
                conn.execute("COMMIT")
                return True, "Policy reservation passed; backend must enforce payment outcome"
        except (sqlite3.Error, ValueError, TypeError, OverflowError):
            return False, "Reservation ledger unavailable or invalid"
