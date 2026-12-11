"""Offline Stripe TEST-MODE adapter: signed webhooks -> outcome journal.

No network, no Stripe SDK, no API keys. It only checks data a trusted backend
already received:

* verify_webhook() checks a Stripe-format ``Stripe-Signature`` header
  (``t=<unix>,v1=<hex HMAC-SHA256 of "t.payload">``) with a timestamp
  tolerance, using constant-time comparison.
* ingest_webhook() verifies, parses, REFUSES ``livemode: true`` events, maps a
  small set of PaymentIntent/charge events to journal statuses and records
  them in ProviderOutcomeJournal (which still enforces replay, the reservation
  link and legal transitions).
* receipt_from_payment_intent() turns a PaymentIntent object into the
  ProviderReceipt that guarded_dispatch() expects, and only says "accepted"
  when amount, currency, request id and test mode all match.

Mapping is deliberately conservative: a succeeded PaymentIntent is
"accepted", never "settled". Settlement needs payout/balance reconciliation,
which is out of scope. Refund or dispute events that arrive before a
"settled" record are refused by the journal and must be reconciled by hand.
"""
import hashlib
import hmac
import json

from Payment_guard import _usd
from payment_boundary import ProviderReceipt

DEFAULT_TOLERANCE_SECONDS = 300
MAX_PAYLOAD_BYTES = 256 * 1024

# Stripe event type -> journal status. Anything else is ignored (not recorded).
_EVENT_STATUS = {
    "payment_intent.processing": "pending",
    "payment_intent.requires_action": "pending",
    "payment_intent.succeeded": "accepted",
    "payment_intent.payment_failed": "rejected",
    "payment_intent.canceled": "rejected",
    "charge.dispute.created": "disputed",
}


def _parse_signature_header(header):
    if not isinstance(header, str) or not header or len(header) > 2048:
        return None, []
    timestamp, signatures = None, []
    for part in header.split(","):
        key, sep, value = part.strip().partition("=")
        if not sep:
            continue
        if key == "t":
            if timestamp is not None or not value.isdigit() or len(value) > 12:
                return None, []
            timestamp = int(value)
        elif key == "v1" and len(value) == 64:
            signatures.append(value)
    return timestamp, signatures


def verify_webhook(payload, header, secret, now, tolerance=DEFAULT_TOLERANCE_SECONDS):
    """Return True only for a correctly signed, fresh payload. Never raises."""
    if (not isinstance(payload, bytes) or not payload or len(payload) > MAX_PAYLOAD_BYTES
            or not isinstance(secret, str) or len(secret) < 16
            or type(now) is not int or type(tolerance) is not int or not 0 < tolerance <= 3600):
        return False
    timestamp, signatures = _parse_signature_header(header)
    if timestamp is None or not signatures or abs(now - timestamp) > tolerance:
        return False
    expected = hmac.new(secret.encode("utf-8"), str(timestamp).encode("ascii") + b"." + payload,
                        hashlib.sha256).hexdigest()
    # Check every v1 (Stripe sends several during secret rotation).
    return any(hmac.compare_digest(expected, sig) for sig in signatures)


def _cents_from_usd(amount_usd):
    amount = _usd(amount_usd)
    return None if amount is None else int(amount * 100)


def _status_for(event):
    etype = event.get("type")
    obj = (event.get("data") or {}).get("object") or {}
    if etype == "charge.refunded":
        amount, refunded = obj.get("amount"), obj.get("amount_refunded")
        if type(amount) is not int or type(refunded) is not int or not 0 < refunded <= amount:
            return None
        return "refunded" if refunded == amount else "partially_refunded"
    return _EVENT_STATUS.get(etype)


def _reference_and_request(event):
    obj = (event.get("data") or {}).get("object") or {}
    if not isinstance(obj, dict):
        return None, None
    if obj.get("object") == "payment_intent":
        reference = obj.get("id")
    else:  # charge or dispute: link back to the PaymentIntent
        reference = obj.get("payment_intent")
    metadata = obj.get("metadata") or {}
    request_id = metadata.get("request_id") if isinstance(metadata, dict) else None
    return reference, request_id


def ingest_webhook(journal, payload, header, secret, now, *, request_id_lookup=None):
    """Verify and record one TEST-mode event. Returns (recorded: bool, reason).

    request_id_lookup(reference) may resolve the reservation for charge or
    dispute events whose metadata lacks request_id; it must read the backend's
    own records, never the event body.
    """
    if not verify_webhook(payload, header, secret, now):
        return False, "Signature invalid or stale"
    try:
        event = json.loads(payload)
    except (ValueError, UnicodeError):
        return False, "Malformed event"
    if not isinstance(event, dict) or not isinstance(event.get("id"), str):
        return False, "Malformed event"
    if event.get("livemode") is not False:
        return False, "Live-mode or unmarked event refused"
    status = _status_for(event)
    if status is None:
        return False, "Event type not mapped; ignored"
    reference, request_id = _reference_and_request(event)
    if not isinstance(reference, str) or not reference.startswith("pi_"):
        return False, "Missing PaymentIntent reference"
    if request_id is None and callable(request_id_lookup):
        try:
            request_id = request_id_lookup(reference)
        except Exception:
            request_id = None
    if not isinstance(request_id, str) or not request_id:
        return False, "No reservation request id for this event"
    if not journal.record(event_id=event["id"], request_id=request_id,
                          reference=reference, status=status):
        return False, "Journal refused (duplicate, unreserved or illegal transition)"
    return True, f"Recorded {status}"


def receipt_from_payment_intent(pi, *, request_id, amount_usd):
    """Map a PaymentIntent dict to ProviderReceipt; "accepted" only when it all matches."""
    cents = _cents_from_usd(amount_usd)
    if (not isinstance(pi, dict) or pi.get("object") != "payment_intent"
            or not isinstance(pi.get("id"), str) or not pi["id"].startswith("pi_")
            or cents is None):
        return ProviderReceipt("unknown")
    metadata = pi.get("metadata") or {}
    if (pi.get("livemode") is not False or pi.get("currency") != "usd"
            or pi.get("amount") != cents or not isinstance(metadata, dict)
            or metadata.get("request_id") != request_id):
        return ProviderReceipt("unknown", pi["id"])
    status = pi.get("status")
    if status == "succeeded" and pi.get("amount_received") == cents:
        return ProviderReceipt("accepted", pi["id"])
    if status == "canceled":
        return ProviderReceipt("rejected", pi["id"])
    if status in {"processing", "requires_action", "requires_capture",
                  "requires_confirmation", "requires_payment_method"}:
        return ProviderReceipt("pending", pi["id"])
    return ProviderReceipt("unknown", pi["id"])
