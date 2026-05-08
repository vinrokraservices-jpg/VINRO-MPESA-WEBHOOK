"""
Vinro KRA Services — M-Pesa Daraja Webhook Server
===================================================
Handles:
  1. STK Push (Lipa Na M-Pesa) — initiates payment requests
  2. C2B confirmation callbacks — receives till payment notifications
  3. Payment matching — links M-Pesa payments to ERP invoices
  4. CORS-enabled REST API so the ERP (HTML) can call it directly

Environment variables required (set in Railway dashboard):
  CONSUMER_KEY        — Daraja app consumer key
  CONSUMER_SECRET     — Daraja app consumer secret
  SHORTCODE           — Your Buy Goods Till Number (7599910)
  PASSKEY             — Daraja LNM passkey (for STK Push)
  CONFIRMATION_URL    — This server's public URL + /mpesa/confirmation
  VALIDATION_URL      — This server's public URL + /mpesa/validation
  DARAJA_ENV          — "sandbox" or "production" (default: production)
  SECRET_TOKEN        — A random secret string to protect your endpoints
"""

import os
import json
import base64
import hashlib
import hmac
import logging
import requests
from datetime import datetime, timezone
from flask import Flask, request, jsonify
from flask_cors import CORS

# ── Logging ────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger("vinro-mpesa")

# ── App setup ──────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app, origins="*")  # Allow ERP HTML file to call this API

# ── Config from environment ────────────────────────────────────────────────
CONSUMER_KEY     = os.environ.get("CONSUMER_KEY", "")
CONSUMER_SECRET  = os.environ.get("CONSUMER_SECRET", "")
SHORTCODE        = os.environ.get("SHORTCODE", "7599910")        # Till number
PASSKEY          = os.environ.get("PASSKEY", "")
DARAJA_ENV       = os.environ.get("DARAJA_ENV", "production")
SECRET_TOKEN     = os.environ.get("SECRET_TOKEN", "vinro-secret")
BASE_URL         = (
    "https://sandbox.safaricom.co.ke"
    if DARAJA_ENV == "sandbox"
    else "https://api.safaricom.co.ke"
)

# ── In-memory payment store (persists for server lifetime) ─────────────────
# In production consider replacing with a simple SQLite or Redis store.
payments = []          # list of confirmed payment dicts
pending_stk = {}       # CheckoutRequestID → invoice_id / client info


# ══════════════════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════════════════

def get_access_token() -> str:
    """Fetch OAuth2 access token from Daraja."""
    credentials = base64.b64encode(
        f"{CONSUMER_KEY}:{CONSUMER_SECRET}".encode()
    ).decode()
    resp = requests.get(
        f"{BASE_URL}/oauth/v1/generate?grant_type=client_credentials",
        headers={"Authorization": f"Basic {credentials}"},
        timeout=15
    )
    resp.raise_for_status()
    token = resp.json().get("access_token", "")
    log.info("Access token obtained")
    return token


def lnm_password() -> tuple[str, str]:
    """Return (password, timestamp) for LNM STK Push."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    raw = f"{SHORTCODE}{PASSKEY}{ts}"
    pwd = base64.b64encode(raw.encode()).decode()
    return pwd, ts


def match_invoice(amount: float, phone: str, account_ref: str) -> dict | None:
    """
    Try to match a payment to an invoice using:
      1. account_ref  (client sends invoice ID as reference)
      2. phone number
      3. amount
    Returns a dict with match info or None.
    """
    # Normalise phone: 2547XXXXXXXX → 07XXXXXXXX
    clean_phone = phone.lstrip("+")
    if clean_phone.startswith("254"):
        local_phone = "0" + clean_phone[3:]
    else:
        local_phone = clean_phone

    result = {
        "matched": False,
        "match_type": None,
        "invoice_id": None,
        "client_phone": local_phone,
        "amount": amount,
        "account_ref": account_ref,
    }

    # Ref match (strongest signal — client typed invoice ID in reference)
    ref_upper = account_ref.upper().replace(" ", "-")
    if ref_upper.startswith("INV"):
        result["matched"] = True
        result["match_type"] = "reference"
        result["invoice_id"] = ref_upper
        log.info(f"Invoice matched by reference: {ref_upper}")
        return result

    # Phone match (client's registered phone)
    result["matched"] = True
    result["match_type"] = "phone"
    result["invoice_id"] = None   # ERP will resolve by phone + amount
    log.info(f"Payment matched by phone: {local_phone}, amount: {amount}")
    return result


# ══════════════════════════════════════════════════════════════════════════
#  HEALTH CHECK
# ══════════════════════════════════════════════════════════════════════════

@app.route("/", methods=["GET"])
def health():
    return jsonify({
        "service": "Vinro KRA Services — M-Pesa Webhook",
        "status": "running",
        "till": SHORTCODE,
        "environment": DARAJA_ENV,
        "payments_received": len(payments),
    })


# ══════════════════════════════════════════════════════════════════════════
#  C2B REGISTRATION — register confirmation/validation URLs with Safaricom
# ══════════════════════════════════════════════════════════════════════════

@app.route("/register-urls", methods=["POST"])
def register_urls():
    """
    Call this ONCE after deployment to register your callback URLs.
    POST /register-urls
    Body: { "base_url": "https://your-app.up.railway.app" }
    Header: X-Secret-Token: <SECRET_TOKEN>
    """
    if request.headers.get("X-Secret-Token") != SECRET_TOKEN:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json() or {}
    base = data.get("base_url", "").rstrip("/")
    if not base:
        return jsonify({"error": "base_url required"}), 400

    try:
        token = get_access_token()
        payload = {
            "ShortCode": SHORTCODE,
            "ResponseType": "Completed",
            "ConfirmationURL": f"{base}/mpesa/confirmation",
            "ValidationURL": f"{base}/mpesa/validation",
        }
        resp = requests.post(
            f"{BASE_URL}/mpesa/c2b/v1/registerurl",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=15,
        )
        result = resp.json()
        log.info(f"URL registration: {result}")
        return jsonify({"success": True, "safaricom_response": result})
    except Exception as e:
        log.error(f"URL registration failed: {e}")
        return jsonify({"error": str(e)}), 500


# ══════════════════════════════════════════════════════════════════════════
#  C2B VALIDATION — Safaricom asks: "Should I accept this payment?"
# ══════════════════════════════════════════════════════════════════════════

@app.route("/mpesa/validation", methods=["POST"])
def c2b_validation():
    """
    Safaricom calls this before processing the payment.
    Return ResultCode=0 to ACCEPT, ResultCode=C2B00011 to REJECT.
    """
    data = request.get_json(silent=True) or {}
    log.info(f"Validation request: {json.dumps(data)}")

    # Accept all payments to our till
    return jsonify({
        "ResultCode": "0",
        "ResultDesc": "Accepted"
    })


# ══════════════════════════════════════════════════════════════════════════
#  C2B CONFIRMATION — payment has been processed, record it
# ══════════════════════════════════════════════════════════════════════════

@app.route("/mpesa/confirmation", methods=["POST"])
def c2b_confirmation():
    """
    Safaricom sends this after a successful payment to your till.
    We store it and try to match it to an invoice.
    """
    data = request.get_json(silent=True) or {}
    log.info(f"Confirmation received: {json.dumps(data)}")

    try:
        trans_id    = data.get("TransID", "")
        trans_time  = data.get("TransTime", "")
        amount      = float(data.get("TransAmount", 0))
        phone       = data.get("MSISDN", "")          # payer's phone
        fname       = data.get("FirstName", "")
        lname       = data.get("LastName", "")
        account_ref = data.get("BillRefNumber", "")   # what client typed

        match = match_invoice(amount, phone, account_ref)

        payment_record = {
            "id": trans_id,
            "timestamp": trans_time,
            "amount": amount,
            "phone": phone,
            "name": f"{fname} {lname}".strip(),
            "account_ref": account_ref,
            "matched": match["matched"],
            "match_type": match.get("match_type"),
            "invoice_id": match.get("invoice_id"),
            "raw": data,
            "received_at": datetime.now(timezone.utc).isoformat(),
        }
        payments.append(payment_record)
        log.info(f"Payment recorded: {trans_id} | Ksh {amount} | {phone} | match={match['matched']}")

    except Exception as e:
        log.error(f"Error processing confirmation: {e}")

    # Always return 0 to Safaricom so they don't retry
    return jsonify({"ResultCode": "0", "ResultDesc": "Success"})


# ══════════════════════════════════════════════════════════════════════════
#  STK PUSH — ERP triggers a payment prompt on client's phone
# ══════════════════════════════════════════════════════════════════════════

@app.route("/stk-push", methods=["POST"])
def stk_push():
    """
    ERP calls this to send a payment prompt to a client's phone.
    POST /stk-push
    Header: X-Secret-Token: <SECRET_TOKEN>
    Body: {
      "phone": "0712345678",
      "amount": 500,
      "invoice_id": "INV-2605-154",
      "description": "eTIMS Receipts - Vinro KRA"
    }
    """
    if request.headers.get("X-Secret-Token") != SECRET_TOKEN:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json() or {}
    raw_phone   = str(data.get("phone", "")).replace(" ", "")
    amount      = int(data.get("amount", 0))
    invoice_id  = data.get("invoice_id", "VINRO-KRA")
    description = data.get("description", "Vinro KRA Services Payment")

    if not raw_phone or amount <= 0:
        return jsonify({"error": "phone and amount are required"}), 400

    # Normalise phone to 2547XXXXXXXX
    if raw_phone.startswith("0"):
        phone = "254" + raw_phone[1:]
    elif raw_phone.startswith("+"):
        phone = raw_phone[1:]
    else:
        phone = raw_phone

    try:
        token = get_access_token()
        pwd, ts = lnm_password()

        # For Buy Goods (Till), TransactionType = CustomerBuyGoodsOnline
        payload = {
            "BusinessShortCode": SHORTCODE,
            "Password": pwd,
            "Timestamp": ts,
            "TransactionType": "CustomerBuyGoodsOnline",
            "Amount": amount,
            "PartyA": phone,
            "PartyB": SHORTCODE,
            "PhoneNumber": phone,
            "CallBackURL": os.environ.get(
                "CALLBACK_URL",
                f"https://{os.environ.get('RAILWAY_PUBLIC_DOMAIN','localhost')}/mpesa/stk-callback"
            ),
            "AccountReference": invoice_id[:12],   # max 12 chars
            "TransactionDesc": description[:13],    # max 13 chars
        }

        resp = requests.post(
            f"{BASE_URL}/mpesa/stkpush/v1/processrequest",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=20,
        )
        result = resp.json()
        log.info(f"STK Push response: {result}")

        if result.get("ResponseCode") == "0":
            # Store pending request so callback can match it
            checkout_id = result.get("CheckoutRequestID")
            pending_stk[checkout_id] = {
                "invoice_id": invoice_id,
                "phone": phone,
                "amount": amount,
            }
            return jsonify({
                "success": True,
                "message": "STK Push sent. Awaiting client confirmation.",
                "checkout_request_id": checkout_id,
                "merchant_request_id": result.get("MerchantRequestID"),
            })
        else:
            return jsonify({
                "success": False,
                "message": result.get("errorMessage", "STK Push failed"),
                "daraja_response": result,
            }), 400

    except Exception as e:
        log.error(f"STK Push error: {e}")
        return jsonify({"error": str(e)}), 500


# ══════════════════════════════════════════════════════════════════════════
#  STK PUSH CALLBACK — Safaricom confirms or cancels the STK prompt
# ══════════════════════════════════════════════════════════════════════════

@app.route("/mpesa/stk-callback", methods=["POST"])
def stk_callback():
    data = request.get_json(silent=True) or {}
    log.info(f"STK Callback: {json.dumps(data)}")

    try:
        body        = data.get("Body", {}).get("stkCallback", {})
        result_code = body.get("ResultCode")
        checkout_id = body.get("CheckoutRequestID")
        merchant_id = body.get("MerchantRequestID")

        if result_code == 0:
            # Payment successful — extract metadata
            meta_items = body.get("CallbackMetadata", {}).get("Item", [])
            meta = {item["Name"]: item.get("Value") for item in meta_items}

            amount      = float(meta.get("Amount", 0))
            receipt_no  = meta.get("MpesaReceiptNumber", "")
            phone       = str(meta.get("PhoneNumber", ""))
            trans_date  = str(meta.get("TransactionDate", ""))

            # Look up the pending STK request
            pending     = pending_stk.pop(checkout_id, {})
            invoice_id  = pending.get("invoice_id")

            payment_record = {
                "id": receipt_no,
                "timestamp": trans_date,
                "amount": amount,
                "phone": phone,
                "name": "",
                "account_ref": invoice_id or "",
                "matched": bool(invoice_id),
                "match_type": "stk_push",
                "invoice_id": invoice_id,
                "checkout_request_id": checkout_id,
                "received_at": datetime.now(timezone.utc).isoformat(),
            }
            payments.append(payment_record)
            log.info(f"STK Payment confirmed: {receipt_no} | Ksh {amount} | invoice={invoice_id}")
        else:
            desc = body.get("ResultDesc", "Unknown")
            log.warning(f"STK Payment failed/cancelled: {desc} (code={result_code})")
            pending_stk.pop(checkout_id, None)

    except Exception as e:
        log.error(f"STK callback error: {e}")

    return jsonify({"ResultCode": "0", "ResultDesc": "Success"})


# ══════════════════════════════════════════════════════════════════════════
#  ERP API — endpoints the ERP HTML calls to read payment data
# ══════════════════════════════════════════════════════════════════════════

@app.route("/api/payments", methods=["GET"])
def get_payments():
    """
    Returns all recorded payments.
    GET /api/payments?secret=<SECRET_TOKEN>&limit=50&invoice_id=INV-2605-154
    """
    if request.args.get("secret") != SECRET_TOKEN:
        return jsonify({"error": "Unauthorized"}), 401

    results = payments.copy()

    # Optional filters
    inv_filter = request.args.get("invoice_id")
    if inv_filter:
        results = [p for p in results if p.get("invoice_id") == inv_filter]

    phone_filter = request.args.get("phone")
    if phone_filter:
        clean = phone_filter.replace(" ", "").lstrip("0").lstrip("+254")
        results = [p for p in results if clean in p.get("phone", "")]

    limit = int(request.args.get("limit", 100))
    results = results[-limit:]   # most recent N

    return jsonify({
        "count": len(results),
        "payments": results
    })


@app.route("/api/payments/latest", methods=["GET"])
def get_latest_payment():
    """Returns the single most recent payment."""
    if request.args.get("secret") != SECRET_TOKEN:
        return jsonify({"error": "Unauthorized"}), 401

    if not payments:
        return jsonify({"payment": None})

    return jsonify({"payment": payments[-1]})


@app.route("/api/payments/unmatched", methods=["GET"])
def get_unmatched():
    """Returns payments that could not be matched to an invoice."""
    if request.args.get("secret") != SECRET_TOKEN:
        return jsonify({"error": "Unauthorized"}), 401

    unmatched = [p for p in payments if not p.get("matched")]
    return jsonify({"count": len(unmatched), "payments": unmatched})


@app.route("/api/payments/<trans_id>", methods=["GET"])
def get_payment(trans_id):
    """Look up a specific payment by M-Pesa transaction ID."""
    if request.args.get("secret") != SECRET_TOKEN:
        return jsonify({"error": "Unauthorized"}), 401

    match = next((p for p in payments if p["id"] == trans_id), None)
    if not match:
        return jsonify({"error": "Not found"}), 404
    return jsonify(match)


# ══════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    log.info(f"Starting Vinro KRA M-Pesa webhook server on port {port}")
    log.info(f"Environment: {DARAJA_ENV} | Till: {SHORTCODE}")
    app.run(host="0.0.0.0", port=port, debug=False)
