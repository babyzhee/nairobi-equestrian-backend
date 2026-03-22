"""
Nairobi Equestrian booking backend with Safaricom Daraja STK push.

Install:
  pip install flask

Optional:
  copy .env.example to .env and fill in your Daraja credentials

Run:
  python nairobi_equestrian_backend.py

Notes:
  - This backend uses SQLite by default, so it can run without PostgreSQL.
  - Safaricom STK callbacks must hit a public HTTPS URL. For local testing,
    point MPESA_CALLBACK_URL to an HTTPS tunnel such as your server domain.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import sqlite3
import urllib.error
import urllib.request
from pathlib import Path

from flask import Flask, jsonify, request, g


APP_DIR = Path(__file__).resolve().parent
ENV_PATH = APP_DIR / ".env"
DEFAULT_DB_PATH = APP_DIR / "nairobi_equestrian_bookings.db"


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


load_dotenv(ENV_PATH)


app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False


def env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat()


def db_path() -> str:
    return env("BOOKING_DB_PATH", str(DEFAULT_DB_PATH))


def allowed_origins() -> set[str]:
    raw = env(
        "ALLOWED_ORIGINS",
        "null,http://127.0.0.1:5500,http://localhost:5500,http://127.0.0.1:3000,http://localhost:3000,https://nairobiequistrianstables.netlify.app",
    )
    return {item.strip() for item in raw.split(",") if item.strip()}


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        Path(db_path()).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path())
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exception: Exception | None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db() -> None:
    Path(db_path()).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path())
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS bookings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            booking_ref TEXT NOT NULL UNIQUE,
            package_name TEXT NOT NULL,
            ride_date TEXT NOT NULL,
            ride_time TEXT NOT NULL,
            number_of_people TEXT NOT NULL,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            customer_phone TEXT NOT NULL,
            customer_email TEXT NOT NULL,
            special_requests TEXT,
            mpesa_phone TEXT NOT NULL,
            mpesa_paybill TEXT NOT NULL,
            mpesa_account TEXT NOT NULL,
            total_kes INTEGER NOT NULL,
            payment_status TEXT NOT NULL DEFAULT 'awaiting-manual-mpesa-payment',
            booking_status TEXT NOT NULL DEFAULT 'received',
            source_page TEXT,
            merchant_request_id TEXT,
            checkout_request_id TEXT,
            mpesa_receipt_number TEXT,
            result_code INTEGER,
            result_description TEXT,
            customer_message TEXT,
            raw_request_json TEXT,
            raw_stk_response_json TEXT,
            raw_callback_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            paid_at TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS mpesa_callbacks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            booking_ref TEXT,
            checkout_request_id TEXT,
            merchant_request_id TEXT,
            result_code INTEGER,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def json_error(message: str, status_code: int = 400):
    return jsonify({"ok": False, "error": message}), status_code


def normalize_phone(value: str) -> str:
    digits = "".join(ch for ch in str(value or "") if ch.isdigit())
    if digits.startswith("254") and len(digits) == 12:
        return digits
    if digits.startswith("0") and len(digits) == 10:
        return "254" + digits[1:]
    if digits.startswith("7") and len(digits) == 9:
        return "254" + digits
    raise ValueError("Phone number must be a Kenyan Safaricom number in 07..., 7..., or 2547... format.")


def sanitize_amount(value) -> int:
    amount = int(float(value))
    if amount < 1:
        raise ValueError("Amount must be at least 1 KES.")
    return amount


def generate_timestamp() -> str:
    return dt.datetime.now().strftime("%Y%m%d%H%M%S")


def daraja_base_url() -> str:
    if env("DARAJA_BASE_URL"):
        return env("DARAJA_BASE_URL").rstrip("/")
    if env("DARAJA_ENV", "sandbox").lower() == "production":
        return "https://api.safaricom.co.ke"
    return "https://sandbox.safaricom.co.ke"


def mpesa_shortcode(payload: dict) -> str:
    return env("DARAJA_SHORTCODE", str(payload.get("mpesa_paybill", ""))).strip()


def mpesa_account_reference(payload: dict) -> str:
    value = str(payload.get("mpesa_account") or payload.get("booking_ref") or "Booking").strip()
    return value[:20]


def transaction_type() -> str:
    return env("DARAJA_TRANSACTION_TYPE", "CustomerPayBillOnline")


def mpesa_callback_url() -> str:
    if env("MPESA_CALLBACK_URL"):
        return env("MPESA_CALLBACK_URL")
    public_base_url = env("PUBLIC_BASE_URL")
    if public_base_url:
        return public_base_url.rstrip("/") + "/api/mpesa/callback"
    return ""


def daraja_password(shortcode: str, passkey: str, timestamp: str) -> str:
    raw = f"{shortcode}{passkey}{timestamp}".encode("utf-8")
    return base64.b64encode(raw).decode("utf-8")


def daraja_access_token() -> str:
    consumer_key = env("DARAJA_CONSUMER_KEY")
    consumer_secret = env("DARAJA_CONSUMER_SECRET")
    if not consumer_key or not consumer_secret:
        raise RuntimeError("Missing DARAJA_CONSUMER_KEY or DARAJA_CONSUMER_SECRET.")

    auth = base64.b64encode(f"{consumer_key}:{consumer_secret}".encode("utf-8")).decode("utf-8")
    req = urllib.request.Request(
        daraja_base_url() + "/oauth/v1/generate?grant_type=client_credentials",
        headers={"Authorization": f"Basic {auth}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Daraja token request failed with HTTP {exc.code}.") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError("Could not reach Safaricom Daraja token endpoint.") from exc

    token = payload.get("access_token")
    if not token:
        raise RuntimeError("Daraja token response did not include access_token.")
    return token


def daraja_post(path: str, payload: dict) -> dict:
    token = daraja_access_token()
    req = urllib.request.Request(
        daraja_base_url() + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Daraja request failed with HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError("Could not reach Safaricom Daraja STK endpoint.") from exc


def booking_from_row(row: sqlite3.Row) -> dict:
    return {
        "booking_ref": row["booking_ref"],
        "package_name": row["package_name"],
        "ride_date": row["ride_date"],
        "ride_time": row["ride_time"],
        "number_of_people": row["number_of_people"],
        "first_name": row["first_name"],
        "last_name": row["last_name"],
        "customer_phone": row["customer_phone"],
        "customer_email": row["customer_email"],
        "special_requests": row["special_requests"],
        "mpesa_phone": row["mpesa_phone"],
        "mpesa_paybill": row["mpesa_paybill"],
        "mpesa_account": row["mpesa_account"],
        "total_kes": row["total_kes"],
        "payment_status": row["payment_status"],
        "booking_status": row["booking_status"],
        "merchant_request_id": row["merchant_request_id"],
        "checkout_request_id": row["checkout_request_id"],
        "mpesa_receipt_number": row["mpesa_receipt_number"],
        "result_code": row["result_code"],
        "result_description": row["result_description"],
        "customer_message": row["customer_message"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "paid_at": row["paid_at"],
    }


def upsert_booking(payload: dict) -> sqlite3.Row:
    required_fields = [
        "booking_ref",
        "package_name",
        "ride_date",
        "ride_time",
        "number_of_people",
        "first_name",
        "last_name",
        "customer_phone",
        "customer_email",
        "mpesa_phone",
        "mpesa_paybill",
        "mpesa_account",
        "total_kes",
    ]
    for field in required_fields:
        if not str(payload.get(field, "")).strip():
            raise ValueError(f"Missing required field: {field}")

    normalized_customer_phone = normalize_phone(payload["customer_phone"])
    normalized_mpesa_phone = normalize_phone(payload["mpesa_phone"])
    total_kes = sanitize_amount(payload["total_kes"])
    now = iso_now()

    conn = get_db()
    existing = conn.execute(
        "SELECT * FROM bookings WHERE booking_ref = ?",
        (payload["booking_ref"],),
    ).fetchone()

    values = (
        payload["package_name"].strip(),
        payload["ride_date"].strip(),
        payload["ride_time"].strip(),
        str(payload["number_of_people"]).strip(),
        payload["first_name"].strip(),
        payload["last_name"].strip(),
        normalized_customer_phone,
        payload["customer_email"].strip(),
        payload.get("special_requests", "").strip(),
        normalized_mpesa_phone,
        str(payload["mpesa_paybill"]).strip(),
        str(payload["mpesa_account"]).strip(),
        total_kes,
        payload.get("payment_status", "awaiting-manual-mpesa-payment").strip() or "awaiting-manual-mpesa-payment",
        payload.get("booking_status", "received").strip() or "received",
        payload.get("source_page", "").strip(),
        json.dumps(payload, ensure_ascii=True),
        now,
    )

    if existing:
        conn.execute(
            """
            UPDATE bookings
            SET package_name = ?, ride_date = ?, ride_time = ?, number_of_people = ?,
                first_name = ?, last_name = ?, customer_phone = ?, customer_email = ?,
                special_requests = ?, mpesa_phone = ?, mpesa_paybill = ?, mpesa_account = ?,
                total_kes = ?, payment_status = ?, booking_status = ?, source_page = ?,
                raw_request_json = ?, updated_at = ?
            WHERE booking_ref = ?
            """,
            values + (payload["booking_ref"],),
        )
    else:
        conn.execute(
            """
            INSERT INTO bookings (
                package_name, ride_date, ride_time, number_of_people, first_name, last_name,
                customer_phone, customer_email, special_requests, mpesa_phone, mpesa_paybill,
                mpesa_account, total_kes, payment_status, booking_status, source_page,
                raw_request_json, created_at, updated_at, booking_ref
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            values + (now, payload["booking_ref"]),
        )
    conn.commit()
    return conn.execute(
        "SELECT * FROM bookings WHERE booking_ref = ?",
        (payload["booking_ref"],),
    ).fetchone()


def update_booking_stk_response(booking_ref: str, response_payload: dict) -> sqlite3.Row:
    conn = get_db()
    conn.execute(
        """
        UPDATE bookings
        SET merchant_request_id = ?, checkout_request_id = ?, customer_message = ?,
            payment_status = ?, booking_status = ?, raw_stk_response_json = ?, updated_at = ?
        WHERE booking_ref = ?
        """,
        (
            response_payload.get("MerchantRequestID"),
            response_payload.get("CheckoutRequestID"),
            response_payload.get("CustomerMessage"),
            "stk-requested",
            "awaiting-payment",
            json.dumps(response_payload, ensure_ascii=True),
            iso_now(),
            booking_ref,
        ),
    )
    conn.commit()
    return conn.execute(
        "SELECT * FROM bookings WHERE booking_ref = ?",
        (booking_ref,),
    ).fetchone()


def metadata_to_dict(metadata_items) -> dict:
    out = {}
    for item in metadata_items or []:
        name = item.get("Name")
        if name:
            out[name] = item.get("Value")
    return out


def update_booking_from_callback(callback_payload: dict) -> dict:
    body = ((callback_payload or {}).get("Body") or {}).get("stkCallback") or {}
    checkout_request_id = body.get("CheckoutRequestID")
    merchant_request_id = body.get("MerchantRequestID")
    result_code = body.get("ResultCode")
    result_desc = body.get("ResultDesc")
    metadata = metadata_to_dict((body.get("CallbackMetadata") or {}).get("Item") or [])

    conn = get_db()
    booking = conn.execute(
        """
        SELECT * FROM bookings
        WHERE checkout_request_id = ? OR merchant_request_id = ?
        ORDER BY id DESC LIMIT 1
        """,
        (checkout_request_id, merchant_request_id),
    ).fetchone()

    booking_ref = booking["booking_ref"] if booking else None
    conn.execute(
        """
        INSERT INTO mpesa_callbacks (
            booking_ref, checkout_request_id, merchant_request_id, result_code, payload_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            booking_ref,
            checkout_request_id,
            merchant_request_id,
            result_code,
            json.dumps(callback_payload, ensure_ascii=True),
            iso_now(),
        ),
    )

    if booking:
        payment_status = "paid" if int(result_code or 1) == 0 else "payment-failed"
        booking_status = "confirmed" if payment_status == "paid" else "payment-failed"
        paid_at = iso_now() if payment_status == "paid" else None
        conn.execute(
            """
            UPDATE bookings
            SET payment_status = ?, booking_status = ?, mpesa_receipt_number = ?,
                result_code = ?, result_description = ?, raw_callback_json = ?,
                paid_at = COALESCE(?, paid_at), updated_at = ?
            WHERE id = ?
            """,
            (
                payment_status,
                booking_status,
                str(metadata.get("MpesaReceiptNumber") or ""),
                result_code,
                result_desc,
                json.dumps(callback_payload, ensure_ascii=True),
                paid_at,
                iso_now(),
                booking["id"],
            ),
        )
    conn.commit()

    return {
        "booking_ref": booking_ref,
        "checkout_request_id": checkout_request_id,
        "merchant_request_id": merchant_request_id,
        "result_code": result_code,
        "result_description": result_desc,
        "metadata": metadata,
    }


init_db()


@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin", "")
    allowed = allowed_origins()
    if origin and (origin in allowed or origin == "null" or "*" in allowed):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
    elif not origin:
        response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return response


@app.route("/api/<path:_path>", methods=["OPTIONS"])
def preflight(_path: str):
    return ("", 204)


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify(
        {
            "ok": True,
            "service": "nairobi-equestrian-backend",
            "time": iso_now(),
            "daraja_env": env("DARAJA_ENV", "sandbox"),
            "callback_url_configured": bool(mpesa_callback_url()),
        }
    )


@app.route("/api/bookings", methods=["POST"])
def create_booking():
    payload = request.get_json(silent=True) or {}
    try:
        row = upsert_booking(payload)
    except ValueError as exc:
        return json_error(str(exc), 400)
    return jsonify({"ok": True, "booking": booking_from_row(row)})


@app.route("/api/bookings/<booking_ref>", methods=["GET"])
def get_booking(booking_ref: str):
    row = get_db().execute(
        "SELECT * FROM bookings WHERE booking_ref = ?",
        (booking_ref,),
    ).fetchone()
    if not row:
        return json_error("Booking not found.", 404)
    return jsonify({"ok": True, "booking": booking_from_row(row)})


@app.route("/api/mpesa/stk", methods=["POST"])
def mpesa_stk():
    payload = request.get_json(silent=True) or {}
    try:
        booking_row = upsert_booking(payload)
    except ValueError as exc:
        return json_error(str(exc), 400)

    shortcode = mpesa_shortcode(payload)
    passkey = env("DARAJA_PASSKEY")
    callback_url = mpesa_callback_url()
    if not shortcode:
        return json_error("Missing DARAJA_SHORTCODE or mpesa_paybill.", 500)
    if not passkey:
        return json_error("Missing DARAJA_PASSKEY.", 500)
    if not callback_url:
        return json_error("Missing MPESA_CALLBACK_URL or PUBLIC_BASE_URL.", 500)

    timestamp = generate_timestamp()
    amount = sanitize_amount(payload.get("total_kes", booking_row["total_kes"]))
    phone = normalize_phone(payload.get("mpesa_phone") or booking_row["mpesa_phone"])
    body = {
        "BusinessShortCode": shortcode,
        "Password": daraja_password(shortcode, passkey, timestamp),
        "Timestamp": timestamp,
        "TransactionType": transaction_type(),
        "Amount": amount,
        "PartyA": phone,
        "PartyB": shortcode,
        "PhoneNumber": phone,
        "CallBackURL": callback_url,
        "AccountReference": mpesa_account_reference(payload),
        "TransactionDesc": f"Ride booking {booking_row['booking_ref']}"[:60],
    }

    try:
        stk_response = daraja_post("/mpesa/stkpush/v1/processrequest", body)
    except RuntimeError as exc:
        return json_error(str(exc), 502)

    row = update_booking_stk_response(booking_row["booking_ref"], stk_response)
    return jsonify({"ok": True, "booking": booking_from_row(row), "stk": stk_response})


@app.route("/api/mpesa/callback", methods=["POST"])
def mpesa_callback():
    payload = request.get_json(silent=True) or {}
    result = update_booking_from_callback(payload)
    return jsonify({"ResultCode": 0, "ResultDesc": "Accepted", "details": result})


if __name__ == "__main__":
    init_db()
    port = int(env("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=env("FLASK_DEBUG", "0") == "1")
