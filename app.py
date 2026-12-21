import os
import secrets
import smtplib
import ssl
import sqlite3
import time
from email.message import EmailMessage
from pathlib import Path

import pyodbc
import requests
from flask import Flask, flash, redirect, render_template, request, session, url_for
from dotenv import load_dotenv
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

app = Flask(__name__)
flask_secret = os.getenv("FLASK_SECRET_KEY", "")
if (
    not flask_secret
    or flask_secret == "replace-with-a-random-secret"
    or len(flask_secret) < 32
):
    raise RuntimeError(
        "FLASK_SECRET_KEY must be set in .env to at least 32 characters."
    )
app.secret_key = flask_secret
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
DATABASE_BACKEND = os.getenv("DATABASE_BACKEND", "sqlite").lower()
ACCESS_DATABASE_PATH = os.getenv(
    "ACCESS_DB_PATH", str(BASE_DIR / "DbLogin_OTP.accdb")
)
SQLITE_DATABASE_PATH = os.getenv(
    "SQLITE_DB_PATH", str(BASE_DIR / "data" / "DbLogin_OTP.sqlite3")
)
OTP_TTL_SECONDS = int(os.getenv("OTP_TTL_SECONDS", "300"))
MAX_OTP_ATTEMPTS = int(os.getenv("MAX_OTP_ATTEMPTS", "5"))
OTP_STORE = {}


def access_connection():
    return pyodbc.connect(
        r"Driver={Microsoft Access Driver (*.mdb, *.accdb)};DBQ="
        + ACCESS_DATABASE_PATH
    )


def ensure_access_password_hashes():
    with access_connection() as connection:
        cursor = connection.cursor()
        column_names = {
            row.column_name.lower()
            for row in cursor.columns(table="tblUsers")
        }
        if "passwordhash" not in column_names:
            cursor.execute(
                "ALTER TABLE tblUsers ADD COLUMN PasswordHash TEXT(255)"
            )
            connection.commit()

        cursor.execute(
            "SELECT UserID, UserPassword, PasswordHash FROM tblUsers"
        )
        rows = cursor.fetchall()
        for user_id, plaintext, password_hash in rows:
            if password_hash:
                continue
            if plaintext:
                cursor.execute(
                    "UPDATE tblUsers SET PasswordHash = ?, UserPassword = NULL "
                    "WHERE UserID = ?",
                    (generate_password_hash(str(plaintext)), user_id),
                )
        connection.commit()


if DATABASE_BACKEND == "access":
    ensure_access_password_hashes()


def find_active_user(username, password):
    if DATABASE_BACKEND == "sqlite":
        with sqlite3.connect(SQLITE_DATABASE_PATH) as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                """
                SELECT UserID, Username, PasswordHash, PhoneNumber, Email_Acc
                FROM tblUsers
                WHERE Username = ? AND IsActive = 1
                """,
                (username,),
            ).fetchone()
        if not row or not check_password_hash(row["PasswordHash"], password):
            return None
        return {
            "user_id": str(row["UserID"]),
            "username": str(row["Username"]),
            "phone": "" if row["PhoneNumber"] is None else str(row["PhoneNumber"]),
            "email": "" if row["Email_Acc"] is None else str(row["Email_Acc"]),
        }

    with access_connection() as connection:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT UserID, Username, PasswordHash, PhoneNumber, Email_Acc
            FROM tblUsers
            WHERE Username = ? AND IsActive = True
            """,
            (username,),
        )
        row = cursor.fetchone()
        if not row or not check_password_hash(str(row[2] or ""), password):
            return None
        return {
            "user_id": str(row[0]),
            "username": str(row[1]),
            "phone": "" if row[3] is None else str(row[3]),
            "email": "" if row[4] is None else str(row[4]),
        }


def find_account_by_username(username):
    if DATABASE_BACKEND == "sqlite":
        with sqlite3.connect(SQLITE_DATABASE_PATH) as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                """
                SELECT UserID, Username, PhoneNumber, Email_Acc
                FROM tblUsers
                WHERE Username = ? AND IsActive = 1
                """,
                (username,),
            ).fetchone()
        if not row:
            return None
        return {
            "user_id": str(row["UserID"]),
            "username": str(row["Username"]),
            "phone": "" if row["PhoneNumber"] is None else str(row["PhoneNumber"]),
            "email": "" if row["Email_Acc"] is None else str(row["Email_Acc"]),
        }

    with access_connection() as connection:
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT UserID, Username, PhoneNumber, Email_Acc
            FROM tblUsers
            WHERE Username = ? AND IsActive = True
            """,
            (username,),
        )
        row = cursor.fetchone()
        if not row:
            return None
        return {
            "user_id": str(row[0]),
            "username": str(row[1]),
            "phone": "" if row[2] is None else str(row[2]),
            "email": "" if row[3] is None else str(row[3]),
        }


def reset_stored_password(username, new_password):
    if DATABASE_BACKEND == "sqlite":
        with sqlite3.connect(SQLITE_DATABASE_PATH) as connection:
            cursor = connection.execute(
                "UPDATE tblUsers SET PasswordHash = ? WHERE Username = ?",
                (generate_password_hash(new_password), username),
            )
            connection.commit()
        if cursor.rowcount != 1:
            raise ValueError("User was not found.")
        return

    with access_connection() as connection:
        cursor = connection.cursor()
        cursor.execute(
            "UPDATE tblUsers SET PasswordHash = ? WHERE Username = ?",
            (generate_password_hash(new_password), username),
        )
        connection.commit()


def format_cambodia_phone(raw_phone):
    cleaned = (
        raw_phone.strip().replace(" ", "").replace("-", "").replace("+", "")
    )
    if cleaned.startswith("0"):
        return "855" + cleaned[1:]
    if not cleaned.startswith("855"):
        return "855" + cleaned
    return cleaned


def mask_phone(raw_phone):
    cleaned = raw_phone.strip()
    return ("***" + cleaned[-2:] + " verify") if len(cleaned) >= 2 else "***"


def mask_email(raw_email):
    if "@" not in raw_email:
        return "***"
    return "***" + raw_email.split("@", 1)[1] + " verify"


def send_email(to_email, otp):
    smtp_server = os.getenv("SMTP_SERVER")
    smtp_port = int(os.getenv("SMTP_PORT", "465"))
    sender_email = os.getenv("SENDER_EMAIL")
    sender_password = os.getenv("SENDER_PASSWORD")
    if not all((smtp_server, sender_email, sender_password)):
        raise RuntimeError("SMTP configuration is incomplete")

    message = EmailMessage()
    message["From"] = f"E-TRUST OTP Verification <{sender_email}>"
    message["To"] = to_email
    message["Subject"] = "Your Login Verification Code (OTP)"
    message.set_content(
        f"Your 6-digit login OTP code is: {otp}\n\n"
        "This code is valid for 5 minutes.\n"
        "If you did not request this code, please ignore this email."
    )

    context = ssl.create_default_context()
    with smtplib.SMTP_SSL(smtp_server, smtp_port, context=context) as smtp:
        smtp.login(sender_email, sender_password)
        smtp.send_message(message)


def send_sms(phone, otp):
    private_key = os.getenv("PLASGATE_PRIVATE_KEY")
    secret_key = os.getenv("PLASGATE_SECRET_KEY")
    sender_id = os.getenv("PLASGATE_SENDER_ID", "PlasGateUAT")
    if not all((private_key, secret_key)):
        raise RuntimeError("PlasGate configuration is incomplete")

    response = requests.post(
        "https://cloudapi.plasgate.com/rest/send",
        params={"private_key": private_key},
        headers={"X-Secret": secret_key, "Content-Type": "application/json"},
        json={
            "sender": sender_id,
            "to": format_cambodia_phone(phone),
            "content": f"Your login OTP code is: {otp}. Valid for 5 minutes.",
        },
        timeout=15,
    )
    try:
        provider_result = response.json()
    except requests.exceptions.JSONDecodeError:
        provider_result = None

    if not response.ok:
        detail = response.text[:500].replace("\n", " ").strip()
        raise RuntimeError(
            f"PlasGate HTTP {response.status_code}"
            + (f": {detail}" if detail else "")
        )

    if isinstance(provider_result, dict):
        normalized = {str(key).lower(): value for key, value in provider_result.items()}
        provider_error = normalized.get("error") or normalized.get("errors")
        status = str(normalized.get("status", "")).lower()
        success = normalized.get("success")
        if provider_error or status in {"error", "failed", "failure"} or success is False:
            raise RuntimeError(f"PlasGate rejected request: {provider_result}")
        app.logger.info(
            "PlasGate accepted SMS request: queue_id=%s message_count=%s",
            normalized.get("queue_id"),
            normalized.get("message_count"),
        )
    else:
        app.logger.info(
            "PlasGate SMS request returned HTTP %s with non-JSON response",
            response.status_code,
        )


def issue_otp(method):
    otp = f"{secrets.randbelow(900000) + 100000:06d}"
    previous_nonce = session.get("otp_nonce")
    if previous_nonce:
        OTP_STORE.pop(previous_nonce, None)
    nonce = secrets.token_hex(16)
    OTP_STORE[nonce] = {
        "otp": otp,
        "expiry": time.time() + OTP_TTL_SECONDS,
        "attempts": 0,
    }
    session["otp_nonce"] = nonce
    session["otp_method"] = method

    target = session["pending"]["phone"] if method == "phone" else session["pending"]["email"]
    delivery = os.getenv("OTP_DELIVERY", "console").lower()
    try:
        if delivery == "console":
            print(f"[LOCAL OTP] method={method} target={target} code={otp}")
        elif delivery == "email":
            send_email(target, otp)
        elif delivery == "sms":
            send_sms(target, otp)
        elif delivery == "none":
            pass
        else:
            raise RuntimeError("OTP_DELIVERY must be console, email, sms, none")
        return True, None
    except Exception as exc:
        app.logger.error("OTP delivery failed: %s", exc)
        return False, "OTP delivery failed. Check server configuration."


@app.get("/")
def login():
    if session.get("authenticated"):
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.post("/login")
def login_post():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    method = request.form.get("method")

    if not username or not password:
        flash("Please enter username and password.", "error")
        return redirect(url_for("login"))
    if method not in ("phone", "email"):
        flash("Please select how you want to receive the OTP code.", "error")
        return redirect(url_for("login"))

    try:
        user = find_active_user(username, password)
    except Exception as exc:
        app.logger.error("Database error: %s", exc)
        flash("Could not open the user database.", "error")
        return redirect(url_for("login"))

    if not user:
        flash("Invalid username or password.", "error")
        return redirect(url_for("login"))

    target = user["phone"] if method == "phone" else user["email"]
    if not target:
        flash(
            "No phone number registered for this account."
            if method == "phone"
            else "No email address registered for this account.",
            "error",
        )
        return redirect(url_for("login"))

    session["pending"] = user
    sent, error = issue_otp(method)
    if not sent:
        flash(error, "error")
        return redirect(url_for("login"))

    if method == "phone":
        target_label = "Phone " + mask_phone(target)
    else:
        target_label = "Email " + mask_email(target)
    session["target_label"] = target_label
    flash(f"OTP sent to {target_label}. Please enter the 6-digit code.", "success")
    return redirect(url_for("otp"))


@app.get("/otp")
def otp():
    if "pending" not in session:
        return redirect(url_for("login"))
    return render_template("otp.html")


@app.post("/verify")
def verify():
    nonce = session.get("otp_nonce")
    challenge = OTP_STORE.get(nonce)
    if "pending" not in session:
        return redirect(url_for("login"))
    if challenge is None:
        flash("OTP has expired. Please resend.", "error")
        return redirect(url_for("otp"))

    if time.time() > challenge["expiry"]:
        OTP_STORE.pop(nonce, None)
        flash("OTP has expired. Please resend.", "error")
        return redirect(url_for("otp"))

    if request.form.get("otp", "").strip() == challenge["otp"]:
        session["authenticated"] = True
        session["username"] = session["pending"]["username"]
        OTP_STORE.pop(nonce, None)
        for key in ("otp_nonce", "otp_method", "pending", "target_label"):
            session.pop(key, None)
        flash("Login successful!", "success")
        return redirect(url_for("dashboard"))

    challenge["attempts"] += 1
    if challenge["attempts"] >= MAX_OTP_ATTEMPTS:
        OTP_STORE.pop(nonce, None)
        flash("Too many incorrect attempts. Please login again.", "error")
        return redirect(url_for("login"))
    remaining = MAX_OTP_ATTEMPTS - challenge["attempts"]
    flash(f"Incorrect OTP code. {remaining} attempt(s) remaining.", "error")
    return redirect(url_for("otp"))
@app.post("/resend")
def resend():
    if "pending" not in session:
        return redirect(url_for("login"))
    method = session.get("otp_method")
    sent, error = issue_otp(method)
    if sent:
        flash("A new OTP has been sent.", "success")
    else:
        flash(error, "error")
    return redirect(url_for("otp"))


@app.get("/forgot")
def forgot_password():
    return render_template("forgot_password.html")


@app.post("/forgot")
def forgot_password_post():
    username = request.form.get("username", "").strip()
    method = request.form.get("method")
    if not username:
        flash("Please enter your username.", "error")
        return redirect(url_for("forgot_password"))

    try:
        account = find_account_by_username(username)
    except Exception as exc:
        app.logger.error("Database error: %s", exc)
        flash("Could not open the user database.", "error")
        return redirect(url_for("forgot_password"))

    if not account:
        flash("User account was not found.", "error")
        return redirect(url_for("forgot_password"))

    if method == "old_password":
        old_password = request.form.get("old_password", "")
        if not old_password or not find_active_user(username, old_password):
            flash("Old password is incorrect.", "error")
            return redirect(url_for("forgot_password"))
        session["password_reset"] = {
            "username": username,
            "authorized": "old_password",
        }
        return redirect(url_for("reset_password"))

    if method not in ("phone", "email"):
        flash("Please choose a password reset method.", "error")
        return redirect(url_for("forgot_password"))

    target = account["phone"] if method == "phone" else account["email"]
    if not target:
        flash(
            "No phone number is registered for this account."
            if method == "phone"
            else "No email address is registered for this account.",
            "error",
        )
        return redirect(url_for("forgot_password"))

    session["pending"] = account
    session["password_reset_pending"] = True
    sent, error = issue_otp(method)
    if not sent:
        flash(error, "error")
        return redirect(url_for("forgot_password"))
    flash("A verification OTP was sent.", "success")
    return redirect(url_for("forgot_otp"))


@app.get("/forgot/otp")
def forgot_otp():
    nonce = session.get("otp_nonce")
    if not session.get("password_reset_pending") or nonce not in OTP_STORE:
        return redirect(url_for("forgot_password"))
    return render_template("forgot_otp.html")


@app.post("/forgot/otp")
def forgot_otp_post():
    nonce = session.get("otp_nonce")
    challenge = OTP_STORE.get(nonce)
    if not session.get("password_reset_pending") or challenge is None:
        flash("Verification expired. Please start again.", "error")
        return redirect(url_for("forgot_password"))
    if time.time() > challenge["expiry"]:
        OTP_STORE.pop(nonce, None)
        flash("OTP has expired. Please start again.", "error")
        return redirect(url_for("forgot_password"))
    if request.form.get("otp", "").strip() != challenge["otp"]:
        challenge["attempts"] += 1
        if challenge["attempts"] >= MAX_OTP_ATTEMPTS:
            OTP_STORE.pop(nonce, None)
            flash("Too many incorrect attempts. Please start again.", "error")
            return redirect(url_for("forgot_password"))
        remaining = MAX_OTP_ATTEMPTS - challenge["attempts"]
        flash(f"Incorrect OTP code. {remaining} attempt(s) remaining.", "error")
        return redirect(url_for("forgot_otp"))

    username = session["pending"]["username"]
    OTP_STORE.pop(nonce, None)
    session["password_reset"] = {
        "username": username,
        "authorized": "otp",
    }
    for key in ("otp_nonce", "otp_method", "pending", "password_reset_pending"):
        session.pop(key, None)
    return redirect(url_for("reset_password"))


@app.get("/reset-password")
def reset_password():
    reset = session.get("password_reset")
    if not reset or not reset.get("authorized"):
        return redirect(url_for("forgot_password"))
    return render_template("reset_password.html", username=reset["username"])


@app.post("/reset-password")
def reset_password_post():
    reset = session.get("password_reset")
    if not reset or not reset.get("authorized"):
        return redirect(url_for("forgot_password"))

    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")
    if len(new_password) < 8:
        flash("New password must be at least 8 characters.", "error")
        return redirect(url_for("reset_password"))
    if new_password != confirm_password:
        flash("New password and confirmation do not match.", "error")
        return redirect(url_for("reset_password"))

    try:
        reset_stored_password(reset["username"], new_password)
    except Exception as exc:
        app.logger.error("Password reset failed: %s", exc)
        flash("Password reset failed.", "error")
        return redirect(url_for("reset_password"))

    session.pop("password_reset", None)
    flash("Password reset successful. Please login.", "success")
    return redirect(url_for("login"))


@app.get("/dashboard")
def dashboard():
    if not session.get("authenticated"):
        return redirect(url_for("login"))
    return render_template("dashboard.html", username=session.get("username", "User"))


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/otp/status")
def otp_status():
    nonce = session.get("otp_nonce")
    challenge = OTP_STORE.get(nonce)
    if challenge is None:
        return {"expired": True, "seconds": 0}
    seconds = max(0, int(challenge["expiry"] - time.time()))
    return {"expired": seconds == 0, "seconds": seconds}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=True)
