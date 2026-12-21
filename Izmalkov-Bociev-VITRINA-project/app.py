import uuid
from werkzeug.utils import secure_filename
import hashlib
import base64
import struct
import time
import io
import qrcode
from urllib.parse import quote
import hmac
import os
import json
import urllib.request
import urllib.error
import re
import secrets
import smtplib
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urljoin, urlparse

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from flask import (Flask, abort, flash, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_connection, init_database
from mail_delivery import send_email, email_is_configured, last_mail_error
from profile_features import install_profile_features, catalog_data, favorite_ids

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_NAME=os.getenv("VITRINA_COOKIE_NAME", "vitrina_session"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
)
CODE_HASH_SECRET = os.getenv("CODE_HASH_SECRET", "development-only-code-hash-secret-change-me")
CODE_LIFETIME_MINUTES = 10
CODE_RESEND_SECONDS = 60
CODE_MAX_ATTEMPTS = 5
CODE_MAX_SENDS_PER_HOUR = 5
CODE_LOCK_MINUTES = 15
RESET_LIFETIME_MINUTES = 30
LOGIN_MAX_FAILURES = 5
LOGIN_LOCK_MINUTES = 15
BOT_TOKEN = os.getenv("AUTHFLOW_BOT_TOKEN", "")
init_database()



def totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii').rstrip('=')


def totp_at(secret, step):
    try:
        key = base64.b32decode(secret + '=' * (-len(secret) % 8), casefold=True)
    except (ValueError, base64.binascii.Error):
        return ''
    payload = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    offset = payload[-1] & 15
    value = (struct.unpack('>I', payload[offset:offset + 4])[0] & 0x7fffffff) % 1000000
    return f'{value:06d}'


def totp_step(secret, code, last_step=-1):
    if not re.fullmatch(r'\d{6}', code or ''):
        return None
    current = int(time.time() // 30)
    for step in (current - 1, current, current + 1):
        if step > last_step and hmac.compare_digest(totp_at(secret, step), code):
            return step
    return None


def totp_qr(secret, email):
    account = quote('VITRINA:' + email, safe='')
    issuer = quote('VITRINA', safe='')
    uri = f'otpauth://totp/{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30'
    img = qrcode.make(uri)
    data = io.BytesIO()
    img.save(data, format='PNG')
    return 'data:image/png;base64,' + base64.b64encode(data.getvalue()).decode('ascii')


@app.after_request
def no_store_auth(response):
    if request.path.startswith(('/verification', '/login/verify', '/cabinet/totp')):
        response.headers['Cache-Control'] = 'no-store'
    return response

def now_utc():
    return datetime.now(timezone.utc)


def iso_now():
    return now_utc().isoformat()


def parse_time(value):
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except (TypeError, ValueError):
        return datetime.min.replace(tzinfo=timezone.utc)


def get_user(user_id):
    connection = get_connection()
    try:
        return connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    finally:
        connection.close()


def client_ip():
    # Do not trust X-Forwarded-For unless a trusted proxy is configured.
    return request.remote_addr or "unknown"


def log_action(action, user_id=None, details=None):
    connection = get_connection()
    try:
        connection.execute(
            "INSERT INTO action_logs(user_id, action, details, ip_address) VALUES (?, ?, ?, ?)",
            (user_id, action, (details or "")[:500], client_ip()),
        )
        connection.commit()
    finally:
        connection.close()


def hash_secret(value):
    return hmac.new(CODE_HASH_SECRET.encode(), value.encode(), hashlib.sha256).hexdigest()


def csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


@app.context_processor
def inject_template_values():
    return {"csrf_token": csrf_token, "current_year": datetime.now(timezone.utc).year, "email_available": email_is_configured(),
            "telegram_bot_username": os.getenv("AUTHFLOW_BOT_USERNAME", "AuthFlowVerificationBot").strip().lstrip("@")}


@app.before_request
def validate_persisted_session():
    user_id = session.get("user_id")
    raw_token = session.get("db_session_token")
    if not user_id or not raw_token:
        return None
    connection = get_connection()
    try:
        stored = connection.execute(
            "SELECT id, expires_at, revoked_at FROM user_sessions WHERE user_id=? AND session_token_hash=?",
            (user_id, hash_secret(raw_token)),
        ).fetchone()
        if not stored or stored["revoked_at"] or parse_time(stored["expires_at"]) <= now_utc():
            session.clear()
            return None
        connection.execute("UPDATE user_sessions SET last_seen_at=? WHERE id=?", (iso_now(), stored["id"]))
        connection.commit()
    finally:
        connection.close()
    return None


@app.before_request
def enforce_csrf():
    if request.method == "POST":
        submitted = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not submitted or not expected or not secrets.compare_digest(submitted, expected):
            abort(400, description="Сессия формы истекла. Обновите страницу и попробуйте снова.")


@app.before_request
def separate_pending_registration():
    user_id = session.get("user_id")
    if user_id and not session.get("db_session_token") and session.get("role") != "admin":
        user = get_user(user_id)
        session.pop("user_id", None)
        if user and not user["is_verified"]:
            session["pending_registration_id"] = user_id


def pending_registration():
    user_id = session.get("pending_registration_id")
    user = get_user(user_id) if user_id else None
    if not user or user["is_verified"]:
        session.pop("pending_registration_id", None)
        return None
    return user


def registration_form(error=None):
    values = {key: request.form.get(key, "") for key in ("name", "email", "phone", "verification_method")}
    return render_template("register.html", error=error, values=values)


def send_telegram(chat_id, text):
    if not BOT_TOKEN or not chat_id:
        return False
    try:
        payload = json.dumps({"chat_id": chat_id, "text": text}).encode("utf-8")
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as response:
            result = json.loads(response.read().decode("utf-8"))
        return bool(result.get("ok"))
    except (urllib.error.URLError, TimeoutError, ValueError):
        return False


def issue_code(user_id, purpose, destination=None):
    now = now_utc()
    connection = get_connection()
    try:
        existing = connection.execute(
            "SELECT * FROM verification_codes WHERE user_id = ?", (user_id,)
        ).fetchone()
        if existing and existing["blocked_until"] and parse_time(existing["blocked_until"]) > now:
            return False, "Слишком много попыток. Попробуйте позже."
        if existing and existing["purpose"] == purpose:
            if existing["resend_after"] and parse_time(existing["resend_after"]) > now:
                seconds = max(1, int((parse_time(existing["resend_after"]) - now).total_seconds()))
                return False, f"Новый код можно запросить через {seconds} сек."
        first_sent_at = parse_time(existing["first_sent_at"]) if existing and existing["purpose"] == purpose and existing["first_sent_at"] else now
        if now - first_sent_at >= timedelta(hours=1):
            first_sent_at = now
            prior_sends = 0
        else:
            prior_sends = existing["send_count"] if existing and existing["purpose"] == purpose else 0
        if prior_sends >= CODE_MAX_SENDS_PER_HOUR:
            return False, "Достигнут лимит отправки кодов. Попробуйте через час."
        code = f"{secrets.randbelow(1_000_000):06d}"
        expires = (now + timedelta(minutes=CODE_LIFETIME_MINUTES)).isoformat()
        resend_after = (now + timedelta(seconds=CODE_RESEND_SECONDS)).isoformat()
        send_count = prior_sends + 1
        connection.execute("""
            INSERT INTO verification_codes
                (user_id, purpose, code_hash, expires_at, attempts, used, send_count, resend_after, first_sent_at, blocked_until, created_at)
            VALUES (?, ?, ?, ?, 0, 0, ?, ?, ?, NULL, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                purpose=excluded.purpose, code_hash=excluded.code_hash,
                expires_at=excluded.expires_at, attempts=0, used=0,
                send_count=excluded.send_count, resend_after=excluded.resend_after,
                first_sent_at=excluded.first_sent_at, blocked_until=NULL, created_at=excluded.created_at
        """, (user_id, purpose, hash_secret(code), expires, send_count, resend_after, first_sent_at.isoformat(), now.isoformat()))
        connection.commit()
    finally:
        connection.close()
    return True, code


def deliver_code(user, purpose, method):
    if method not in ("email", "telegram"):
        return False, "Неизвестный способ подтверждения."
    ok, result = issue_code(user["id"], purpose)
    if not ok:
        return False, result
    code = result
    try:
        if method == "email":
            sent = send_email(user["email"], "Код подтверждения", f"Ваш код: {code}\nКод действует {CODE_LIFETIME_MINUTES} минут. Не сообщайте его другим людям.")
        elif method == "telegram":
            sent = send_telegram(user["telegram_chat_id"] or user["telegram_id"], f"Ваш код подтверждения: {code}\nКод действует {CODE_LIFETIME_MINUTES} минут. Не сообщайте его другим людям.")
    except (OSError, smtplib.SMTPException):
        sent = False
    if not sent:
        connection = get_connection()
        try:
            connection.execute("UPDATE verification_codes SET used=1 WHERE user_id=?", (user["id"],))
            connection.commit()
        finally:
            connection.close()
        return False, ("Не удалось отправить код. " + last_mail_error() if method == "email" else "Не удалось отправить код в Telegram. Проверьте настройки бота и его доступность.")
    return True, "Код отправлен."


def record_login_attempt(identifier, successful):
    connection = get_connection()
    try:
        connection.execute(
            "INSERT INTO login_attempts(identifier, ip_address, attempted_at, successful) VALUES (?, ?, ?, ?)",
            (identifier[:150], client_ip(), iso_now(), int(successful)),
        )
        # Keep the table bounded.
        connection.execute("DELETE FROM login_attempts WHERE attempted_at < ?", ((now_utc() - timedelta(days=14)).isoformat(),))
        connection.commit()
    finally:
        connection.close()


def login_is_locked(identifier):
    cutoff = (now_utc() - timedelta(minutes=LOGIN_LOCK_MINUTES)).isoformat()
    connection = get_connection()
    try:
        row = connection.execute("""
            SELECT COUNT(*) AS failures FROM login_attempts
            WHERE identifier=? AND ip_address=? AND successful=0 AND attempted_at>=?
        """, (identifier[:150], client_ip(), cutoff)).fetchone()
        return row["failures"] >= LOGIN_MAX_FAILURES
    finally:
        connection.close()


def establish_session(user_id):
    session.clear()
    session["user_id"] = user_id
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    raw_token = secrets.token_urlsafe(32)
    session["db_session_token"] = raw_token
    now = now_utc()
    connection = get_connection()
    try:
        connection.execute("""
            INSERT INTO user_sessions(user_id, session_token_hash, ip_address, user_agent, created_at, last_seen_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (user_id, hash_secret(raw_token), client_ip(), request.headers.get("User-Agent", "")[:300], now.isoformat(), now.isoformat(), (now + timedelta(hours=12)).isoformat()))
        connection.commit()
    finally:
        connection.close()


def revoke_session():
    raw_token = session.get("db_session_token")
    if raw_token:
        connection = get_connection()
        try:
            connection.execute("UPDATE user_sessions SET revoked_at=? WHERE session_token_hash=? AND revoked_at IS NULL", (iso_now(), hash_secret(raw_token)))
            connection.commit()
        finally:
            connection.close()


def safe_next_url(target):
    if not target:
        return url_for("index")
    ref = urlparse(request.host_url)
    test = urlparse(urljoin(request.host_url, target))
    if test.scheme in ("http", "https") and ref.netloc == test.netloc:
        return target
    return url_for("index")


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin" or not session.get("admin_email"):
            return redirect(url_for("admin_login"))
        return view(*args, **kwargs)
    return wrapped


def verification_page(error=None, message=None):
    user = pending_registration()
    if not user:
        return redirect(url_for("register"))
    if error:
        session["registration_delivery_error"] = error
    elif message:
        session.pop("registration_delivery_error", None)
    totp = None
    if user["verification_method"] == "totp":
        conn = get_connection()
        try:
            totp = conn.execute("SELECT secret FROM totp_accounts WHERE user_id=?", (user["id"],)).fetchone()
        finally:
            conn.close()
    return render_template("verification.html", user=user,
                           totp_secret=totp["secret"] if totp else None,
                           totp_qr=totp_qr(totp["secret"], user["email"]) if totp else None,
                           error=error or session.get("registration_delivery_error"), message=message)


@app.route("/")
def index():
    category = "collections" if request.args.get("category") == "collections" else "suits"
    item_category = request.args.get("item_category", "").strip()[:60]
    return render_template("index.html", category=category, item_category=item_category,
                           query=request.args.get("q", "").strip()[:200], **catalog_data())


@app.route("/users/<int:profile_id>")
def seller_profile(profile_id):
    data = catalog_data()
    connection = get_connection()
    try:
        seller = connection.execute(
            "SELECT id, name, avatar_path, created_at FROM users WHERE id=? AND is_verified=1 AND role='user'",
            (profile_id,),
        ).fetchone()
    finally:
        connection.close()
    if not seller:
        abort(404)
    goods = [item for item in data["suits"] if item["user_id"] == seller["id"]]
    return render_template("seller_profile.html", seller=seller, goods=goods)


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if session.get("role") == "admin" and session.get("admin_email"):
        return redirect(url_for("admin_dashboard"))
    if request.method == "GET":
        return render_template("admin_login.html", error=None)

    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    configured_email = os.getenv("AUTHFLOW_ADMIN_EMAIL", "").strip().lower()
    configured_password = os.getenv("AUTHFLOW_ADMIN_PASSWORD", "")

    if not configured_email or not configured_password:
        return render_template(
            "admin_login.html",
            error="Данные администратора не настроены. Добавьте AUTHFLOW_ADMIN_EMAIL и AUTHFLOW_ADMIN_PASSWORD в файл .env.",
        )

    valid_email = hmac.compare_digest(email.encode("utf-8"), configured_email.encode("utf-8"))
    valid_password = hmac.compare_digest(password.encode("utf-8"), configured_password.encode("utf-8"))
    if not (valid_email and valid_password):
        log_action("admin_login_failed", details=f"identifier={email[:100]}")
        return render_template("admin_login.html", error="Неверная почта или пароль администратора.")

    session.clear()
    session.permanent = True
    session["role"] = "admin"
    session["admin_email"] = configured_email
    session["csrf_token"] = secrets.token_urlsafe(32)
    log_action("admin_login_success", details=f"email={configured_email}")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    connection = get_connection()
    try:
        users = connection.execute(
            "SELECT id, name, email, phone, is_verified, created_at FROM users WHERE role='user' ORDER BY id DESC"
        ).fetchall()
    finally:
        connection.close()
    connection = get_connection()
    try:
        suits = connection.execute("""
            SELECT suits.id, suits.title, suits.brand, suits.price, suits.user_id,
                   users.name AS author_name, users.email AS author_email
            FROM suits LEFT JOIN users ON users.id = suits.user_id
            ORDER BY suits.id DESC
        """).fetchall()
    finally:
        connection.close()
    return render_template("admin_dashboard.html", users=users, suits=suits, admin_email=session.get("admin_email"))


@app.route("/admin/feedback")
@admin_required
def admin_feedback():
    connection = get_connection()
    try:
        messages = connection.execute("""SELECT f.*, u.name AS sender_name
            FROM feedback_messages f LEFT JOIN users u ON u.id=f.user_id
            ORDER BY f.id DESC LIMIT 200""").fetchall()
    finally:
        connection.close()
    return render_template('admin_feedback.html', messages=messages)


@app.route("/admin/users/<int:user_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_edit_user(user_id):
    user = get_user(user_id)
    if not user or user["role"] != "user":
        abort(404)

    if request.method == "GET":
        return render_template("admin_edit_user.html", user=user, error=None)

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    if new_password:
        if len(new_password) < 8:
            return render_template(
                "admin_edit_user.html",
                user=user,
                error="Новый пароль должен содержать минимум 8 символов."
            )

        if new_password != confirm_password:
            return render_template(
                "admin_edit_user.html",
                user=user,
                error="Пароли не совпадают."
            )
    if not re.fullmatch(r"[А-Яа-яЁёA-Za-z\s-]{2,50}", name):
        return render_template("admin_edit_user.html", user=user, error="Имя должно содержать от 2 до 50 букв.")
    if not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", email):
        return render_template("admin_edit_user.html", user=user, error="Введите корректный email.")
    if not re.fullmatch(r"(\+7|8)\d{10}", phone):
        return render_template("admin_edit_user.html", user=user, error="Введите телефон в формате +79990000000 или 89990000000.")

    connection = get_connection()
    try:
        duplicate = connection.execute(
            "SELECT id FROM users WHERE (email=? OR phone=?) AND id!=?", (email, phone, user_id)
        ).fetchone()
        if duplicate:
            return render_template("admin_edit_user.html", user=user, error="Такая почта или телефон уже используется другим аккаунтом.")
        if new_password:
            connection.execute(
                """UPDATE users
                   SET name=?, email=?, phone=?, password_hash=?
                   WHERE id=? AND role='user'""",
                (
                    name,
                    email,
                    phone,
                    generate_password_hash(new_password),
                    user_id
                )
            )
        else:
            connection.execute(
                """UPDATE users
                   SET name=?, email=?, phone=?
                   WHERE id=? AND role='user'""",
                (name, email, phone, user_id)
            )
        connection.commit()
    finally:
        connection.close()
    log_action("admin_user_updated", details=f"user_id={user_id}")
    flash("Данные пользователя обновлены.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/suits/<int:suit_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_edit_suit(suit_id):
    connection = get_connection()
    try:
        suit = connection.execute("SELECT * FROM suits WHERE id=?", (suit_id,)).fetchone()
        if not suit:
            abort(404)
        if request.method == "GET":
            return render_template("admin_edit_suit.html", suit=suit, error=None)

        fields = {
            "title": request.form.get("title", "").strip(),
            "article_number": request.form.get("article_number", "").strip(),
            "fabric_composition": request.form.get("fabric_composition", "").strip(),
            "description": request.form.get("description", "").strip(),
            "brand": request.form.get("brand", "").strip(),
            "color": request.form.get("color", "").strip(),
            "silhouette": request.form.get("silhouette", "").strip(),
            "season": request.form.get("season", "").strip(),
            "sizes": request.form.get("sizes", "").strip(),
            "style": request.form.get("style", "").strip(),
            "tags": request.form.get("tags", "").strip(),
            "category": request.form.get("category", "Другое").strip()[:60] or "Другое",
        }
        if fields["category"] not in ("Одежда и обувь", "Электроника", "Для дома", "Транспорт", "Другое"):
            fields["category"] = "Другое"
        price_text = request.form.get("price", "").strip()
        if not fields["title"] or len(fields["title"]) > 150:
            return render_template("admin_edit_suit.html", suit={**dict(suit), **fields, "price": price_text}, error="Название обязательно и не должно превышать 150 символов.")
        if len(fields["description"]) > 5000:
            return render_template("admin_edit_suit.html", suit={**dict(suit), **fields, "price": price_text}, error="Описание не должно превышать 5000 символов.")
        price = None
        if price_text:
            try:
                price = float(price_text.replace(",", "."))
                if price < 0 or price > 100000000:
                    raise ValueError
            except ValueError:
                return render_template("admin_edit_suit.html", suit={**dict(suit), **fields, "price": price_text}, error="Укажите корректную неотрицательную цену.")
        connection.execute("""UPDATE suits SET title=?, article_number=?, fabric_composition=?, description=?, brand=?, color=?, silhouette=?, season=?, sizes=?, style=?, tags=?, price=?, category=?, updated_at=CURRENT_TIMESTAMP WHERE id=?""",
            (fields["title"], fields["article_number"], fields["fabric_composition"], fields["description"], fields["brand"], fields["color"], fields["silhouette"], fields["season"], fields["sizes"], fields["style"], fields["tags"], price, fields["category"], suit_id))
        connection.commit()
    finally:
        connection.close()
    log_action("admin_suit_updated", details=f"suit_id={suit_id}")
    flash("Карточка товара обновлена.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    connection = get_connection()
    try:
        user = connection.execute("SELECT id, role FROM users WHERE id=?", (user_id,)).fetchone()
        if not user or user["role"] != "user":
            abort(404)
        connection.execute("DELETE FROM users WHERE id=? AND role='user'", (user_id,))
        connection.commit()
    finally:
        connection.close()
    log_action("admin_user_deleted", details=f"user_id={user_id}")
    flash("Аккаунт пользователя полностью удалён.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return registration_form()
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")
    method = request.form.get("verification_method", "totp")
    if not re.fullmatch(r"[А-Яа-яЁёA-Za-z\s-]{2,50}", name):
        return registration_form("Имя должно содержать от 2 до 50 букв.")
    if not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", email):
        return registration_form("Введите корректный адрес электронной почты.")
    if not re.fullmatch(r"(\+7|8)\d{10}", phone):
        return registration_form("Введите номер в формате +79990000000 или 89990000000.")
    phone = "+7" + phone[-10:]
    legacy_phone = "8" + phone[-10:]
    if not 8 <= len(password) <= 100:
        return registration_form("Пароль должен содержать от 8 до 100 символов.")
    if method not in ("telegram", "totp"):
        return registration_form("Выберите Google Authenticator или Telegram. Регистрация через email отключена.")
    token = secrets.token_urlsafe(32)
    password_hash = generate_password_hash(password)
    connection = get_connection()
    try:
        # Serialize conflict checks and replacement; never change a confirmed account.
        connection.execute("BEGIN IMMEDIATE")
        confirmed = connection.execute(
            "SELECT id FROM users WHERE (email=? OR phone IN (?,?)) AND (is_verified=1 OR role!='user')",
            (email, phone, legacy_phone),
        ).fetchone()
        if confirmed:
            connection.rollback()
            return registration_form("Этот email или номер телефона уже используется подтверждённым аккаунтом. Войдите или восстановите пароль.")
        cutoff = (now_utc() - timedelta(hours=1)).isoformat()
        email_key = hash_secret(email)
        ip_count = connection.execute("SELECT COUNT(*) FROM registration_requests WHERE ip_address=? AND created_at>?", (client_ip(), cutoff)).fetchone()[0]
        email_count = connection.execute("SELECT COUNT(*) FROM registration_requests WHERE email_hash=? AND created_at>?", (email_key, cutoff)).fetchone()[0]
        if ip_count >= 10 or email_count >= 5:
            connection.rollback()
            return registration_form("Слишком много запросов регистрации. Попробуйте через час.")
        # Old unfinished rows are drafts, not reservations of someone else's contacts.
        connection.execute("DELETE FROM users WHERE is_verified=0 AND role='user' AND (email=? OR phone IN (?,?))", (email, phone, legacy_phone))
        cursor = connection.execute("""INSERT INTO users(name,email,phone,password_hash,verification_method,verification_token)
            VALUES(?,?,?,?,?,?)""", (name, email, phone, password_hash, method, token))
        user_id = cursor.lastrowid
        for available in ("telegram", "totp"):
            connection.execute("INSERT INTO verification_methods(user_id,method,enabled) VALUES(?,?,?)", (user_id, available, int(available == method)))
        if method == "totp":
            connection.execute("INSERT INTO totp_accounts(user_id,secret,enabled) VALUES(?,?,0)", (user_id, totp_secret()))
        connection.execute("INSERT INTO registration_requests(ip_address,email_hash,created_at) VALUES(?,?,?)", (client_ip(), email_key, iso_now()))
        connection.execute("DELETE FROM registration_requests WHERE created_at<?", ((now_utc()-timedelta(days=2)).isoformat(),))
        connection.commit()
    except sqlite3.IntegrityError:
        connection.rollback()
        return registration_form("Этот email или номер телефона уже зарегистрирован. Обновите страницу и попробуйте снова.")
    finally:
        connection.close()
    revoke_session()
    session.clear()
    session["pending_registration_id"] = user_id
    session["csrf_token"] = secrets.token_urlsafe(32)
    log_action("registration_started", user_id, f"method={method}")
    return redirect(url_for("verification"))


@app.route("/registration/cancel", methods=["POST"])
def cancel_registration():
    user = pending_registration()
    if user:
        connection = get_connection()
        try:
            connection.execute("DELETE FROM users WHERE id=? AND is_verified=0 AND role='user'", (user["id"],))
            connection.commit()
        finally:
            connection.close()
    revoke_session()
    session.clear()
    return redirect(url_for("login" if request.form.get("destination") == "login" else "register"))


@app.route("/verification")
def verification():
    return verification_page()


@app.route("/verification/resend", methods=["POST"])
def resend_verification():
    user = pending_registration()
    if not user or user["is_verified"]:
        return redirect(url_for("login"))
    method = user["verification_method"]
    if method == "telegram" and not (user["telegram_chat_id"] or user["telegram_id"]):
        return verification_page(error="Сначала откройте Telegram-бота по кнопке ниже и нажмите «Запустить».")
    if method == "totp":
        return verification_page(message="Код обновляется в приложении каждые 30 секунд, повторная отправка не нужна.")
    if method != "telegram":
        return verification_page(error="Регистрация через email отключена. Отмените её и выберите приложение-аутентификатор или Telegram.")
    ok, result = deliver_code(user, "registration", method)
    log_action("verification_code_resend", user["id"], f"method={method};sent={ok}")
    return verification_page(message=result if ok else None, error=None if ok else result)


@app.route("/verification/confirm", methods=["POST"])
def confirm_verification():
    user = pending_registration()
    user_id = user["id"] if user else None
    if not user:
        return redirect(url_for("login"))
    if user["is_verified"]:
        return redirect(url_for("cabinet"))
    code = request.form.get("code", "").strip()
    if user["verification_method"] not in ("telegram", "totp"):
        return verification_page(error="Этот старый способ регистрации отключён. Отмените регистрацию и начните новую.")
    if not re.fullmatch(r"\d{6}", code):
        return verification_page(error="Введите шестизначный код.")
    connection = get_connection()
    try:
        connection.execute("BEGIN IMMEDIATE")
        current = connection.execute("SELECT is_verified FROM users WHERE id=?", (user_id,)).fetchone()
        if not current or current["is_verified"]:
            return redirect(url_for("register"))
        if user["verification_method"] == "totp":
            account = connection.execute("SELECT * FROM totp_accounts WHERE user_id=?", (user_id,)).fetchone()
            if not account:
                return verification_page(error="Настройка приложения не найдена.")
            if account["blocked_until"] and parse_time(account["blocked_until"]) > now_utc():
                return verification_page(error="Слишком много попыток. Попробуйте через 15 минут.")
            step = totp_step(account["secret"], code, account["last_step"])
            if step is None:
                attempts = account["attempts"] + 1
                blocked = (now_utc() + timedelta(minutes=15)).isoformat() if attempts >= 5 else None
                connection.execute("UPDATE totp_accounts SET attempts=?,blocked_until=? WHERE user_id=?", (attempts, blocked, user_id))
                connection.commit()
                return verification_page(error="Неверный код приложения. Проверьте время на телефоне.")
            connection.execute("UPDATE totp_accounts SET enabled=1,last_step=?,attempts=0,blocked_until=NULL WHERE user_id=?", (step, user_id))
            connection.execute("UPDATE users SET is_verified=1,two_factor_enabled=1,verification_method='totp' WHERE id=?", (user_id,))
            connection.execute("UPDATE verification_methods SET enabled=1 WHERE user_id=? AND method='totp'", (user_id,))
            connection.commit()
            log_action("registration_totp_activated_email_unverified", user_id)
            establish_session(user_id)
            return redirect(url_for("author_cabinet"))
        row = connection.execute("SELECT * FROM verification_codes WHERE user_id=?", (user_id,)).fetchone()
        if not row or row["purpose"] != "registration" or row["used"]:
            return verification_page(error="Код не найден или уже использован. Запросите новый код.")
        now = now_utc()
        if row["blocked_until"] and parse_time(row["blocked_until"]) > now:
            return verification_page(error="Слишком много попыток. Попробуйте позже.")
        if parse_time(row["expires_at"]) <= now:
            connection.execute("UPDATE verification_codes SET used=1 WHERE user_id=?", (user_id,))
            connection.commit()
            return verification_page(error="Срок действия кода истёк. Запросите новый код.")
        if row["attempts"] >= CODE_MAX_ATTEMPTS:
            blocked = (now + timedelta(minutes=CODE_LOCK_MINUTES)).isoformat()
            connection.execute("UPDATE verification_codes SET used=1, blocked_until=? WHERE user_id=?", (blocked, user_id))
            connection.commit()
            return verification_page(error="Попытки исчерпаны. Подождите 15 минут перед повторным запросом.")
        if not hmac.compare_digest(hash_secret(code), row["code_hash"]):
            attempts = row["attempts"] + 1
            blocked = (now + timedelta(minutes=CODE_LOCK_MINUTES)).isoformat() if attempts >= CODE_MAX_ATTEMPTS else None
            connection.execute("UPDATE verification_codes SET attempts=?, used=?, blocked_until=? WHERE user_id=?", (attempts, int(attempts >= CODE_MAX_ATTEMPTS), blocked, user_id))
            connection.commit()
            log_action("verification_code_invalid", user_id, f"attempt={attempts}")
            return verification_page(error="Неверный код. Осталось попыток: " + str(max(0, CODE_MAX_ATTEMPTS - attempts)))
        connection.execute("UPDATE users SET is_verified=1,email_verified=? WHERE id=?", (int(user["verification_method"] == "email"), user_id))
        connection.execute("UPDATE verification_codes SET used=1 WHERE user_id=?", (user_id,))
        connection.commit()
    finally:
        connection.close()
    log_action("registration_verified", user_id)
    establish_session(user_id)
    return redirect(url_for("author_cabinet"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", error=None, current_account=get_user(session["user_id"]) if session.get("user_id") else None)
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    if login_is_locked(email):
        log_action("login_temporarily_blocked", details=f"identifier={email[:100]}")
        return render_template("login.html", error="Слишком много неудачных попыток. Попробуйте через 15 минут.")
    connection = get_connection()
    try:
        user = connection.execute("SELECT * FROM users WHERE email=? AND role='user'", (email,)).fetchone()
    finally:
        connection.close()
    valid = bool(user and check_password_hash(user["password_hash"], password))
    record_login_attempt(email, valid)
    if not valid:
        log_action("login_failed", user["id"] if user else None)
        return render_template("login.html", error="Неверный email или пароль.")
    if not user["is_verified"]:
        session.clear()
        session["pending_registration_id"] = user["id"]
        session["csrf_token"] = secrets.token_urlsafe(32)
        session["registration_delivery_error"] = "Регистрация ещё не завершена. Запросите код заново или отмените её и начните новую."
        return redirect(url_for("verification"))
    if user["two_factor_enabled"]:
        revoke_session()
        methods_conn = get_connection()
        try:
            methods = methods_conn.execute("SELECT method FROM verification_methods WHERE user_id=? AND enabled=1", (user["id"],)).fetchall()
        finally:
            methods_conn.close()
        method = user["verification_method"]
        if method not in [m["method"] for m in methods]:
            method = methods[0]["method"] if methods else ""
        if not method:
            return render_template("login.html", error="Двухфакторная аутентификация включена, но способ не настроен.")
        session.clear()
        session["pending_2fa_user_id"] = user["id"]
        session["csrf_token"] = secrets.token_urlsafe(32)
        if method == "totp":
            return redirect(url_for("verify_login"))
        ok, result = deliver_code(user, "login_2fa", method)
        if not ok:
            session.pop("pending_2fa_user_id", None)
            return render_template("login.html", error=result)
        log_action("two_factor_code_sent", user["id"], f"method={method}")
        return redirect(url_for("verify_login"))
    revoke_session()
    establish_session(user["id"])
    log_action("login_success", user["id"])
    return redirect(url_for("author_cabinet"))


@app.route("/login/verify", methods=["GET", "POST"])
def verify_login():
    user_id = session.get("pending_2fa_user_id")
    user = get_user(user_id) if user_id else None
    if not user:
        return redirect(url_for("login"))
    if request.method == "GET":
        return render_template("verify_login.html", error=None, is_totp=user["verification_method"] == "totp")
    code = request.form.get("code", "").strip()
    connection = get_connection()
    try:
        if user["verification_method"] == "totp":
            account = connection.execute("SELECT * FROM totp_accounts WHERE user_id=? AND enabled=1", (user_id,)).fetchone()
            if not account:
                return render_template("verify_login.html", error="Приложение-аутентификатор не настроено.", is_totp=True)
            if account["blocked_until"] and parse_time(account["blocked_until"]) > now_utc():
                return render_template("verify_login.html", error="Слишком много попыток. Попробуйте позже.", is_totp=True)
            step = totp_step(account["secret"], code, account["last_step"])
            if step is None:
                attempts = account["attempts"] + 1
                blocked = (now_utc() + timedelta(minutes=15)).isoformat() if attempts >= 5 else None
                connection.execute("UPDATE totp_accounts SET attempts=?,blocked_until=? WHERE user_id=?", (attempts, blocked, user_id))
                connection.commit()
                return render_template("verify_login.html", error="Неверный или повторно использованный код.", is_totp=True)
            connection.execute("UPDATE totp_accounts SET last_step=?,attempts=0,blocked_until=NULL WHERE user_id=?", (step, user_id))
            connection.commit()
            session.pop("pending_2fa_user_id", None)
            establish_session(user_id)
            log_action("login_totp_success", user_id)
            return redirect(url_for("author_cabinet"))
        row = connection.execute("SELECT * FROM verification_codes WHERE user_id=?", (user_id,)).fetchone()
        if not re.fullmatch(r"\d{6}", code) or not row or row["purpose"] != "login_2fa" or row["used"] or parse_time(row["expires_at"]) <= now_utc():
            return render_template("verify_login.html", error="Код неверен, истёк или уже использован.")
        if row["attempts"] >= CODE_MAX_ATTEMPTS or (row["blocked_until"] and parse_time(row["blocked_until"]) > now_utc()):
            return render_template("verify_login.html", error="Слишком много попыток. Попробуйте позже.")
        if not hmac.compare_digest(hash_secret(code), row["code_hash"]):
            attempts = row["attempts"] + 1
            blocked = (now_utc() + timedelta(minutes=CODE_LOCK_MINUTES)).isoformat() if attempts >= CODE_MAX_ATTEMPTS else None
            connection.execute("UPDATE verification_codes SET attempts=?, used=?, blocked_until=? WHERE user_id=?", (attempts, int(attempts >= CODE_MAX_ATTEMPTS), blocked, user_id))
            connection.commit()
            return render_template("verify_login.html", error=f"Неверный код. Осталось попыток: {max(0, CODE_MAX_ATTEMPTS-attempts)}.")
        connection.execute("UPDATE verification_codes SET used=1 WHERE user_id=?", (user_id,))
        connection.commit()
    finally:
        connection.close()
    session.pop("pending_2fa_user_id", None)
    establish_session(user_id)
    log_action("login_2fa_success", user_id)
    return redirect(url_for("author_cabinet"))


@app.route("/password/forgot", methods=["GET", "POST"])
def forgot_password():
    if request.method == "GET":
        return render_template("forgot_password.html", error=None, message=None)
    email = request.form.get("email", "").strip().lower()
    connection = get_connection()
    try:
        user = connection.execute("SELECT id,email,email_verified FROM users WHERE email=?", (email,)).fetchone()
        if user and user["email_verified"]:
            token = secrets.token_urlsafe(32)
            expires = (now_utc() + timedelta(minutes=RESET_LIFETIME_MINUTES)).isoformat()
            connection.execute("UPDATE password_reset_tokens SET used=1 WHERE user_id=? AND used=0", (user["id"],))
            connection.execute("INSERT INTO password_reset_tokens(user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?)", (user["id"], hash_secret(token), expires, iso_now()))
            connection.commit()
            reset_url = url_for("reset_password", token=token, _external=True)
            try:
                sent = send_email(user["email"], "Восстановление пароля", f"Чтобы задать новый пароль, откройте ссылку (действует 30 минут):\n{reset_url}\nЕсли вы не запрашивали восстановление, проигнорируйте письмо.")
            except (OSError, smtplib.SMTPException):
                sent = False
            if not sent:
                connection.execute("UPDATE password_reset_tokens SET used=1 WHERE token_hash=?", (hash_secret(token),))
                connection.commit()
                log_action("password_reset_email_not_sent", user["id"])
                return render_template("forgot_password.html", error="Не удалось отправить письмо. Проверьте настройки SMTP.", message=None)
            log_action("password_reset_requested", user["id"])
    finally:
        connection.close()
    # Generic response avoids disclosing whether an email is registered.
    return render_template("forgot_password.html", error=None, message="Если аккаунт с таким email существует, инструкция отправлена на почту.")


@app.route("/password/reset/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_hash = hash_secret(token)
    connection = get_connection()
    try:
        row = connection.execute("SELECT password_reset_tokens.* FROM password_reset_tokens JOIN users ON users.id=password_reset_tokens.user_id WHERE password_reset_tokens.token_hash=? AND password_reset_tokens.used=0 AND users.email_verified=1", (token_hash,)).fetchone()
        if not row or parse_time(row["expires_at"]) <= now_utc():
            return render_template("reset_password.html", token=token, error="Ссылка недействительна или срок её действия истёк.", invalid=True)
        if request.method == "POST":
            password = request.form.get("password", "")
            confirmation = request.form.get("confirm_password", "")
            if len(password) < 8:
                return render_template("reset_password.html", token=token, error="Пароль должен содержать минимум 8 символов.", invalid=False)
            if password != confirmation:
                return render_template("reset_password.html", token=token, error="Пароли не совпадают.", invalid=False)
            connection.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(password), row["user_id"]))
            connection.execute("UPDATE password_reset_tokens SET used=1 WHERE id=?", (row["id"],))
            connection.execute("UPDATE user_sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", (iso_now(), row["user_id"]))
            connection.commit()
            log_action("password_reset_completed", row["user_id"])
            return render_template("reset_password.html", token=token, error=None, success=True, invalid=False)
        return render_template("reset_password.html", token=token, error=None, invalid=False)
    finally:
        connection.close()


@app.route("/cabinet")
def cabinet():
    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("login"))
    user = get_user(user_id)
    if not user:
        session.clear()
        return redirect(url_for("login"))
    if not user["is_verified"]:
        return redirect(url_for("verification"))
    connection = get_connection()
    try:
        methods = connection.execute("SELECT method, enabled FROM verification_methods WHERE user_id=? ORDER BY method", (user_id,)).fetchall()
    finally:
        connection.close()
    return render_template("cabinet.html", user=user, methods=methods, enabled_methods=[m["method"] for m in methods if m["enabled"]], error=None, message=None)


@app.route("/cabinet/update-profile", methods=["POST"])
def update_profile():
    user_id = session.get("user_id")
    if not user_id:
        return redirect(url_for("login"))
    name = request.form.get("name", "").strip()
    phone = request.form.get("phone", "").strip()
    if not re.fullmatch(r"[А-Яа-яЁёA-Za-z\s-]{2,50}", name) or not re.fullmatch(r"(\+7|8)\d{10}", phone):
        flash("Проверьте имя и номер телефона.", "error")
        return redirect(url_for("cabinet"))
    connection = get_connection()
    try:
        existing = connection.execute("SELECT id FROM users WHERE phone=? AND id!=?", (phone, user_id)).fetchone()
        if existing:
            flash("Этот номер телефона уже используется.", "error")
            return redirect(url_for("cabinet"))
        connection.execute("UPDATE users SET name=?, phone=? WHERE id=?", (name, phone, user_id))
        connection.commit()
    finally:
        connection.close()
    log_action("profile_updated", user_id)
    flash("Личные данные успешно изменены.", "success")
    return redirect(url_for("cabinet"))


@app.route("/cabinet/change-password", methods=["POST"])
def change_password():
    user_id = session.get("user_id")
    user = get_user(user_id) if user_id else None
    if not user:
        return redirect(url_for("login"))
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")
    if not check_password_hash(user["password_hash"], current):
        flash("Текущий пароль указан неверно.", "error")
    elif len(new) < 8:
        flash("Новый пароль должен содержать минимум 8 символов.", "error")
    elif new != confirm:
        flash("Новые пароли не совпадают.", "error")
    else:
        connection = get_connection()
        try:
            connection.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), user_id))
            connection.commit()
        finally:
            connection.close()
        log_action("password_changed", user_id)
        flash("Пароль успешно изменён.", "success")
    return redirect(url_for("cabinet"))


@app.route("/cabinet/totp", methods=["GET", "POST"])
def setup_totp():
    user_id = session.get("user_id")
    user = get_user(user_id) if user_id else None
    if not user or not user["is_verified"]:
        return redirect(url_for("login"))
    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM totp_accounts WHERE user_id=?", (user_id,)).fetchone()
        if row and row["enabled"]:
            flash("Приложение уже подключено. Изменение требует отдельного восстановления доступа.", "success")
            return redirect(url_for("cabinet"))
        if request.method == "POST":
            if not check_password_hash(user["password_hash"], request.form.get("password", "")):
                return render_template("totp_setup.html", error="Неверный текущий пароль.", totp_secret=row["secret"] if row else None, totp_qr=totp_qr(row["secret"], user["email"]) if row else None)
            if not row:
                return redirect(url_for("setup_totp"))
            if row["blocked_until"] and parse_time(row["blocked_until"]) > now_utc():
                return render_template("totp_setup.html", error="Слишком много попыток. Попробуйте позднее.", totp_secret=row["secret"], totp_qr=totp_qr(row["secret"], user["email"]))
            step = totp_step(row["secret"], request.form.get("code", ""), row["last_step"])
            if step is None:
                attempts = row["attempts"] + 1
                blocked = (now_utc() + timedelta(minutes=15)).isoformat() if attempts >= 5 else None
                conn.execute("UPDATE totp_accounts SET attempts=?,blocked_until=? WHERE user_id=?", (attempts, blocked, user_id))
                conn.commit()
                return render_template("totp_setup.html", error="Неверный код приложения.", totp_secret=row["secret"], totp_qr=totp_qr(row["secret"], user["email"]))
            conn.execute("UPDATE totp_accounts SET enabled=1,last_step=?,attempts=0,blocked_until=NULL WHERE user_id=?", (step, user_id))
            conn.execute("INSERT OR IGNORE INTO verification_methods(user_id,method,enabled) VALUES(?,?,0)", (user_id, "totp"))
            conn.execute("UPDATE verification_methods SET enabled=1 WHERE user_id=? AND method='totp'", (user_id,))
            conn.execute("UPDATE users SET two_factor_enabled=1,verification_method='totp' WHERE id=?", (user_id,))
            conn.commit()
            flash("Google Authenticator подключён. При следующем входе потребуется код из приложения.", "success")
            log_action("totp_enrolled", user_id)
            return redirect(url_for("cabinet"))
        if not row:
            secret = totp_secret()
            conn.execute("INSERT INTO totp_accounts(user_id,secret) VALUES(?,?)", (user_id, secret))
            conn.commit()
        else:
            secret = row["secret"]
        return render_template("totp_setup.html", error=None, totp_secret=secret, totp_qr=totp_qr(secret, user["email"]))
    finally:
        conn.close()


@app.route("/cabinet/two-factor", methods=["POST"])
def update_two_factor():
    user_id = session.get("user_id")
    user = get_user(user_id) if user_id else None
    if not user:
        return redirect(url_for("login"))
    enabled = request.form.get("two_factor_enabled") == "1"
    enabled_methods = set(request.form.getlist("methods"))
    if not enabled_methods.issubset({"telegram", "totp"}):
        flash("Выбран неизвестный способ подтверждения.", "error")
        return redirect(url_for("cabinet"))
    if enabled and not enabled_methods:
        flash("Выберите хотя бы один способ подтверждения.", "error")
        return redirect(url_for("cabinet"))
    if enabled and "telegram" in enabled_methods and not (user["telegram_chat_id"] or user["telegram_id"]):
        flash("Чтобы включить Telegram, сначала привяжите его через ссылку подтверждения.", "error")
        return redirect(url_for("cabinet"))
    if enabled and "totp" in enabled_methods:
        conn = get_connection()
        try:
            existing_totp = conn.execute("SELECT enabled FROM totp_accounts WHERE user_id=?", (user_id,)).fetchone()
        finally:
            conn.close()
        if not existing_totp or not existing_totp["enabled"]:
            flash("Сначала настройте приложение-аутентификатор по кнопке ниже.", "error")
            return redirect(url_for("cabinet"))
    preferred = request.form.get("two_factor_method", user["verification_method"])
    if preferred not in enabled_methods:
        preferred = next(iter(sorted(enabled_methods)), user["verification_method"])
    connection = get_connection()
    try:
        for method in ("telegram", "totp"):
            connection.execute("INSERT OR IGNORE INTO verification_methods(user_id,method,enabled) VALUES(?,?,0)", (user_id, method))
            connection.execute("UPDATE verification_methods SET enabled=?, updated_at=? WHERE user_id=? AND method=?", (int(enabled and method in enabled_methods), iso_now(), user_id, method))
        connection.execute("UPDATE verification_methods SET enabled=0 WHERE user_id=? AND method='email'", (user_id,))
        connection.execute("UPDATE users SET two_factor_enabled=?, verification_method=? WHERE id=?", (int(enabled and bool(enabled_methods)), preferred, user_id))
        connection.commit()
    finally:
        connection.close()
    log_action("two_factor_settings_updated", user_id, f"enabled={int(enabled and bool(enabled_methods))};methods={','.join(sorted(enabled_methods))};preferred={preferred}")
    flash("Настройки двухфакторной аутентификации сохранены.", "success")
    return redirect(url_for("cabinet"))

@app.route("/logout", methods=["POST"])
def logout():
    revoke_session()
    log_action("logout", session.get("user_id"))
    session.clear()
    return redirect(url_for("index"))


@app.route("/verification/status")
def verification_status():
    user_id = session.get("user_id")
    user = get_user(user_id) if user_id else None
    return jsonify(verified=bool(user and user["is_verified"]))


@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400, message=getattr(error, "description", "Некорректный запрос.")), 400


@app.route("/cabinet/author")
def author_cabinet():
    user_id = session.get("user_id")
    user = get_user(user_id) if user_id else None

    if not user:
        return redirect(url_for("login"))

    if not user["is_verified"]:
        return redirect(url_for("verification"))

    connection = get_connection()
    try:
        suits = connection.execute(
            "SELECT * FROM suits WHERE user_id = ? ORDER BY id DESC",
            (user_id,)
        ).fetchall()
        saved_ids, _ = favorite_ids(connection)
    finally:
        connection.close()

    suits = [
    {
        **dict(suit),
        "kind": "suits",
        "is_favorite": suit["id"] in saved_ids,
        "photos": (
            json.loads(suit["photos"] or "[]")
            if suit["photos"] else []
        )
    }
    for suit in suits
    ]

    return render_template(
        "author_cabinet.html",
        user=user,
        suits=suits
    )


@app.route("/cabinet/suits/add", methods=["GET", "POST"])
def add_suit():
    user_id = session.get("user_id")
    user = get_user(user_id) if user_id else None

    if not user:
        return redirect(url_for("login"))

    if not user["is_verified"]:
        return redirect(url_for("verification"))

    if request.method == "GET":
        return render_template("add_suit.html", error=None)

    title = request.form.get("title", "").strip()
    item_category = request.form.get("category", "Другое").strip()[:60] or "Другое"
    if item_category not in ("Одежда и обувь", "Электроника", "Для дома", "Транспорт", "Другое"):
        item_category = "Другое"
    article_number = request.form.get("article_number", "").strip()
    brand = request.form.get("brand", "").strip()
    color = request.form.get("color", "").strip()
    fabric_composition = request.form.get("fabric_composition", "").strip()
    silhouette = request.form.get("silhouette", "").strip()
    season = request.form.get("season", "").strip()
    sizes = request.form.get("sizes", "").strip()
    style = request.form.get("style", "").strip()
    description = request.form.get("description", "").strip()
    tags = request.form.get("tags", "").strip()
    price_text = request.form.get("price", "").strip()
    specification_text = request.form.get("specifications", "")

    def form_error(message):
        return render_template("add_suit.html", error=message)

    if not title or len(title) > 150:
        return form_error("Укажите название товара (до 150 символов).")

    if len(description) > 5000:
        return form_error("Описание не должно превышать 5000 символов.")

    price = None
    if price_text:
        try:
            price = float(price_text.replace(",", "."))
            if price < 0 or price > 100000000:
                raise ValueError
        except ValueError:
            return form_error("Укажите корректную неотрицательную цену.")

    try:
        specifications = parse_listing_specifications(specification_text)
    except ValueError as exc:
        return form_error(str(exc))

    # Проверяем загруженные фотографии.
    uploaded_files = [
        file for file in request.files.getlist("photos")
        if file and file.filename
    ]

    if len(uploaded_files) > 5:
        return form_error("Можно загрузить не более 5 фотографий.")

    allowed_extensions = {"jpg", "jpeg", "png", "webp"}
    for file in uploaded_files:
        filename = secure_filename(file.filename)
        if "." not in filename:
            return form_error("Разрешены фотографии JPG, PNG и WEBP.")

        extension = filename.rsplit(".", 1)[1].lower()
        if extension not in allowed_extensions:
            return form_error("Разрешены фотографии JPG, PNG и WEBP.")

    upload_folder = os.path.join(
        app.root_path, "static", "uploads"
    )
    os.makedirs(upload_folder, exist_ok=True)

    photo_paths = []

    try:
        for file in uploaded_files:
            extension = secure_filename(file.filename).rsplit(".", 1)[1].lower()
            saved_name = f"{uuid.uuid4().hex}.{extension}"
            file.save(os.path.join(upload_folder, saved_name))
            photo_paths.append(f"uploads/{saved_name}")

        connection = get_connection()
        try:
            cursor = connection.execute("""
                INSERT INTO suits (
                    user_id, title, article_number, fabric_composition,
                    description, brand, color, silhouette, season,
                    sizes, style, tags, price, photos, category, specifications
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                user_id, title, article_number, fabric_composition,
                description, brand, color, silhouette, season,
                sizes, style, tags, price, json.dumps(photo_paths), item_category,
                json.dumps(specifications, ensure_ascii=False)
            ))

            suit_id = cursor.lastrowid
            connection.commit()

        except sqlite3.Error:
            connection.rollback()
            app.logger.exception("Не удалось сохранить товар")
            for path in photo_paths:
                try:
                    os.remove(os.path.join(app.root_path, "static", path))
                except OSError:
                    pass
            return form_error(
                "Не удалось сохранить товар. Попробуйте ещё раз."
            ), 500
        finally:
            connection.close()

    except OSError:
        app.logger.exception("Не удалось сохранить фотографию")
        for path in photo_paths:
            try:
                os.remove(os.path.join(app.root_path, "static", path))
            except OSError:
                pass
        return form_error(
            "Не удалось загрузить фотографию. Попробуйте другие файлы."
        ), 500

    log_action("suit_created", user_id, f"suit_id={suit_id}")
    flash("Объявление опубликовано.", "success")
    return redirect(url_for("author_cabinet"))



MARKET_CATEGORIES = ("Одежда и обувь", "Электроника", "Для дома", "Транспорт", "Другое")


def parse_listing_specifications(raw):
    """Accepted input: one `name: value` per line. HTML is escaped by Jinja."""
    raw = (raw or "").strip()
    if len(raw) > 3000:
        raise ValueError("Характеристики не должны превышать 3000 символов.")
    result = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        if ":" not in line:
            raise ValueError("Указывайте характеристики по одной на строке: Название: значение.")
        key, value = (chunk.strip() for chunk in line.split(":", 1))
        if not key or not value or len(key) > 80 or len(value) > 250:
            raise ValueError("Проверьте название и значение характеристики (80 / 250 символов).")
        if len(result) >= 30 and key not in result:
            raise ValueError("Максимум 30 характеристик.")
        result[key] = value
    return result


@app.route("/cabinet/suits/<int:suit_id>/edit", methods=["GET", "POST"])
def edit_own_suit(suit_id):
    """Owner-only update without touching listing ID, favorites or conversations."""
    user_id = session.get("user_id")
    if not user_id or not session.get("db_session_token"):
        return redirect(url_for("login"))
    current_user = get_user(user_id)
    if not current_user or not current_user["is_verified"]:
        return redirect(url_for("login"))
    connection = get_connection()
    try:
        listing = connection.execute("SELECT * FROM suits WHERE id=?", (suit_id,)).fetchone()
        if not listing:
            abort(404)
        if listing["user_id"] != user_id:
            abort(403)
        listing = dict(listing)
        try:
            photos = json.loads(listing.get("photos") or "[]")
            if not isinstance(photos, list):
                photos = []
        except (TypeError, ValueError):
            photos = []
        try:
            specifications = json.loads(listing.get("specifications") or "{}")
            if not isinstance(specifications, dict):
                specifications = {}
        except (TypeError, ValueError):
            specifications = {}
        spec_text = "\n".join(f"{key}: {value}" for key, value in specifications.items())
        if request.method == "GET":
            return render_template("edit_suit.html", listing=listing, photos=photos,
                                   spec_text=spec_text, error=None)

        fields = {key: request.form.get(key, "").strip() for key in (
            "title", "category", "article_number", "brand", "color", "fabric_composition",
            "silhouette", "season", "sizes", "style", "tags", "description")}
        price_text = request.form.get("price", "").strip()
        spec_text = request.form.get("specifications", "")
        def fail(msg):
            return render_template("edit_suit.html", listing={**listing, **fields, "price":price_text},
                                   photos=photos, spec_text=spec_text, error=msg), 400
        maximums = {"title":150,"article_number":100,"brand":100,"color":100,
                    "fabric_composition":300,"silhouette":100,"season":100,"sizes":200,
                    "style":100,"tags":300,"description":5000}
        if not fields["title"]:
            return fail("Введите название товара.")
        if fields["category"] not in MARKET_CATEGORIES:
            return fail("Выберите категорию из списка.")
        if any(len(fields[key]) > limit for key, limit in maximums.items()):
            return fail("Одно из полей превышает разрешённую длину.")
        try:
            spec_data = parse_listing_specifications(spec_text)
        except ValueError as error:
            return fail(str(error))
        price = None
        if price_text:
            try:
                price = float(price_text.replace(",", "."))
                if not (0 <= price <= 100000000) or not __import__("math").isfinite(price):
                    raise ValueError
            except ValueError:
                return fail("Укажите корректную цену от 0 до 100 000 000 ₽.")

        removed = set(request.form.getlist("remove_photos"))
        if not removed.issubset(set(photos)):
            return fail("Некорректный выбор фотографий.")
        kept = [path for path in photos if path not in removed]
        uploads = [file for file in request.files.getlist("photos") if file and file.filename]
        if len(kept)+len(uploads)>5:
            return fail("Можно оставить не более пяти фотографий.")
        from io import BytesIO
        from PIL import Image, ImageOps, UnidentifiedImageError
        normalized_uploads=[]
        for upload in uploads:
            raw = upload.stream.read(8*1024*1024+1)
            if len(raw)>8*1024*1024:
                return fail("Каждая фотография должна быть не более 8 МБ.")
            try:
                with Image.open(BytesIO(raw)) as source:
                    if source.format not in ("JPEG","PNG","WEBP") or source.width*source.height>24_000_000:
                        raise ValueError
                    source.verify()
                with Image.open(BytesIO(raw)) as source:
                    image = ImageOps.exif_transpose(source).convert("RGB")
                    image.thumbnail((1800,1800))
                    normalized_uploads.append(image.copy())
            except (OSError, ValueError, UnidentifiedImageError, Image.DecompressionBombError):
                return fail("Фотографии должны быть JPG, PNG или WEBP до 24 Мп.")
        from pathlib import Path
        folder = Path(app.static_folder) / "uploads"
        folder.mkdir(parents=True, exist_ok=True)
        added=[]
        try:
            for image in normalized_uploads:
                filename=f"{uuid.uuid4().hex}.jpg"
                image.save(folder / filename, "JPEG", quality=85)
                added.append("uploads/"+filename)
            fields_sql = ("title","category","article_number","brand","color","fabric_composition",
                          "silhouette","season","sizes","style","tags","description")
            connection.execute("BEGIN IMMEDIATE")
            # Re-validate ownership within the write transaction.
            owner=connection.execute("SELECT user_id FROM suits WHERE id=?", (suit_id,)).fetchone()
            if not owner or owner["user_id"]!=user_id:
                abort(403)
            connection.execute("""UPDATE suits SET title=?,category=?,article_number=?,brand=?,color=?,
                fabric_composition=?,silhouette=?,season=?,sizes=?,style=?,tags=?,description=?,
                price=?,specifications=?,photos=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?""",
                tuple(fields[name] for name in fields_sql)+(price,json.dumps(spec_data,ensure_ascii=False),
                json.dumps(kept+added),suit_id,user_id))
            connection.commit()
        except Exception:
            connection.rollback()
            for relative in added:
                (Path(app.static_folder)/relative).unlink(missing_ok=True)
            raise
        # Do not delete existing photos; other backups or data may refer to them.
        log_action("listing_updated",user_id,f"suit_id={suit_id}")
        flash("Изменения объявления сохранены.","success")
        return redirect(url_for("profile.suit_detail",suit_id=suit_id))
    finally:
        connection.close()

@app.get("/service-worker.js")
def service_worker():
    """Serve the PWA worker at origin root so it can control all site routes."""
    response = app.send_static_file("service-worker.js")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Service-Worker-Allowed"] = "/"
    return response


install_profile_features(app)

if __name__ == "__main__":
    listen_host = os.getenv("VITRINA_HOST", "127.0.0.1").strip() or "127.0.0.1"
    listen_port = int(os.getenv("VITRINA_PORT", "5000"))
    local_debug = os.getenv("FLASK_DEBUG", "0") == "1" and listen_host in ("127.0.0.1", "localhost")
    app.run(host=listen_host, port=listen_port, debug=local_debug, threaded=True)
