import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes
from telegram.request import HTTPXRequest

from database import get_connection, init_database

BOT_TOKEN = os.getenv("AUTHFLOW_BOT_TOKEN")
CODE_HASH_SECRET = os.getenv("CODE_HASH_SECRET", "development-only-code-hash-secret-change-me")
CODE_LIFETIME_MINUTES = 10
RESEND_DELAY_SECONDS = 60
CODE_MAX_SENDS_PER_HOUR = 5
init_database()


def hash_code(code):
    return hmac.new(CODE_HASH_SECRET.encode(), code.encode(), hashlib.sha256).hexdigest()


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    message = update.effective_message
    telegram_user = update.effective_user
    if not message or not telegram_user:
        return
    if not context.args:
        await message.reply_text("Чтобы получить код, откройте ссылку на бота со страницы регистрации.")
        return

    token = context.args[0]
    connection = get_connection()
    try:
        user = connection.execute(
            "SELECT id, name, is_verified, telegram_id, verification_method FROM users WHERE verification_token=?",
            (token,),
        ).fetchone()
        if not user:
            await message.reply_text("Ссылка недействительна. Вернитесь на сайт и начните подтверждение заново.")
            return
        if user["verification_method"] != "telegram":
            await message.reply_text("Для этого аккаунта выбрано подтверждение по почте. Введите код из письма на сайте.")
            return
        if user["is_verified"]:
            await message.reply_text("Ваш аккаунт уже подтверждён.")
            return
        # Prevent another Telegram account from silently taking over an existing link.
        if user["telegram_id"] and str(user["telegram_id"]) != str(telegram_user.id):
            await message.reply_text("К этому аккаунту уже привязан другой Telegram. Обратитесь к владельцу сайта.")
            return
        now = datetime.now(timezone.utc)
        existing = connection.execute("SELECT * FROM verification_codes WHERE user_id=?", (user["id"],)).fetchone()
        if existing and existing["blocked_until"]:
            try:
                blocked_until = datetime.fromisoformat(existing["blocked_until"])
                if blocked_until.tzinfo is None:
                    blocked_until = blocked_until.replace(tzinfo=timezone.utc)
                if blocked_until > now:
                    await message.reply_text("Слишком много попыток. Попробуйте позже.")
                    return
            except ValueError:
                pass
        if existing and existing["purpose"] == "registration":
            if existing["resend_after"]:
                try:
                    wait_until = datetime.fromisoformat(existing["resend_after"])
                    if wait_until.tzinfo is None:
                        wait_until = wait_until.replace(tzinfo=timezone.utc)
                    if wait_until > now:
                        remaining = max(1, int((wait_until - now).total_seconds()))
                        await message.reply_text(f"Код уже отправлен. Подождите {remaining} сек. перед запросом нового.")
                        return
                except ValueError:
                    pass
        first_sent_at = now
        prior_sends = 0
        if existing and existing["purpose"] == "registration":
            try:
                first_sent_at = datetime.fromisoformat(existing["first_sent_at"] or existing["created_at"])
                if first_sent_at.tzinfo is None:
                    first_sent_at = first_sent_at.replace(tzinfo=timezone.utc)
            except (ValueError, TypeError):
                first_sent_at = now
            if now - first_sent_at >= timedelta(hours=1):
                first_sent_at = now
            else:
                prior_sends = existing["send_count"]
            if prior_sends >= CODE_MAX_SENDS_PER_HOUR:
                await message.reply_text("Достигнут лимит отправки кодов. Попробуйте через час.")
                return
        code = f"{secrets.randbelow(1_000_000):06d}"
        expires = (now + timedelta(minutes=CODE_LIFETIME_MINUTES)).isoformat()
        resend_after = (now + timedelta(seconds=RESEND_DELAY_SECONDS)).isoformat()
        send_count = prior_sends + 1
        connection.execute("UPDATE users SET telegram_id=?, telegram_chat_id=? WHERE id=?", (str(telegram_user.id), str(message.chat_id), user["id"]))
        connection.execute("""
            INSERT INTO verification_codes(user_id,purpose,code_hash,expires_at,attempts,used,send_count,resend_after,first_sent_at,blocked_until,created_at)
            VALUES(?, 'registration', ?, ?, 0, 0, ?, ?, ?, NULL, ?)
            ON CONFLICT(user_id) DO UPDATE SET purpose='registration', code_hash=excluded.code_hash,
              expires_at=excluded.expires_at, attempts=0, used=0, send_count=excluded.send_count,
              resend_after=excluded.resend_after, first_sent_at=excluded.first_sent_at, blocked_until=NULL, created_at=excluded.created_at
        """, (user["id"], hash_code(code), expires, send_count, resend_after, first_sent_at.isoformat(), now.isoformat()))
        connection.commit()
        name = user["name"]
    finally:
        connection.close()

    await message.reply_text(
        f"Здравствуйте, {name}!\n\nВаш код подтверждения: {code}\n\n"
        f"Код действует {CODE_LIFETIME_MINUTES} минут. Не передавайте его другим людям."
    )



def acquire_single_instance_lock():
    """Hold an OS file lock for the lifetime of the polling process."""
    import tempfile
    from pathlib import Path
    file = open(Path(tempfile.gettempdir()) / ('atelier-telegram-' + hashlib.sha256(BOT_TOKEN.encode()).hexdigest()[:16] + '.lock'), 'a+b')
    file.seek(0)
    if os.name == 'nt':
        import msvcrt
        file.write(b'0') if file.tell() == 0 and os.fstat(file.fileno()).st_size == 0 else None
        file.flush()
        file.seek(0)
        try:
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            file.close()
            return None
    else:
        import fcntl
        try:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            file.close()
            return None
    return file


async def log_bot_error(update, context):
    import logging
    from telegram.error import Conflict
    if isinstance(context.error, Conflict):
        logging.error('Telegram conflict: another bot process is polling the same token. Stop the other process.')
    else:
        logging.error('Telegram bot error', exc_info=context.error)


def main():
    if not BOT_TOKEN:
        print("Ошибка: задайте AUTHFLOW_BOT_TOKEN в переменных окружения.")
        return

    lock = acquire_single_instance_lock()
    if lock is None:
        print("Telegram-бот с этим токеном уже запущен на данном компьютере. Второй экземпляр завершён.")
        return

    request = HTTPXRequest(
        connection_pool_size=8,
        connect_timeout=30,
        read_timeout=30,
        pool_timeout=30,
    )

    get_updates_request = HTTPXRequest(
        connection_pool_size=2,
        connect_timeout=30,
        read_timeout=40,
        pool_timeout=30,
    )

    application = (
        Application.builder()
        .token(BOT_TOKEN)
        .request(request)
        .get_updates_request(get_updates_request)
        .build()
    )

    application.add_handler(CommandHandler("start", start))
    application.add_error_handler(log_bot_error)
    print("Telegram-бот запущен.")
    application.run_polling()


if __name__ == "__main__":
    main()

