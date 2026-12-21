"""SMTP delivery with encrypted transport. Never prints credentials or codes."""
import os
import smtplib
import ssl
import socket
from contextvars import ContextVar
from email.message import EmailMessage


_mail_error = ContextVar("mail_error", default="Проверьте SMTP-настройки в .env и доступность сервера.")


def last_mail_error():
    return _mail_error.get()


def smtp_settings():
    host = os.getenv("SMTP_HOST", "").strip()
    username = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    sender = os.getenv("SMTP_FROM", "").strip() or username
    if not all((host, username, password, sender)):
        raise ValueError("Incomplete SMTP configuration")
    port = int(os.getenv("SMTP_PORT", "587"))
    mode = os.getenv("SMTP_SECURITY", "").strip().lower() or ("ssl" if port == 465 else "starttls")
    if not 1 <= port <= 65535 or mode not in ("ssl", "starttls"):
        raise ValueError("Use SSL or STARTTLS and a valid SMTP port")
    if any("\r" in value or "\n" in value for value in (host, username, sender)):
        raise ValueError("Invalid SMTP configuration")
    return host, port, username, password, sender, mode


def email_is_configured():
    try:
        smtp_settings()
        return True
    except (ValueError, TypeError):
        return False


def send_email(to_address, subject, body):
    _mail_error.set("Проверьте SMTP-настройки в .env и доступность сервера.")
    try:
        host, port, username, password, sender, mode = smtp_settings()
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = sender
        message["To"] = to_address
        message.set_content(body)
        context = ssl.create_default_context()
        if mode == "ssl":
            transport = smtplib.SMTP_SSL(host, port, timeout=15, context=context)
        else:
            transport = smtplib.SMTP(host, port, timeout=15)
        with transport as smtp:
            if mode == "starttls":
                smtp.ehlo()
                smtp.starttls(context=context)
                smtp.ehlo()
            smtp.login(username, password)
            refused = smtp.send_message(message)
        if refused:
            _mail_error.set("SMTP-сервер отклонил адрес получателя. Проверьте адрес и ограничения отправителя.")
            return False
        _mail_error.set("")
        return True
    except smtplib.SMTPAuthenticationError:
        _mail_error.set("SMTP-сервер отклонил вход в ящик-отправитель. Проверьте SMTP_USERNAME, пароль приложения в SMTP_PASSWORD и разрешение SMTP-доступа. Это не ошибка пароля аккаунта сайта.")
    except smtplib.SMTPRecipientsRefused:
        _mail_error.set("SMTP-сервер отклонил адрес получателя. Проверьте адрес и ограничения отправителя.")
    except smtplib.SMTPSenderRefused:
        _mail_error.set("SMTP-сервер отклонил отправителя. Проверьте SMTP_FROM и разрешённые адреса ящика-отправителя.")
    except ssl.SSLError:
        _mail_error.set("Ошибка защищённого SMTP-соединения. Проверьте порт, SMTP_SECURITY и сертификаты. Не отключайте проверку сертификата.")
    except socket.gaierror:
        _mail_error.set("Не найден SMTP-сервер. Проверьте SMTP_HOST и подключение к интернету.")
    except (TimeoutError, ConnectionError):
        _mail_error.set("SMTP-сервер не ответил или отклонил соединение. Проверьте сеть, порт и доступность сервера.")
    except smtplib.SMTPNotSupportedError:
        _mail_error.set("SMTP-сервер не поддерживает выбранный режим. Сверьте SMTP_SECURITY и порт с настройками провайдера.")
    except smtplib.SMTPException:
        _mail_error.set("SMTP-сервер отклонил отправку. Проверьте разрешение отправки, лимиты и настройки ящика-отправителя.")
    except OSError:
        _mail_error.set("Не удалось подключиться к SMTP-серверу. Проверьте сеть, SMTP_HOST и SMTP_PORT.")
    except (ValueError, TypeError):
        _mail_error.set("Некорректные SMTP-настройки или адрес письма. Заполните SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD; проверьте SMTP_FROM, SMTP_PORT и SMTP_SECURITY (ssl/starttls).")
    return False
