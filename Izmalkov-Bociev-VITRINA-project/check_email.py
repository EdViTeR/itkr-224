"""Local SMTP test. It sends one real test email only when run by the user."""
from pathlib import Path
from dotenv import load_dotenv
from mail_delivery import email_is_configured, send_email, last_mail_error


def main():
    load_dotenv(Path(__file__).resolve().parent / '.env')
    if not email_is_configured():
        print('SMTP не настроен. Проверьте .env по инструкции EMAIL_SETUP.md.')
        return 1
    recipient = input('Адрес получателя тестового письма (Enter — отмена): ').strip()
    if not recipient:
        print('Отменено. Письмо не отправлялось.')
        return 0
    if send_email(recipient, 'AuthFlow: проверка почты', 'Это тестовое письмо AuthFlow. Код подтверждения здесь не нужен.'):
        print('SMTP-сервер принял письмо. Проверьте «Входящие» и «Спам».')
        return 0
    print(last_mail_error())
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
