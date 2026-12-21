"""Run beside .env and mail_delivery.py. Sends one test email on confirmation.
Never enables SMTP debug output or prints credentials.
"""
from pathlib import Path
import re
import smtplib
import ssl
from email.message import EmailMessage
from dotenv import load_dotenv


def main():
    load_dotenv(Path(__file__).resolve().parent / '.env')
    from mail_delivery import smtp_settings
    stage = 'чтение настроек'
    password = ''
    username = sender = ''
    try:
        host, port, username, password, sender, mode = smtp_settings()
        print('Проверка отправит одно тестовое письмо на указанный адрес.')
        recipient = input('Адрес получателя (Enter — отмена): ').strip()
        if not recipient:
            print('Отменено.'); return
        message = EmailMessage()
        message['Subject'] = 'AuthFlow: проверка SMTP'
        message['From'] = sender
        message['To'] = recipient
        message.set_content('Тестовое письмо AuthFlow. Код регистрации здесь не нужен.')
        stage = 'подключение к SMTP'
        # Same transport and default EHLO name as the application, for diagnosis.
        if mode == 'ssl':
            transport = smtplib.SMTP_SSL(host, port, timeout=30, context=ssl.create_default_context())
        else:
            transport = smtplib.SMTP(host, port, timeout=30)
        with transport as smtp:
            stage = 'EHLO'
            code, reply = smtp.ehlo()
            if code != 250:
                raise smtplib.SMTPHeloError(code, reply)
            if mode == 'starttls':
                stage = 'STARTTLS'
                smtp.starttls(context=ssl.create_default_context())
                stage = 'EHLO после STARTTLS'
                code, reply = smtp.ehlo()
                if code != 250:
                    raise smtplib.SMTPHeloError(code, reply)
            print('Защищённое соединение установлено.')
            stage = 'вход в ящик-отправитель'
            smtp.login(username, password)
            print('Вход в ящик-отправитель выполнен.')
            stage = 'отправка письма'
            refused = smtp.send_message(message)
            if refused:
                raise smtplib.SMTPRecipientsRefused(refused)
            stage = 'закрытие соединения (письмо уже принято)'
            print('SMTP-сервер принял письмо. Проверьте «Входящие» и «Спам».')
    except Exception as error:
        print('Этап:', stage)
        print('Тип ошибки:', type(error).__name__)
        code = getattr(error, 'smtp_code', None)
        response = getattr(error, 'smtp_error', None)
        if isinstance(error, smtplib.SMTPRecipientsRefused):
            entries = list(error.recipients.values())
            if entries: code, response = entries[0]
        if code is not None: print('Код SMTP:', code)
        if response is not None:
            text = response.decode('utf-8', errors='replace') if isinstance(response, bytes) else str(response)
            # Suppress known private values and email addresses in server replies.
            for private in (password, username, sender):
                if private: text = text.replace(private, '[скрыто]')
            text = re.sub(r'[A-Za-z0-9.!#$%&\x27*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+', '[адрес скрыт]', text)
            print('Ответ SMTP:', text[:1500])
        else:
            print('Сервер не вернул текстовый SMTP-ответ. Пароли и настройки здесь не выводятся.')


if __name__ == '__main__':
    main()
