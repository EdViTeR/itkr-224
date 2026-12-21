"""Offline regression tests for Telegram/TOTP registration, device isolation and live messages.

Uses a fresh temporary SQLite database; never contacts SMTP or Telegram.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from werkzeug.security import generate_password_hash

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
os.environ.setdefault('FLASK_SECRET_KEY','offline-test-flask-key')
os.environ.setdefault('CODE_HASH_SECRET','offline-test-code-key')
import database
import app as module


class AccessAndMessagingTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.old_database=database.DATABASE
        database.DATABASE=str(Path(self.temp.name)/'test.db')
        database.init_database()
        module.app.config['TESTING']=True
        self.a=module.app.test_client()
        self.b=module.app.test_client()
        self.c=module.app.test_client()

    def tearDown(self):
        database.DATABASE=self.old_database
        self.temp.cleanup()

    def post(self, client, path, **fields):
        with client.session_transaction() as state:
            if 'csrf_token' not in state:
                state['csrf_token']='test-token'
            token=state['csrf_token']
        return client.post(path,data={'csrf_token':token,**fields})

    def register(self, client, email='person@example.test', phone='+79990000001', method='totp'):
        return self.post(client,'/register',name='Артем',email=email,phone=phone,
                         password='test-account-password',verification_method=method)

    def add_verified_user(self, email, phone):
        connection=database.get_connection()
        cursor=connection.execute('''INSERT INTO users(name,email,phone,password_hash,
            is_verified,two_factor_enabled,verification_method)
            VALUES(?,?,?,?,1,0,'totp')''',('Артем',email,phone,
                                            generate_password_hash('test-account-password')))
        connection.commit();connection.close()
        return cursor.lastrowid

    def login(self, client, email):
        return self.post(client,'/login',email=email,password='test-account-password')

    def test_registration_offers_only_totp_and_telegram(self):
        html=self.a.get('/register').get_data(as_text=True)
        self.assertIn('value="totp"',html)
        self.assertIn('value="telegram"',html)
        self.assertNotIn('value="email"',html)
        response=self.register(self.a,method='email')
        self.assertEqual(response.status_code,200)
        self.assertIn('отключена',response.get_data(as_text=True))
        connection=database.get_connection()
        self.assertEqual(connection.execute('SELECT COUNT(*) FROM users').fetchone()[0],0)
        connection.close()

    def test_totp_registration_creates_account_without_email_verification(self):
        self.assertEqual(self.register(self.a).status_code,302)
        connection=database.get_connection()
        account=connection.execute('SELECT user_id,secret FROM totp_accounts').fetchone()
        code=module.totp_at(account['secret'],int(time.time()//30))
        self.assertEqual(self.post(self.a,'/verification/confirm',code=code).status_code,302)
        user=connection.execute('SELECT is_verified,email_verified,two_factor_enabled FROM users WHERE id=?',
                                (account['user_id'],)).fetchone()
        self.assertEqual(tuple(user),(1,0,1))
        with self.a.session_transaction() as state:
            self.assertEqual(state.get('user_id'),account['user_id'])
        connection.close()

    def test_telegram_registration_can_confirm_with_telegram_code(self):
        self.assertEqual(self.register(self.a,method='telegram').status_code,302)
        connection=database.get_connection()
        user_id=connection.execute('SELECT id FROM users').fetchone()[0]
        connection.execute('UPDATE users SET telegram_chat_id=? WHERE id=?',('123456',user_id))
        connection.commit();connection.close()
        codes=[]
        with patch.object(module,'send_telegram',side_effect=lambda chat,message: codes.append(message) or True):
            self.assertEqual(self.post(self.a,'/verification/resend').status_code,200)
        self.assertEqual(len(codes),1)
        import re
        code=re.search(r'\b(\d{6})\b',codes[0]).group(1)
        self.assertEqual(self.post(self.a,'/verification/confirm',code=code).status_code,302)
        connection=database.get_connection()
        self.assertEqual(connection.execute('SELECT is_verified FROM users WHERE id=?',(user_id,)).fetchone()[0],1)
        connection.close()

    def test_two_browser_sessions_remain_independent_with_private_chat(self):
        user_a=self.add_verified_user('a@example.test','+79990000001')
        user_b=self.add_verified_user('b@example.test','+79990000002')
        user_c=self.add_verified_user('c@example.test','+79990000003')
        connection=database.get_connection()
        suit_id=connection.execute('INSERT INTO suits(user_id,title) VALUES(?,?)',(user_a,'Test listing')).lastrowid
        connection.commit()
        self.assertEqual(self.login(self.a,'a@example.test').status_code,302)
        self.assertEqual(self.login(self.b,'b@example.test').status_code,302)
        self.assertEqual(self.login(self.c,'c@example.test').status_code,302)
        with self.a.session_transaction() as state:self.assertEqual(state['user_id'],user_a)
        with self.b.session_transaction() as state:self.assertEqual(state['user_id'],user_b)
        self.assertNotEqual(module.app.config['SESSION_COOKIE_NAME'],'session')
        self.assertEqual(self.post(self.b,f'/suits/{suit_id}/contact').status_code,302)
        conversation=connection.execute('SELECT id FROM suit_conversations').fetchone()[0]
        self.assertEqual(self.post(self.b,f'/cabinet/messages/{conversation}',message='Привет!').status_code,302)
        self.assertEqual(self.a.get('/api/messages/unread').json['unread'],1)
        self.assertEqual(self.b.get('/api/messages/unread').json['unread'],0)
        self.assertEqual(self.a.get('/api/messages/threads').json['threads'][0]['unread_messages'],1)
        bad=self.post(self.c,f'/api/messages/thread/{conversation}/updates',after_id='0')
        self.assertEqual(bad.status_code,404)
        self.assertEqual(self.a.post(f'/api/messages/thread/{conversation}/updates',data={'after_id':'0'}).status_code,400)
        response=self.post(self.a,f'/api/messages/thread/{conversation}/updates',after_id='0')
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json['messages'][0]['body'],'Привет!')
        self.assertEqual(self.a.get('/api/messages/unread').json['unread'],0)
        with self.b.session_transaction() as state:self.assertEqual(state['user_id'],user_b)
        self.assertEqual(connection.execute('SELECT COUNT(*) FROM user_sessions WHERE revoked_at IS NULL').fetchone()[0],3)
        connection.close()


if __name__=='__main__':unittest.main()
