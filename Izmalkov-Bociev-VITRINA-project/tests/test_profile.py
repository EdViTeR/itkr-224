"""Regression tests use only temporary databases/files and no external services."""
from io import BytesIO
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from datetime import timedelta
from PIL import Image
from werkzeug.security import generate_password_hash

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
TEMP=tempfile.TemporaryDirectory()
os.environ.setdefault('AUTHFLOW_DATABASE', str(Path(TEMP.name)/'profile-tests.db'))
os.environ.setdefault('FLASK_SECRET_KEY','test-secret')
os.environ.setdefault('CODE_HASH_SECRET','offline-test-code-secret')
import app as module
import database


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.directory=tempfile.TemporaryDirectory()
        self.original_db=database.DATABASE
        self.original_static=module.app.static_folder
        database.DATABASE=str(Path(self.directory.name)/'test.db')
        module.app.static_folder=str(Path(self.directory.name)/'static')
        Path(module.app.static_folder).mkdir()
        database.init_database()
        module.app.config['TESTING']=True
        self.client=module.app.test_client()
        self.owner=self.add_user('owner@example.org','+79990000001')
        self.other=self.add_user('other@example.org','+79990000002')
        self.suit=self.add_work(self.owner,'Костюм автора')
        self.other_suit=self.add_work(self.other,'Другой костюм')
        self.collection=self.add_collection(self.other,'Коллекция другого автора',self.other_suit)
        self.login(self.owner)

    def tearDown(self):
        database.DATABASE=self.original_db
        module.app.static_folder=self.original_static
        self.directory.cleanup()

    def add_user(self,email,phone,verified=1):
        c=database.get_connection();cursor=c.execute('INSERT INTO users(name,email,phone,password_hash,is_verified) VALUES(?,?,?,?,?)',('Артем',email,phone,generate_password_hash('test-password'),verified));c.commit();value=cursor.lastrowid;c.close();return value
    def add_work(self,user,title,published=1):
        c=database.get_connection();cursor=c.execute('INSERT INTO suits(user_id,title,is_published,price) VALUES(?,?,?,?)',(user,title,published,5900));c.commit();value=cursor.lastrowid;c.close();return value
    def add_collection(self,user,title,work,published=1):
        c=database.get_connection();cursor=c.execute('INSERT INTO collections(user_id,title,is_published) VALUES(?,?,?)',(user,title,published));value=cursor.lastrowid;c.execute('INSERT INTO collection_suits VALUES(?,?,CURRENT_TIMESTAMP)',(value,work));c.commit();c.close();return value
    def login(self,user):
        raw='raw-'+str(user)
        now=module.now_utc();c=database.get_connection()
        c.execute('INSERT OR REPLACE INTO user_sessions(user_id,session_token_hash,created_at,last_seen_at,expires_at) VALUES(?,?,?,?,?)',(user,module.hash_secret(raw),now.isoformat(),now.isoformat(),(now+timedelta(hours=1)).isoformat()));c.commit();c.close()
        with self.client.session_transaction() as s:
            s.clear();s['user_id']=user;s['db_session_token']=raw;s['csrf_token']='test-csrf'
    def post(self,url,data=None,**kwargs):
        with self.client.session_transaction() as s:token=s.get('csrf_token','test-csrf');s['csrf_token']=token
        return self.client.post(url,data={'csrf_token':token,**(data or {})},**kwargs)
    def json_post(self,url,data=None):return self.post(url,data,headers={'Accept':'application/json'})
    def row(self,query,args=()):
        c=database.get_connection();value=c.execute(query,args).fetchone();c.close();return value
    def image(self,format='PNG'):
        stream=BytesIO();Image.new('RGB',(160,100),'#8090a0').save(stream,format);stream.seek(0);return stream

    def test_all_new_and_existing_member_pages_render(self):
        for url in ['/','/?category=collections','/cabinet','/cabinet/author','/cabinet/favorites','/cabinet/collections/new','/cabinet/suits/add',f'/collections/{self.collection}']:
            self.assertEqual(self.client.get(url).status_code,200,url)
    def test_avatar_upload_reencodes_and_updates_header(self):
        response=self.post('/cabinet/avatar',{'avatar':(self.image(),'../avatar.png')})
        self.assertEqual(response.status_code,302)
        path=self.row('SELECT avatar_path FROM users WHERE id=?',(self.owner,))[0]
        self.assertTrue(path.startswith('avatars/'));self.assertNotIn('..',path)
        with Image.open(Path(module.app.static_folder)/path) as img:
            self.assertEqual(img.size,(512,512));self.assertEqual(img.format,'JPEG')
        self.assertIn(path,self.client.get('/').get_data(as_text=True))
        self.assertIsNone(self.row('SELECT avatar_path FROM users WHERE id=?',(self.other,))[0])
    def test_fake_image_rejected(self):
        self.post('/cabinet/avatar',{'avatar':(BytesIO(b'<script>alert(1)</script>'),'fake.png')})
        self.assertIsNone(self.row('SELECT avatar_path FROM users WHERE id=?',(self.owner,))[0])
        self.assertIn('настоящее изображение',self.client.get('/cabinet').get_data(as_text=True))
    def test_svg_rejected(self):
        self.post('/cabinet/avatar',{'avatar':(BytesIO(b'<svg></svg>'),'avatar.svg')})
        self.assertIsNone(self.row('SELECT avatar_path FROM users WHERE id=?',(self.owner,))[0])
    def test_avatar_size_limit(self):
        self.post('/cabinet/avatar',{'avatar':(BytesIO(b'x'*(5*1024*1024+1)),'large.png')})
        self.assertIsNone(self.row('SELECT avatar_path FROM users WHERE id=?',(self.owner,))[0])
        self.assertIn('5 МБ',self.client.get('/cabinet').get_data(as_text=True))
    def test_replace_and_remove_avatar_cleans_old_file(self):
        self.post('/cabinet/avatar',{'avatar':(self.image(),'first.png')})
        first=self.row('SELECT avatar_path FROM users WHERE id=?',(self.owner,))[0]
        self.post('/cabinet/avatar',{'avatar':(self.image(),'second.png')})
        second=self.row('SELECT avatar_path FROM users WHERE id=?',(self.owner,))[0]
        self.assertFalse((Path(module.app.static_folder)/first).exists())
        self.assertNotEqual(first,second)
        self.post('/cabinet/avatar/remove')
        self.assertIsNone(self.row('SELECT avatar_path FROM users WHERE id=?',(self.owner,))[0])
        self.assertFalse((Path(module.app.static_folder)/second).exists())
    def test_repeated_remove_is_safe(self):
        self.assertEqual(self.post('/cabinet/avatar/remove').status_code,302)
        self.assertEqual(self.post('/cabinet/avatar/remove').status_code,302)
    def test_anonymous_and_unverified_uploads_rejected(self):
        self.client=module.app.test_client()
        self.assertEqual(self.post('/cabinet/avatar',{'avatar':(self.image(),'avatar.png')}).status_code,302)
        with self.client.session_transaction() as s:s['pending_registration_id']=self.owner
        self.assertEqual(self.json_post(f'/favorites/suits/{self.suit}',{'saved':'1'}).status_code,401)
    def test_avatar_csrf_required(self):
        self.assertEqual(self.client.post('/cabinet/avatar',data={'avatar':(self.image(),'image.png')}).status_code,400)
    def test_save_and_unsave_suit(self):
        url=f'/favorites/suits/{self.other_suit}'
        self.assertTrue(self.json_post(url,{'saved':'1'}).json['saved'])
        self.assertIn('Другой костюм',self.client.get('/cabinet/favorites').get_data(as_text=True))
        self.assertFalse(self.json_post(url,{'saved':'0'}).json['saved'])
        self.assertEqual(self.row('SELECT COUNT(*) FROM favorite_suits')[0],0)
    def test_save_and_unsave_collection(self):
        url=f'/favorites/collections/{self.collection}'
        self.assertEqual(self.json_post(url,{'saved':'1'}).json['saved_count'],1)
        self.assertIn('Коллекция другого автора',self.client.get('/cabinet/favorites').get_data(as_text=True))
        self.json_post(url,{'saved':'0'})
        self.assertEqual(self.row('SELECT COUNT(*) FROM favorite_collections')[0],0)
    def test_save_is_idempotent(self):
        for _ in range(3):self.json_post(f'/favorites/suits/{self.suit}',{'saved':'1'})
        self.assertEqual(self.row('SELECT COUNT(*) FROM favorite_suits')[0],1)
    def test_favorites_are_private(self):
        self.json_post(f'/favorites/collections/{self.collection}',{'saved':'1'})
        self.login(self.other)
        self.assertNotIn('Коллекция другого автора',self.client.get('/cabinet/favorites').get_data(as_text=True))
        self.json_post(f'/favorites/collections/{self.collection}',{'saved':'0'})
        self.assertEqual(self.row('SELECT COUNT(*) FROM favorite_collections WHERE user_id=?',(self.owner,))[0],1)
    def test_favorites_survive_new_session(self):
        self.json_post(f'/favorites/suits/{self.suit}',{'saved':'1'})
        self.client=module.app.test_client();self.login(self.owner)
        self.assertIn('Костюм автора',self.client.get('/cabinet/favorites').get_data(as_text=True))
    def test_unknown_and_unpublished_targets_rejected(self):
        hidden=self.add_work(self.other,'Закрытый костюм',0)
        for kind,item in [('suits',999999),('suits',hidden),('bad',1)]:
            self.assertEqual(self.json_post(f'/favorites/{kind}/{item}',{'saved':'1'}).status_code,404)
    def test_hidden_favorites_disappear_without_leaking(self):
        self.json_post(f'/favorites/suits/{self.other_suit}',{'saved':'1'})
        c=database.get_connection();c.execute('UPDATE suits SET is_published=0 WHERE id=?',(self.other_suit,));c.commit();c.close()
        self.assertNotIn('Другой костюм',self.client.get('/cabinet/favorites').get_data(as_text=True))
    def test_favorites_csrf_required(self):
        self.assertEqual(self.client.post(f'/favorites/suits/{self.suit}',data={'saved':'1'}).status_code,400)
    def test_bad_state_rejected(self):
        self.assertEqual(self.json_post(f'/favorites/suits/{self.suit}',{'saved':'unexpected'}).status_code,400)
    def test_no_javascript_fallback_and_open_redirect_protection(self):
        response=self.post(f'/favorites/suits/{self.suit}',{'saved':'1','next':'https://evil.invalid'})
        self.assertTrue(response.location.endswith('/cabinet/favorites'))
    def test_delete_target_cascades_favorites(self):
        self.json_post(f'/favorites/suits/{self.other_suit}',{'saved':'1'})
        self.json_post(f'/favorites/collections/{self.collection}',{'saved':'1'})
        c=database.get_connection();c.execute('DELETE FROM users WHERE id=?',(self.other,));c.commit();c.close()
        self.assertEqual(self.row('SELECT COUNT(*) FROM favorite_suits')[0],0)
        self.assertEqual(self.row('SELECT COUNT(*) FROM favorite_collections')[0],0)
    def test_create_real_collection_with_own_suit(self):
        response=self.post('/cabinet/collections/new',{'title':'Моя капсула','description':'Городская классика','suit_ids':str(self.suit)})
        self.assertEqual(response.status_code,302)
        row=self.row('SELECT id,user_id FROM collections WHERE title=?',('Моя капсула',))
        self.assertEqual(row['user_id'],self.owner)
        self.assertIn('Моя капсула',self.client.get('/?category=collections').get_data(as_text=True))
        self.assertIn('Костюм автора',self.client.get(f'/collections/{row[0]}').get_data(as_text=True))
    def test_collection_cannot_include_someone_elses_work(self):
        response=self.post('/cabinet/collections/new',{'title':'Попытка','suit_ids':str(self.other_suit)})
        self.assertIn('только свои',response.get_data(as_text=True))
        self.assertEqual(self.row('SELECT COUNT(*) FROM collections WHERE title=?',('Попытка',))[0],0)
    def test_collection_requires_work_and_title(self):
        for data in ({'title':'Без работ'},{'title':'','suit_ids':str(self.suit)}):
            self.assertEqual(self.post('/cabinet/collections/new',data).status_code,200)
    def test_private_collection_visible_only_to_owner(self):
        private=self.add_collection(self.other,'Частная коллекция',self.other_suit,0)
        self.assertEqual(self.client.get(f'/collections/{private}').status_code,404)
        self.login(self.other)
        self.assertEqual(self.client.get(f'/collections/{private}').status_code,200)
    def test_search_and_collection_tab_are_server_rendered(self):
        page=self.client.get('/?category=collections&q=другого').get_data(as_text=True)
        self.assertIn('Коллекция другого автора',page)
        page=self.client.get('/?category=suits&q=несуществующее').get_data(as_text=True)
        self.assertIn('Ничего не найдено',page)
    def test_migration_is_repeatable_and_preserves_accounts_and_cards(self):
        for _ in range(2):database.init_database()
        self.assertEqual(self.row('SELECT COUNT(*) FROM users')[0],2)
        self.assertEqual(self.row('SELECT COUNT(*) FROM suits')[0],2)
        self.assertIsNone(self.row('SELECT avatar_path FROM users WHERE id=?',(self.owner,))[0])


if __name__=='__main__':unittest.main()
