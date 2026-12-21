"""Member profiles, validated avatar uploads, collections and per-user favorites."""
from io import BytesIO
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import sqlite3
import warnings
from functools import wraps
from urllib.parse import urlparse
from PIL import Image, ImageOps, UnidentifiedImageError
from flask import Blueprint, abort, current_app, flash, g, jsonify, redirect, render_template, request, session, url_for
from database import get_connection

profile = Blueprint('profile', __name__)
MAX_AVATAR_BYTES = 5 * 1024 * 1024


def utc_timestamp():
    return datetime.now(timezone.utc).isoformat()


def viewer():
    if not hasattr(g, 'profile_viewer'):
        g.profile_viewer = None
        if session.get('user_id') and session.get('db_session_token') and session.get('role') != 'admin':
            connection = get_connection()
            try:
                g.profile_viewer = connection.execute('SELECT * FROM users WHERE id=? AND is_verified=1', (session['user_id'],)).fetchone()
            finally:
                connection.close()
    return g.profile_viewer


def member_required(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        if viewer() is None:
            if request.accept_mimetypes.best == 'application/json':
                return jsonify(error='Для этого действия войдите в аккаунт.'), 401
            return redirect(url_for('login'))
        return function(*args, **kwargs)
    return wrapped


def photo_list(value):
    try:
        items = json.loads(value or '[]')
    except (ValueError, TypeError):
        return []
    return [v for v in items if isinstance(v, str) and v.startswith('uploads/') and '..' not in v.split('/')] if isinstance(items, list) else []


def favorite_ids(connection):
    user = viewer()
    if user is None:
        return set(), set()
    return ({r[0] for r in connection.execute('SELECT suit_id FROM favorite_suits WHERE user_id=?', (user['id'],))},
            {r[0] for r in connection.execute('SELECT collection_id FROM favorite_collections WHERE user_id=?', (user['id'],))})


def card_rows(rows, favorites, kind):
    result = []
    for row in rows:
        item = dict(row)
        item['kind'] = kind
        item['is_favorite'] = item['id'] in favorites
        item['photos'] = photo_list(item.get('photos'))
        try:
            raw_specs = json.loads(item.get('specifications') or '{}')
            item['specification_items'] = list(raw_specs.items()) if isinstance(raw_specs, dict) else []
        except (TypeError, ValueError):
            item['specification_items'] = []
        if kind == 'collections':
            cover = item.get('cover_image')
            item['photos'] = [cover] if isinstance(cover,str) and cover.startswith('uploads/') and '..' not in cover.split('/') else []
        result.append(item)
    return result


SUITS_SQL = '''SELECT s.*, u.name AS author_name FROM suits s JOIN users u ON u.id=s.user_id
               WHERE s.is_published=1 AND u.is_verified=1'''
COLLECTIONS_SQL = '''SELECT c.*, u.name AS author_name,
                      (SELECT COUNT(*) FROM collection_suits cs JOIN suits s ON s.id=cs.suit_id
                       WHERE cs.collection_id=c.id AND s.is_published=1) AS item_count
                    FROM collections c JOIN users u ON u.id=c.user_id
                    WHERE c.is_published=1 AND u.is_verified=1'''


def catalog_data():
    connection = get_connection()
    try:
        suit_ids, collection_ids = favorite_ids(connection)
        return {'suits': card_rows(connection.execute(SUITS_SQL+' ORDER BY s.id DESC').fetchall(), suit_ids, 'suits'),
                'collections': card_rows(connection.execute(COLLECTIONS_SQL+' ORDER BY c.id DESC').fetchall(), collection_ids, 'collections')}
    finally:
        connection.close()


def sidebar_data():
    user = viewer()
    if user is None:
        return {'viewer': None, 'saved_count': 0, 'unread_count': 0}
    connection = get_connection()
    try:
        total = connection.execute('''SELECT COUNT(*) FROM favorite_suits f JOIN suits s ON s.id=f.suit_id
            JOIN users u ON u.id=s.user_id WHERE f.user_id=? AND s.is_published=1 AND u.is_verified=1''', (user['id'],)).fetchone()[0]
        total += connection.execute('''SELECT COUNT(*) FROM favorite_collections f JOIN collections c ON c.id=f.collection_id
            JOIN users u ON u.id=c.user_id WHERE f.user_id=? AND c.is_published=1 AND u.is_verified=1''', (user['id'],)).fetchone()[0]
        unread_count = connection.execute("""SELECT COUNT(*) FROM suit_messages m
            JOIN suit_conversations c ON c.id=m.conversation_id
            WHERE (c.author_id=? OR c.requester_id=?) AND m.sender_id!=? AND m.read_at IS NULL""",
            (user['id'], user['id'], user['id'])).fetchone()[0]
        return {'viewer': user, 'saved_count': total, 'unread_count': unread_count}
    finally:
        connection.close()


@profile.route('/cabinet/favorites')
@member_required
def favorites():
    data = catalog_data()
    data['suits'] = [s for s in data['suits'] if s['is_favorite']]
    data['collections'] = [c for c in data['collections'] if c['is_favorite']]
    return render_template('favorites.html', **data)


@profile.route('/favorites/<kind>/<int:item_id>', methods=['POST'])
@member_required
def set_favorite(kind, item_id):
    if kind not in ('suits','collections'):
        abort(404)
    state = request.form.get('saved')
    if state not in ('0','1'):
        abort(400, description='Некорректное состояние избранного.')
    table, key = ('favorite_suits', 'suit_id') if kind == 'suits' else ('favorite_collections','collection_id')
    connection = get_connection()
    try:
        connection.execute('BEGIN IMMEDIATE')
        target = connection.execute(f'SELECT t.id FROM {kind} t JOIN users u ON u.id=t.user_id WHERE t.id=? AND t.is_published=1 AND u.is_verified=1', (item_id,)).fetchone()
        if state == '1' and not target:
            abort(404)
        if state == '1':
            connection.execute(f'INSERT OR IGNORE INTO {table}(user_id,{key}) VALUES(?,?)', (viewer()['id'], item_id))
        else:
            connection.execute(f'DELETE FROM {table} WHERE user_id=? AND {key}=?', (viewer()['id'], item_id))
        connection.commit()
    finally:
        connection.close()
    if request.accept_mimetypes.best == 'application/json':
        return jsonify(saved=state=='1', saved_count=sidebar_data()['saved_count'])
    target = request.form.get('next', '')
    # Only local absolute paths; reject backslashes and scheme-relative targets.
    if not target.startswith('/') or target.startswith('//') or '\\' in target or urlparse(target).netloc:
        target = url_for('profile.favorites')
    return redirect(target)


def delete_avatar_file(relative):
    if not relative:
        return
    root = (Path(current_app.static_folder) / 'avatars').resolve()
    target = (Path(current_app.static_folder) / relative).resolve()
    if target.parent == root:
        target.unlink(missing_ok=True)


@profile.route('/cabinet/avatar', methods=['POST'])
@member_required
def upload_avatar():
    upload = request.files.get('avatar')
    if not upload or not upload.filename:
        flash('Выберите фотографию профиля.', 'error')
        return redirect(url_for('cabinet'))
    data = upload.stream.read(MAX_AVATAR_BYTES + 1)
    if len(data) > MAX_AVATAR_BYTES:
        flash('Фото слишком большое. Максимальный размер — 5 МБ.', 'error')
        return redirect(url_for('cabinet'))
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            with Image.open(BytesIO(data)) as source:
                if source.format not in ('JPEG', 'PNG', 'WEBP'):
                    raise ValueError('format')
                if source.width * source.height > 24_000_000:
                    raise ValueError('pixels')
                source.verify()
            with Image.open(BytesIO(data)) as source:
                source = ImageOps.exif_transpose(source)
                # Flatten transparency and discard original metadata/EXIF.
                rgba = source.convert('RGBA')
                background = Image.new('RGB', rgba.size, '#eeeeee')
                background.paste(rgba, mask=rgba.getchannel('A'))
                normalized = ImageOps.fit(background, (512,512), method=Image.Resampling.LANCZOS)
    except (UnidentifiedImageError, ValueError, OSError, Image.DecompressionBombError, Image.DecompressionBombWarning):
        flash('Не удалось прочитать фото. Выберите настоящее изображение JPG, PNG или WEBP до 24 мегапикселей.', 'error')
        return redirect(url_for('cabinet'))
    folder = Path(current_app.static_folder) / 'avatars'
    relative = f'avatars/{secrets.token_hex(20)}.jpg'
    destination = Path(current_app.static_folder) / relative
    connection = get_connection()
    old_path = None
    try:
        folder.mkdir(parents=True, exist_ok=True)
        normalized.save(destination, 'JPEG', quality=90)
        connection.execute('BEGIN IMMEDIATE')
        old_path = connection.execute('SELECT avatar_path FROM users WHERE id=?', (viewer()['id'],)).fetchone()[0]
        connection.execute('UPDATE users SET avatar_path=? WHERE id=?', (relative, viewer()['id']))
        connection.commit()
    except (OSError, sqlite3.Error):
        connection.rollback()
        destination.unlink(missing_ok=True)
        flash('Не удалось сохранить фото. Попробуйте ещё раз.', 'error')
        return redirect(url_for('cabinet'))
    finally:
        connection.close()
    try:
        delete_avatar_file(old_path)
    except OSError:
        current_app.logger.warning('Old avatar could not be removed')
    flash('Фото профиля обновлено.', 'success')
    return redirect(url_for('cabinet'))


@profile.route('/cabinet/avatar/remove', methods=['POST'])
@member_required
def remove_avatar():
    connection = get_connection()
    try:
        connection.execute('BEGIN IMMEDIATE')
        old = connection.execute('SELECT avatar_path FROM users WHERE id=?', (viewer()['id'],)).fetchone()[0]
        connection.execute('UPDATE users SET avatar_path=NULL WHERE id=?', (viewer()['id'],))
        connection.commit()
    finally:
        connection.close()
    try:
        delete_avatar_file(old)
    except OSError:
        current_app.logger.warning('Old avatar could not be removed')
    flash('Фото удалено. Вместо него показываются инициалы.', 'success')
    return redirect(url_for('cabinet'))


@profile.route('/cabinet/collections/new', methods=['GET','POST'])
@member_required
def create_collection():
    connection = get_connection()
    try:
        works = card_rows(connection.execute('SELECT * FROM suits WHERE user_id=? AND is_published=1 ORDER BY id DESC', (viewer()['id'],)).fetchall(), set(), 'suits')
        error = None
        if request.method == 'POST':
            title = request.form.get('title','').strip()
            description = request.form.get('description','').strip()
            submitted = request.form.getlist('suit_ids')
            if not title or len(title)>150 or len(description)>5000:
                error = 'Укажите название до 150 символов и описание до 5000 символов.'
            elif not submitted or len(submitted)>50 or any(not v.isascii() or not v.isdigit() for v in submitted):
                error = 'Выберите от 1 до 50 своих работ.'
            else:
                selected = {int(v) for v in submitted}
                allowed = {s['id'] for s in works}
                if not selected.issubset(allowed):
                    error = 'В коллекцию можно добавить только свои опубликованные работы.'
                else:
                    cover = next((s['photos'][0] for s in works if s['id'] in selected and s['photos']), None)
                    connection.execute('BEGIN IMMEDIATE')
                    # Recheck ownership under lock, in case a work was deleted meanwhile.
                    current = {r[0] for r in connection.execute('SELECT id FROM suits WHERE user_id=? AND is_published=1', (viewer()['id'],))}
                    if not selected.issubset(current):
                        connection.rollback()
                        error = 'Список работ изменился. Обновите страницу.'
                    else:
                        cursor = connection.execute('INSERT INTO collections(user_id,title,description,cover_image) VALUES(?,?,?,?)', (viewer()['id'],title,description,cover))
                        collection_id=cursor.lastrowid
                        connection.executemany('INSERT INTO collection_suits(collection_id,suit_id) VALUES(?,?)', [(collection_id,s) for s in sorted(selected)])
                        connection.commit()
                        flash('Коллекция опубликована в каталоге.', 'success')
                        return redirect(url_for('author_cabinet'))
        return render_template('create_collection.html', works=works, error=error)
    finally:
        connection.close()


@profile.route('/collections/<int:collection_id>')
def collection_detail(collection_id):
    connection = get_connection()
    try:
        row = connection.execute('SELECT c.*, u.name AS author_name FROM collections c JOIN users u ON u.id=c.user_id WHERE c.id=? AND u.is_verified=1', (collection_id,)).fetchone()
        user = viewer()
        if not row or (not row['is_published'] and (user is None or user['id'] != row['user_id'])):
            abort(404)
        ids, collection_ids = favorite_ids(connection)
        collection = card_rows([row],collection_ids,'collections')[0]
        works = card_rows(connection.execute(SUITS_SQL+' AND s.id IN (SELECT suit_id FROM collection_suits WHERE collection_id=?) ORDER BY s.id DESC',(collection_id,)).fetchall(),ids,'suits')
        return render_template('collection_detail.html',collection=collection,suits=works)
    finally:
        connection.close()


@profile.route('/suits/<int:suit_id>')
def suit_detail(suit_id):
    connection = get_connection()
    try:
        row = connection.execute('''SELECT s.*, u.name AS author_name, u.is_verified AS author_verified
          FROM suits s JOIN users u ON u.id=s.user_id WHERE s.id=?''', (suit_id,)).fetchone()
        current = viewer()
        if not row or (not row['is_published'] or not row['author_verified']) and (not current or current['id'] != row['user_id']):
            abort(404)
        favorites, _ = favorite_ids(connection)
        suit = card_rows([row], favorites, 'suits')[0]
        conversation_id = None
        if current and current['id'] != suit['user_id']:
            conversation = connection.execute('SELECT id FROM suit_conversations WHERE suit_id=? AND requester_id=?', (suit_id, current['id'])).fetchone()
            conversation_id = conversation['id'] if conversation else None
        return render_template('suit_detail.html', suit=suit, conversation_id=conversation_id)
    finally:
        connection.close()


@profile.route('/suits/<int:suit_id>/contact', methods=['POST'])
@member_required
def contact_suit_author(suit_id):
    current = viewer()
    connection = get_connection()
    try:
        connection.execute('BEGIN IMMEDIATE')
        suit = connection.execute('''SELECT s.id, s.user_id FROM suits s JOIN users u ON u.id=s.user_id
            WHERE s.id=? AND s.is_published=1 AND u.is_verified=1''', (suit_id,)).fetchone()
        if not suit:
            abort(404)
        if suit['user_id'] == current['id']:
            abort(400, description='Нельзя написать самому себе.')
        connection.execute('''INSERT OR IGNORE INTO suit_conversations(suit_id, author_id, requester_id)
            VALUES(?,?,?)''', (suit_id, suit['user_id'], current['id']))
        thread = connection.execute('SELECT id FROM suit_conversations WHERE suit_id=? AND requester_id=?', (suit_id, current['id'])).fetchone()
        connection.commit()
        return redirect(url_for('profile.conversation_detail', conversation_id=thread['id']))
    finally:
        connection.close()


@profile.route('/api/messages/unread')
@member_required
def unread_messages():
    # No caching: badges should never show counts from another logged-in account.
    current = viewer()
    connection = get_connection()
    try:
        count = connection.execute("""SELECT COUNT(*) FROM suit_messages m
            JOIN suit_conversations c ON c.id=m.conversation_id
            WHERE (c.author_id=? OR c.requester_id=?) AND m.sender_id!=? AND m.read_at IS NULL""",
            (current['id'], current['id'], current['id'])).fetchone()[0]
    finally:
        connection.close()
    response = jsonify(unread=count)
    response.headers['Cache-Control'] = 'no-store'
    return response


@profile.route('/api/messages/thread/<int:conversation_id>/updates', methods=['POST'])
@member_required
def thread_updates(conversation_id):
    """Fetch new messages and mark received ones read only while the chat is visible.

    POST rather than GET because marking messages as read is a state-changing action.
    Global Flask CSRF protection applies to this endpoint.
    """
    current = viewer()
    raw_after = request.form.get('after_id', '0')
    if not raw_after.isascii() or not raw_after.isdigit() or len(raw_after) > 15:
        return jsonify(error='Некорректный указатель сообщения.'), 400
    after_id = int(raw_after)
    connection = get_connection()
    try:
        # Never use the provided user ID: participants are derived from the session.
        membership = connection.execute('''SELECT id FROM suit_conversations
            WHERE id=? AND (author_id=? OR requester_id=?)''',
            (conversation_id, current['id'], current['id'])).fetchone()
        if membership is None:
            abort(404)
        rows = connection.execute('''SELECT m.id, m.sender_id, m.body, m.created_at,
            u.name AS sender_name FROM suit_messages m
            JOIN users u ON u.id=m.sender_id
            WHERE m.conversation_id=? AND m.id>? ORDER BY m.id ASC LIMIT 150''',
            (conversation_id, after_id)).fetchall()
        connection.execute('''UPDATE suit_messages SET read_at=?
            WHERE conversation_id=? AND sender_id!=? AND read_at IS NULL''',
            (utc_timestamp(), conversation_id, current['id']))
        connection.commit()
        result = [dict(id=m['id'], sender_name=m['sender_name'], body=m['body'],
                       created_at=m['created_at'], own=m['sender_id']==current['id']) for m in rows]
    finally:
        connection.close()
    response = jsonify(messages=result, last_id=result[-1]['id'] if result else after_id)
    response.headers['Cache-Control'] = 'no-store'
    return response


@profile.route('/cabinet/messages')
@member_required
def conversations():
    current = viewer()
    connection = get_connection()
    try:
        threads = connection.execute('''SELECT c.*, s.title AS suit_title, a.name AS author_name,
            r.name AS requester_name,
            (SELECT COUNT(*) FROM suit_messages m WHERE m.conversation_id=c.id
             AND m.sender_id!=? AND m.read_at IS NULL) AS unread_messages,
            (SELECT m.body FROM suit_messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_message,
            (SELECT m.created_at FROM suit_messages m WHERE m.conversation_id=c.id ORDER BY m.id DESC LIMIT 1) AS last_activity
            FROM suit_conversations c JOIN suits s ON s.id=c.suit_id
            JOIN users a ON a.id=c.author_id JOIN users r ON r.id=c.requester_id
            WHERE c.author_id=? OR c.requester_id=?
            ORDER BY COALESCE(last_activity,c.created_at) DESC, c.id DESC''', (current['id'], current['id'], current['id'])).fetchall()
        return render_template('conversations.html', threads=threads)
    finally:
        connection.close()


@profile.route('/api/messages/threads')
@member_required
def thread_summaries():
    """Only list conversations involving the signed-in user."""
    current = viewer()
    connection = get_connection()
    try:
        rows = connection.execute('''SELECT c.id, c.author_id,
            s.title AS suit_title, a.name AS author_name, r.name AS requester_name,
            (SELECT COUNT(*) FROM suit_messages m WHERE m.conversation_id=c.id
             AND m.sender_id!=? AND m.read_at IS NULL) AS unread_messages,
            (SELECT m.body FROM suit_messages m WHERE m.conversation_id=c.id
             ORDER BY m.id DESC LIMIT 1) AS last_message,
            COALESCE((SELECT m.created_at FROM suit_messages m WHERE m.conversation_id=c.id
             ORDER BY m.id DESC LIMIT 1),c.created_at) AS last_activity
            FROM suit_conversations c JOIN suits s ON s.id=c.suit_id
            JOIN users a ON a.id=c.author_id JOIN users r ON r.id=c.requester_id
            WHERE c.author_id=? OR c.requester_id=?
            ORDER BY last_activity DESC, c.id DESC''',
            (current['id'], current['id'], current['id'])).fetchall()
        summaries = [dict(id=row['id'], partner=row['requester_name'] if row['author_id']==current['id']
                          else row['author_name'], suit_title=row['suit_title'],
                          unread_messages=row['unread_messages'],
                          last_message=row['last_message'] or 'Начните разговор о товаре',
                          last_activity=row['last_activity'],
                          href=url_for('profile.conversation_detail', conversation_id=row['id']))
                     for row in rows]
    finally:
        connection.close()
    response = jsonify(threads=summaries)
    response.headers['Cache-Control'] = 'no-store'
    return response


@profile.route('/cabinet/messages/<int:conversation_id>', methods=['GET', 'POST'])
@member_required
def conversation_detail(conversation_id):
    current = viewer()
    connection = get_connection()
    try:
        thread = connection.execute('''SELECT c.*, s.title AS suit_title, s.is_published,
          a.name AS author_name, r.name AS requester_name FROM suit_conversations c
          JOIN suits s ON s.id=c.suit_id JOIN users a ON a.id=c.author_id
          JOIN users r ON r.id=c.requester_id
          WHERE c.id=? AND (c.author_id=? OR c.requester_id=?)''',
          (conversation_id,current['id'],current['id'])).fetchone()
        if not thread:
            abort(404)
        error = None
        if request.method == 'POST':
            body = request.form.get('message','').strip()
            if not body or len(body)>2000:
                error = 'Сообщение должно содержать от 1 до 2000 символов.'
            else:
                # Only the two conversation participants may send messages.
                connection.execute('''INSERT INTO suit_messages(conversation_id,sender_id,body)
                   VALUES(?,?,?)''',(conversation_id,current['id'],body))
                connection.commit()
                return redirect(url_for('profile.conversation_detail', conversation_id=conversation_id)+'#messages-end')
        # Reading a dialogue only marks messages addressed to this user, never their own.
        connection.execute('''UPDATE suit_messages SET read_at=? WHERE conversation_id=?
            AND sender_id!=? AND read_at IS NULL''',
            (utc_timestamp(), conversation_id, current['id']))
        connection.commit()
        messages = connection.execute('''SELECT m.*,u.name AS sender_name FROM suit_messages m
            JOIN users u ON u.id=m.sender_id WHERE m.conversation_id=? ORDER BY m.id ASC''',(conversation_id,)).fetchall()
        return render_template('conversation_detail.html', thread=thread, messages=messages, error=error)
    finally:
        connection.close()


@profile.route('/feedback', methods=['GET','POST'])
def feedback():
    current = viewer()
    error = None
    if request.method == 'POST':
        contact = request.form.get('contact','').strip()
        message = request.form.get('message','').strip()
        if len(contact)>200 or not contact or len(message)<10 or len(message)>3000:
            error = 'Укажите контакт (до 200 символов) и сообщение от 10 до 3000 символов.'
        else:
            connection = get_connection()
            try:
                # Limit repeated anonymous posts from the same contact; no email addresses are published.
                recent = connection.execute('''SELECT COUNT(*) FROM feedback_messages WHERE contact=?
                    AND created_at >= datetime('now','-1 hour')''', (contact,)).fetchone()[0]
                if recent >= 3:
                    error = 'Слишком много обращений. Попробуйте через час.'
                else:
                    connection.execute('INSERT INTO feedback_messages(user_id,contact,message) VALUES(?,?,?)',
                                       (current['id'] if current else None,contact,message))
                    connection.commit()
                    flash('Обращение сохранено. Спасибо за обратную связь!', 'success')
                    return redirect(url_for('profile.feedback'))
            finally:
                connection.close()
    return render_template('feedback.html', error=error)


def install_profile_features(app):
    app.config.setdefault('MAX_CONTENT_LENGTH', 32 * 1024 * 1024)
    if app.config.get('MAX_CONTENT_LENGTH') is None:
        app.config['MAX_CONTENT_LENGTH'] = 32 * 1024 * 1024
    app.register_blueprint(profile)
    app.context_processor(sidebar_data)

    @app.context_processor
    def own_collections():
        if request.endpoint != 'author_cabinet' or viewer() is None:
            return {}
        connection=get_connection()
        try:
            _, ids=favorite_ids(connection)
            rows=connection.execute(COLLECTIONS_SQL+' AND c.user_id=? ORDER BY c.id DESC',(viewer()['id'],)).fetchall()
            return {'my_collections':card_rows(rows,ids,'collections')}
        finally:
            connection.close()

    @app.errorhandler(413)
    def request_too_large(error):
        if request.endpoint == 'profile.upload_avatar':
            flash('Файл слишком большой. Для аватарки выберите фото до 5 МБ.', 'error')
            return redirect(url_for('cabinet'))
        return render_template('error.html',code=413,message='Слишком большой запрос. Загрузите файлы меньшего размера.'),413
