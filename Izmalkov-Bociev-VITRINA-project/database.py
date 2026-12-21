import os
import sqlite3

DATABASE = os.getenv("AUTHFLOW_DATABASE", "authflow.db")


def get_connection():
    connection = sqlite3.connect(DATABASE, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    return connection


def _columns(connection, table):
    return {
        row["name"]
        for row in connection.execute(f"PRAGMA table_info({table})")
    }


def init_database():
    connection = get_connection()
    connection.execute("PRAGMA journal_mode = WAL")

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            phone TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            verification_method TEXT NOT NULL DEFAULT 'telegram',
            is_verified INTEGER NOT NULL DEFAULT 0,
            telegram_id TEXT,
            telegram_chat_id TEXT,
            verification_token TEXT,
            two_factor_enabled INTEGER NOT NULL DEFAULT 0,
            role TEXT NOT NULL DEFAULT 'user'
                CHECK(role IN ('user', 'admin')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)

    existing = _columns(connection, "users")
    migrations = {
        "verification_method": "TEXT NOT NULL DEFAULT 'telegram'",
        "is_verified": "INTEGER NOT NULL DEFAULT 0",
        "telegram_id": "TEXT",
        "telegram_chat_id": "TEXT",
        "verification_token": "TEXT",
        "two_factor_enabled": "INTEGER NOT NULL DEFAULT 0",
        "role": "TEXT NOT NULL DEFAULT 'user'",
        "email_verified": "INTEGER NOT NULL DEFAULT 0",
    }

    for column, definition in migrations.items():
        if column not in existing:
            connection.execute(
                f"ALTER TABLE users ADD COLUMN {column} {definition}"
            )

    # Legacy verified email registrations are known to have received an email code.
    # Do not treat Telegram or TOTP registrations as proof of email ownership.
    connection.execute("UPDATE users SET email_verified=1 WHERE is_verified=1 AND verification_method='email' AND email_verified=0")

    connection.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_users_verification_token
        ON users(verification_token)
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS verification_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL UNIQUE,
            purpose TEXT NOT NULL DEFAULT 'registration',
            code_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            used INTEGER NOT NULL DEFAULT 0,
            send_count INTEGER NOT NULL DEFAULT 1,
            resend_after TEXT,
            first_sent_at TEXT,
            blocked_until TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    existing = _columns(connection, "verification_codes")
    code_migrations = {
        "purpose": "TEXT NOT NULL DEFAULT 'registration'",
        "send_count": "INTEGER NOT NULL DEFAULT 1",
        "resend_after": "TEXT",
        "first_sent_at": "TEXT",
        "blocked_until": "TEXT",
    }

    for column, definition in code_migrations.items():
        if column not in existing:
            connection.execute(
                f"ALTER TABLE verification_codes ADD COLUMN {column} {definition}"
            )

    connection.execute("""
        CREATE TABLE IF NOT EXISTS verification_methods (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            method TEXT NOT NULL CHECK(method IN ('telegram', 'email', 'totp')),
            enabled INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, method),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    if "totp" not in (connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='verification_methods'").fetchone()["sql"] or ""):
        connection.execute("ALTER TABLE verification_methods RENAME TO verification_methods_old")
        connection.execute("""CREATE TABLE verification_methods (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            method TEXT NOT NULL CHECK(method IN ('telegram','email','totp')),
            enabled INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id,method),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )""")
        connection.execute("INSERT INTO verification_methods SELECT * FROM verification_methods_old")
        connection.execute("DROP TABLE verification_methods_old")
    connection.execute("""
        CREATE TABLE IF NOT EXISTS totp_accounts (
            user_id INTEGER PRIMARY KEY,
            secret TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0,
            last_step INTEGER NOT NULL DEFAULT -1,
            attempts INTEGER NOT NULL DEFAULT 0,
            blocked_until TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS user_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            session_token_hash TEXT NOT NULL UNIQUE,
            ip_address TEXT,
            user_agent TEXT,
            created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS action_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            details TEXT,
            ip_address TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identifier TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            attempted_at TEXT NOT NULL,
            successful INTEGER NOT NULL DEFAULT 0
        )
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_login_attempts_lookup
        ON login_attempts(identifier, ip_address, attempted_at)
    """)

    # Костюмы пользователей
    connection.execute("""
        CREATE TABLE IF NOT EXISTS suits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            article_number TEXT,
            fabric_composition TEXT,
            description TEXT,
            brand TEXT,
            color TEXT,
            silhouette TEXT,
            season TEXT,
            sizes TEXT,
            style TEXT,
            tags TEXT,
            price REAL,
            photos TEXT NOT NULL DEFAULT '[]',
            is_published INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_suits_user
        ON suits(user_id)
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_suits_published
        ON suits(is_published, created_at)
    """)

    # Marketplace metadata: compatible extension of the existing suits table.
    if "category" not in _columns(connection, "suits"):
        connection.execute("ALTER TABLE suits ADD COLUMN category TEXT NOT NULL DEFAULT 'Другое'")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_suits_category ON suits(category)")
    if "specifications" not in _columns(connection, "suits"):
        connection.execute("ALTER TABLE suits ADD COLUMN specifications TEXT NOT NULL DEFAULT '{}'")

    # Коллекции пользователей
    connection.execute("""
        CREATE TABLE IF NOT EXISTS collections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            cover_image TEXT,
            is_published INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_collections_user
        ON collections(user_id)
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_collections_published
        ON collections(is_published, created_at)
    """)

    # Связь костюмов с коллекциями: один костюм может
    # входить в несколько коллекций.
    connection.execute("""
        CREATE TABLE IF NOT EXISTS collection_suits (
            collection_id INTEGER NOT NULL,
            suit_id INTEGER NOT NULL,
            added_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (collection_id, suit_id),
            FOREIGN KEY (collection_id)
                REFERENCES collections(id) ON DELETE CASCADE,
            FOREIGN KEY (suit_id)
                REFERENCES suits(id) ON DELETE CASCADE
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS registration_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            email_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    connection.execute("CREATE INDEX IF NOT EXISTS idx_registration_ip ON registration_requests(ip_address, created_at)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_registration_email ON registration_requests(email_hash, created_at)")

    if "avatar_path" not in _columns(connection, "users"):
        connection.execute("ALTER TABLE users ADD COLUMN avatar_path TEXT")
    connection.execute("""
        CREATE TABLE IF NOT EXISTS favorite_suits (
            user_id INTEGER NOT NULL, suit_id INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(user_id, suit_id),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(suit_id) REFERENCES suits(id) ON DELETE CASCADE
        )
    """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS favorite_collections (
            user_id INTEGER NOT NULL, collection_id INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(user_id, collection_id),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(collection_id) REFERENCES collections(id) ON DELETE CASCADE
        )
    """)

    # Private conversations are scoped to a suit and its creator.
    connection.execute("""
        CREATE TABLE IF NOT EXISTS suit_conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            suit_id INTEGER NOT NULL,
            author_id INTEGER NOT NULL,
            requester_id INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(suit_id, requester_id),
            CHECK(author_id != requester_id),
            FOREIGN KEY(suit_id) REFERENCES suits(id) ON DELETE CASCADE,
            FOREIGN KEY(author_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(requester_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS suit_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id INTEGER NOT NULL,
            sender_id INTEGER NOT NULL,
            body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 2000),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(conversation_id) REFERENCES suit_conversations(id) ON DELETE CASCADE,
            FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)
    # Migration for existing installations: an incoming message is unread until its recipient opens the dialogue.
    if "read_at" not in _columns(connection, "suit_messages"):
        connection.execute("ALTER TABLE suit_messages ADD COLUMN read_at TEXT")
        # Pre-upgrade messages should not all suddenly appear as new.
        connection.execute("UPDATE suit_messages SET read_at=CURRENT_TIMESTAMP WHERE read_at IS NULL")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_suit_messages_unread ON suit_messages(conversation_id, sender_id, read_at)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_suit_messages_thread ON suit_messages(conversation_id, id)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_conversations_author ON suit_conversations(author_id)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_conversations_requester ON suit_conversations(requester_id)")
    connection.execute("""
        CREATE TABLE IF NOT EXISTS feedback_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            contact TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
        )
    """)

    # Заполняем доступные способы подтверждения для старых аккаунтов.
    connection.execute("""
        INSERT OR IGNORE INTO verification_methods
            (user_id, method, enabled)
        SELECT id, 'telegram',
            CASE WHEN telegram_id IS NOT NULL THEN 1 ELSE 0 END
        FROM users
    """)

    connection.execute("""
        INSERT OR IGNORE INTO verification_methods
            (user_id, method, enabled)
        SELECT id, 'email', 0 FROM users
    """)

    connection.commit()
    connection.close()