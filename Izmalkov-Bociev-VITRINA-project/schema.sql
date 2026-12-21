-- Reference schema for a NEW database. Use database.py for existing-database migrations.

CREATE TABLE users (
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
        , avatar_path TEXT);

CREATE TABLE verification_codes (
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
        );

CREATE TABLE verification_methods (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            method TEXT NOT NULL CHECK(method IN ('telegram', 'email')),
            enabled INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, method),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

CREATE TABLE user_sessions (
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
        );

CREATE TABLE action_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            details TEXT,
            ip_address TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        );

CREATE TABLE password_reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            expires_at TEXT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

CREATE TABLE login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identifier TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            attempted_at TEXT NOT NULL,
            successful INTEGER NOT NULL DEFAULT 0
        );

CREATE TABLE suits (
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
        );

CREATE TABLE collections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            cover_image TEXT,
            is_published INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

CREATE TABLE collection_suits (
            collection_id INTEGER NOT NULL,
            suit_id INTEGER NOT NULL,
            added_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (collection_id, suit_id),
            FOREIGN KEY (collection_id)
                REFERENCES collections(id) ON DELETE CASCADE,
            FOREIGN KEY (suit_id)
                REFERENCES suits(id) ON DELETE CASCADE
        );

CREATE TABLE registration_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            email_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

CREATE TABLE favorite_suits (
            user_id INTEGER NOT NULL, suit_id INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(user_id, suit_id),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(suit_id) REFERENCES suits(id) ON DELETE CASCADE
        );

CREATE TABLE favorite_collections (
            user_id INTEGER NOT NULL, collection_id INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY(user_id, collection_id),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(collection_id) REFERENCES collections(id) ON DELETE CASCADE
        );

CREATE UNIQUE INDEX idx_users_verification_token
        ON users(verification_token)
    ;

CREATE INDEX idx_login_attempts_lookup
        ON login_attempts(identifier, ip_address, attempted_at)
    ;

CREATE INDEX idx_suits_user
        ON suits(user_id)
    ;

CREATE INDEX idx_suits_published
        ON suits(is_published, created_at)
    ;

CREATE INDEX idx_collections_user
        ON collections(user_id)
    ;

CREATE INDEX idx_collections_published
        ON collections(is_published, created_at)
    ;

CREATE INDEX idx_registration_ip ON registration_requests(ip_address, created_at);

CREATE INDEX idx_registration_email ON registration_requests(email_hash, created_at);

-- Also created automatically by init_database() on existing installations.
CREATE TABLE suit_conversations (id INTEGER PRIMARY KEY AUTOINCREMENT, suit_id INTEGER NOT NULL, author_id INTEGER NOT NULL, requester_id INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(suit_id, requester_id), CHECK(author_id != requester_id), FOREIGN KEY(suit_id) REFERENCES suits(id) ON DELETE CASCADE, FOREIGN KEY(author_id) REFERENCES users(id) ON DELETE CASCADE, FOREIGN KEY(requester_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE suit_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id INTEGER NOT NULL, sender_id INTEGER NOT NULL, body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 2000), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(conversation_id) REFERENCES suit_conversations(id) ON DELETE CASCADE, FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE INDEX idx_suit_messages_thread ON suit_messages(conversation_id, id);
CREATE INDEX idx_conversations_author ON suit_conversations(author_id);
CREATE INDEX idx_conversations_requester ON suit_conversations(requester_id);
CREATE TABLE feedback_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, contact TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL);
