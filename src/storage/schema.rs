//! Database schema creation and version management.

use rusqlite::Connection;
use crate::MimirError;

pub const SCHEMA_VERSION: i32 = 1;

pub fn create_schema(conn: &Connection) -> Result<(), MimirError> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS accounts (
            id          INTEGER PRIMARY KEY,
            name        TEXT    NOT NULL DEFAULT '',
            info        TEXT    NOT NULL DEFAULT '',
            avatar      TEXT    NOT NULL DEFAULT '',
            privkey     BLOB    NOT NULL,
            pubkey      BLOB    NOT NULL,
            client_id   INTEGER NOT NULL DEFAULT 0,
            updated_at  INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS contacts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            pubkey      BLOB    NOT NULL UNIQUE,
            name        TEXT    NOT NULL DEFAULT '',
            info        TEXT    NOT NULL DEFAULT '',
            avatar      TEXT    NOT NULL DEFAULT '',
            updated_at  INTEGER NOT NULL DEFAULT 0,
            renamed     INTEGER NOT NULL DEFAULT 0,
            last_seen   INTEGER NOT NULL DEFAULT 0,
            muted       INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS peer_addresses (
            contact_id  INTEGER NOT NULL,
            client_id   INTEGER NOT NULL DEFAULT 0,
            address     TEXT    NOT NULL,
            port        INTEGER NOT NULL DEFAULT 5050,
            priority    INTEGER NOT NULL DEFAULT 3,
            expiration  INTEGER NOT NULL DEFAULT 3600,
            UNIQUE(contact_id, address)
        );

        CREATE TABLE IF NOT EXISTS messages (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            contact_id  INTEGER NOT NULL,
            guid        INTEGER NOT NULL,
            reply_to    INTEGER NOT NULL DEFAULT 0,
            incoming    INTEGER NOT NULL DEFAULT 0,
            delivered   INTEGER NOT NULL DEFAULT 0,
            read        INTEGER NOT NULL DEFAULT 0,
            send_time   INTEGER NOT NULL,
            edit_time   INTEGER NOT NULL DEFAULT 0,
            msg_type    INTEGER NOT NULL DEFAULT 0,
            data        BLOB
        );
        CREATE INDEX IF NOT EXISTS idx_messages_contact ON messages(contact_id);
        CREATE INDEX IF NOT EXISTS idx_messages_guid ON messages(guid);

        CREATE TABLE IF NOT EXISTS group_chats (
            chat_id             INTEGER PRIMARY KEY,
            name                TEXT    NOT NULL,
            description         TEXT    NOT NULL DEFAULT '',
            avatar              TEXT    NOT NULL DEFAULT '',
            mediator_pubkey     BLOB    NOT NULL,
            owner_pubkey        BLOB    NOT NULL,
            shared_key          BLOB    NOT NULL,
            created_at          INTEGER NOT NULL,
            updated_at          INTEGER NOT NULL,
            last_message_time   INTEGER NOT NULL DEFAULT 0,
            last_msg_id         INTEGER NOT NULL DEFAULT 0,
            unread_count        INTEGER NOT NULL DEFAULT 0,
            muted               INTEGER NOT NULL DEFAULT 0,
            read_only           INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS group_members (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id     INTEGER NOT NULL,
            pubkey      TEXT    NOT NULL,
            nickname    TEXT    NOT NULL DEFAULT '',
            info        TEXT    NOT NULL DEFAULT '',
            avatar      TEXT    NOT NULL DEFAULT '',
            permissions INTEGER NOT NULL DEFAULT 16,
            joined_at   INTEGER NOT NULL,
            updated_at  INTEGER NOT NULL DEFAULT 0,
            banned      INTEGER NOT NULL DEFAULT 0,
            online      INTEGER NOT NULL DEFAULT 0,
            gone        INTEGER NOT NULL DEFAULT 0,
            last_seen   INTEGER NOT NULL DEFAULT 0,
            UNIQUE(chat_id, pubkey)
        );
        CREATE INDEX IF NOT EXISTS idx_group_members_chat ON group_members(chat_id);

        CREATE TABLE IF NOT EXISTS group_messages (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id     INTEGER NOT NULL,
            msg_id      INTEGER NOT NULL DEFAULT 0,
            guid        INTEGER NOT NULL,
            sender_id   INTEGER NOT NULL,
            incoming    INTEGER NOT NULL DEFAULT 1,
            send_time   INTEGER NOT NULL,
            msg_type    INTEGER NOT NULL DEFAULT 1,
            system      INTEGER NOT NULL DEFAULT 0,
            data        BLOB,
            delivered   INTEGER NOT NULL DEFAULT 0,
            read        INTEGER NOT NULL DEFAULT 0,
            reply_to    INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_group_messages_chat ON group_messages(chat_id);
        CREATE INDEX IF NOT EXISTS idx_group_messages_msg_id ON group_messages(chat_id, msg_id);
        CREATE INDEX IF NOT EXISTS idx_group_messages_guid ON group_messages(chat_id, guid);

        CREATE TABLE IF NOT EXISTS group_invites (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id         INTEGER NOT NULL,
            from_pubkey     BLOB    NOT NULL,
            timestamp       INTEGER NOT NULL,
            chat_name       TEXT    NOT NULL,
            chat_description TEXT   NOT NULL DEFAULT '',
            chat_avatar     TEXT    NOT NULL DEFAULT '',
            encrypted_data  BLOB    NOT NULL,
            status          INTEGER NOT NULL DEFAULT 0,
            mediator_pubkey BLOB    NOT NULL DEFAULT x''
        );

        CREATE TABLE IF NOT EXISTS contact_requests (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            pubkey      BLOB    NOT NULL,
            message     TEXT    NOT NULL DEFAULT '',
            nickname    TEXT    NOT NULL DEFAULT '',
            info        TEXT    NOT NULL DEFAULT '',
            avatar      TEXT    NOT NULL DEFAULT '',
            time        INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS drafts (
            chat_type   INTEGER NOT NULL,
            chat_id     INTEGER NOT NULL,
            text        TEXT,
            media_uri   TEXT,
            media_type  INTEGER NOT NULL DEFAULT 0,
            timestamp   INTEGER NOT NULL,
            PRIMARY KEY(chat_type, chat_id)
        );

        CREATE TABLE IF NOT EXISTS blocked_contacts (
            pubkey      BLOB    PRIMARY KEY
        );
        "
    ).map_err(|e| MimirError::Io(format!("schema creation failed: {e}")))?;

    // Additive column migrations (idempotent). `CREATE TABLE IF NOT EXISTS`
    // above handles fresh DBs; existing DBs need explicit ADD COLUMN. Check
    // table_info before altering so the call is a no-op on new DBs.
    ensure_column(conn, "group_invites", "mediator_pubkey", "BLOB NOT NULL DEFAULT x''")?;

    conn.pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(|e| MimirError::Io(format!("failed to set schema version: {e}")))?;

    Ok(())
}

/// Add `column` to `table` if it doesn't already exist. Used for additive
/// migrations on DBs created before the column was introduced.
fn ensure_column(conn: &Connection, table: &str, column: &str, type_def: &str) -> Result<(), MimirError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info('{table}')"))
        .map_err(|e| MimirError::Io(format!("table_info({table}): {e}")))?;
    let exists = stmt.query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| MimirError::Io(format!("table_info({table}) query: {e}")))?
        .filter_map(|r| r.ok())
        .any(|name| name == column);
    if !exists {
        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {type_def}"), [])
            .map_err(|e| MimirError::Io(format!("add column {table}.{column}: {e}")))?;
    }
    Ok(())
}

pub fn get_schema_version(conn: &Connection) -> Result<i32, MimirError> {
    let v: i32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|e| MimirError::Io(format!("failed to read schema version: {e}")))?;
    Ok(v)
}
