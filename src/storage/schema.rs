//! Database schema creation and version management.

use rusqlite::Connection;
use crate::MimirError;

pub const SCHEMA_VERSION: i32 = 1;

/// Bumped whenever an additive fix-up runs in `create_schema` that needs to
/// happen exactly once per DB. Stored in the `mimir_meta` table (a single
/// `(key, value)` row) — separate from `user_version` so we can ship many
/// fix-ups without churning the headline schema number.
const FIXUP_VERSION: i32 = 1;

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
            read_only           INTEGER NOT NULL DEFAULT 0,
            flags               INTEGER NOT NULL DEFAULT 0,
            subscriber_count    INTEGER NOT NULL DEFAULT 0,
            online_count        INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS group_members (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id     INTEGER NOT NULL,
            pubkey      BLOB    NOT NULL,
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
            mediator_pubkey BLOB    NOT NULL DEFAULT x'',
            flags           INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS contact_requests (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            pubkey      BLOB    NOT NULL UNIQUE,
            message     TEXT    NOT NULL DEFAULT '',
            nickname    TEXT    NOT NULL DEFAULT '',
            info        TEXT    NOT NULL DEFAULT '',
            avatar      TEXT    NOT NULL DEFAULT '',
            time        INTEGER NOT NULL
        );

        -- Contact requests WE sent, awaiting an answer. Queued here by
        -- send_contact_request so the request survives the peer being
        -- offline: the connection flushes it on connect. Row is deleted
        -- once accepted, so 'no row' means an established contact.
        CREATE TABLE IF NOT EXISTS outgoing_contact_requests (
            pubkey      BLOB    PRIMARY KEY,
            message     TEXT    NOT NULL DEFAULT '',
            time        INTEGER NOT NULL,
            status      INTEGER NOT NULL DEFAULT 0  -- 0 = pending, 1 = declined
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

        CREATE TABLE IF NOT EXISTS note_tombstones (
            guid        INTEGER PRIMARY KEY,
            deleted_at  INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS blocked_contacts (
            pubkey      BLOB    PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS mediators (
            pubkey      BLOB    PRIMARY KEY,
            name        TEXT    NOT NULL DEFAULT '',
            added_at    INTEGER NOT NULL DEFAULT 0,
            is_default  INTEGER NOT NULL DEFAULT 0
        );

        -- Mediators the user removed by hand. Startup seeding of
        -- AppConfig::default_mediators skips these, so deleting a built-in
        -- default sticks across restarts instead of coming straight back.
        -- Explicitly adding a mediator clears its entry.
        CREATE TABLE IF NOT EXISTS dismissed_mediators (
            pubkey BLOB PRIMARY KEY
        );

        -- An incoming notice that a group invite is waiting on some mediator,
        -- awaiting the user's decision to connect to that mediator. Keyed by
        -- mediator: several contacts pointing at the same server is one
        -- decision, not several.
        CREATE TABLE IF NOT EXISTS mediator_invitations (
            mediator_pubkey BLOB    PRIMARY KEY,
            from_pubkey     BLOB    NOT NULL,
            time            INTEGER NOT NULL
        );

        -- Outgoing notices we have not managed to deliver yet. Queued on
        -- invite so an offline recipient still learns about the mediator when
        -- they next connect.
        CREATE TABLE IF NOT EXISTS outgoing_invite_notices (
            pubkey          BLOB    NOT NULL,
            mediator_pubkey BLOB    NOT NULL,
            time            INTEGER NOT NULL,
            PRIMARY KEY(pubkey, mediator_pubkey)
        );
        "
    ).map_err(|e| MimirError::Io(format!("schema creation failed: {e}")))?;

    // Additive column migrations (idempotent). `CREATE TABLE IF NOT EXISTS`
    // above handles fresh DBs; existing DBs need explicit ADD COLUMN. Check
    // table_info before altering so the call is a no-op on new DBs.
    ensure_column(conn, "group_invites", "mediator_pubkey", "BLOB NOT NULL DEFAULT x''")?;
    // Chat kind + cached counts, added with channels. `flags` mirrors the
    // mediator's own chat flags byte (1 = channel, 2 = public).
    ensure_column(conn, "group_chats", "flags", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "group_chats", "subscriber_count", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "group_chats", "online_count", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "group_invites", "flags", "INTEGER NOT NULL DEFAULT 0")?;

    // One-shot fix-ups. Each is wrapped in a fixup_version check so it runs
    // at most once per DB even after subsequent schema changes.
    fix_group_members_pubkey_to_blob(conn)?;
    fix_contact_requests_unique_pubkey(conn)?;

    backfill_mediators(conn)?;

    conn.pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(|e| MimirError::Io(format!("failed to set schema version: {e}")))?;

    Ok(())
}

/// Rebuild `group_members` with a BLOB `pubkey` column when the existing DB
/// was created by the broken initial release that declared the column TEXT
/// and stored hex-encoded strings. Idempotent: detects the broken layout via
/// `PRAGMA table_info` and runs at most once.
///
/// What this fixes:
///   - The Android-side migration imported old `members_*.pubkey` (BLOB) by
///     reading it as a Rust `String`, which fails for blobs. The fallback
///     stored `""`, so every migrated chat has at most one stub member with
///     an empty pubkey (the rest collided on UNIQUE and were silently
///     dropped).
///   - Subsequent mediator sync inserted rows with hex-encoded TEXT pubkeys
///     because every code path used `hex::encode(&pubkey)` before binding.
///
/// We rebuild the table:
///   - Decode 64-char hex strings back to 32-byte blobs.
///   - Drop empty-pubkey stubs (the broken-migration leftovers).
///   - Drop unparseable rows defensively (logged via stderr).
///   - Preserve every other column verbatim, including row `id` (so existing
///     `group_messages.sender_id` references stay valid for the rows that
///     survive).
fn fix_group_members_pubkey_to_blob(conn: &Connection) -> Result<(), MimirError> {
    // First: bail out if the column is already BLOB. table_info gives us the
    // declared affinity for each column.
    let mut stmt = conn.prepare("PRAGMA table_info('group_members')")
        .map_err(|e| MimirError::Io(format!("table_info(group_members): {e}")))?;
    let cols: Vec<(String, String)> = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(1)?, row.get::<_, String>(2)?))
    }).map_err(|e| MimirError::Io(format!("table_info query: {e}")))?
        .filter_map(|r| r.ok())
        .collect();
    drop(stmt);
    let pubkey_decl = cols.iter().find(|(n, _)| n == "pubkey").map(|(_, t)| t.as_str()).unwrap_or("");
    if pubkey_decl.eq_ignore_ascii_case("BLOB") {
        return Ok(());
    }

    // Read every row as raw Value so we can branch on storage class
    // (Text/Blob) without rusqlite refusing the conversion.
    let mut read = conn.prepare(
        "SELECT id, chat_id, pubkey, nickname, info, avatar, permissions,
                joined_at, updated_at, banned, online, gone, last_seen
         FROM group_members"
    ).map_err(|e| MimirError::Io(format!("read group_members: {e}")))?;

    type Row = (i64, i64, Vec<u8>, String, String, String, i32, i64, i64, i32, i32, i32, i64);
    let rows: Vec<Row> = read.query_map([], |row| {
        let pubkey_val: rusqlite::types::Value = row.get(2)?;
        let pubkey: Vec<u8> = match pubkey_val {
            rusqlite::types::Value::Text(s) => {
                if s.is_empty() { Vec::new() }
                else if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    hex::decode(&s).unwrap_or_default()
                } else {
                    Vec::new() // unparseable, drop
                }
            }
            rusqlite::types::Value::Blob(b) => b,
            _ => Vec::new(),
        };
        Ok((
            row.get(0)?,
            row.get(1)?,
            pubkey,
            row.get(3).unwrap_or_default(),
            row.get(4).unwrap_or_default(),
            row.get(5).unwrap_or_default(),
            row.get(6).unwrap_or(16),
            row.get(7).unwrap_or(0),
            row.get(8).unwrap_or(0),
            row.get(9).unwrap_or(0),
            row.get(10).unwrap_or(0),
            row.get(11).unwrap_or(0),
            row.get(12).unwrap_or(0),
        ))
    }).map_err(|e| MimirError::Io(format!("group_members query_map: {e}")))?
        .filter_map(|r| r.ok())
        .collect();
    drop(read);

    conn.execute_batch("BEGIN TRANSACTION")
        .map_err(|e| MimirError::Io(format!("begin fix txn: {e}")))?;

    let result: Result<(), MimirError> = (|| {
        conn.execute_batch(
            "CREATE TABLE group_members_new (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id     INTEGER NOT NULL,
                pubkey      BLOB    NOT NULL,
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
            );"
        ).map_err(|e| MimirError::Io(format!("create new group_members: {e}")))?;

        let mut copied: i64 = 0;
        let mut dropped: i64 = 0;
        for (id, chat_id, pubkey, nickname, info, avatar, permissions, joined_at,
             updated_at, banned, online, gone, last_seen) in &rows {
            if pubkey.is_empty() {
                dropped += 1;
                continue;
            }
            let inserted = conn.execute(
                "INSERT OR IGNORE INTO group_members_new
                 (id, chat_id, pubkey, nickname, info, avatar, permissions, joined_at,
                  updated_at, banned, online, gone, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                rusqlite::params![id, chat_id, pubkey, nickname, info, avatar, permissions,
                                  joined_at, updated_at, banned, online, gone, last_seen],
            ).map_err(|e| MimirError::Io(format!("copy member row: {e}")))?;
            if inserted == 1 { copied += 1; } else { dropped += 1; }
        }

        conn.execute_batch(
            "DROP TABLE group_members;
             ALTER TABLE group_members_new RENAME TO group_members;
             CREATE INDEX IF NOT EXISTS idx_group_members_chat ON group_members(chat_id);"
        ).map_err(|e| MimirError::Io(format!("swap group_members table: {e}")))?;

        eprintln!("group_members pubkey fix-up: copied={copied} dropped={dropped}");
        Ok(())
    })();

    match result {
        Ok(()) => {
            conn.execute_batch("COMMIT")
                .map_err(|e| MimirError::Io(format!("commit fix txn: {e}")))?;
            // Bump fix-up marker so subsequent opens skip the work even
            // though the schema-version pragma stays at SCHEMA_VERSION.
            set_fixup_version(conn, FIXUP_VERSION)?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Rebuild `contact_requests` with `UNIQUE(pubkey)` on existing DBs that
/// were created before the constraint was added. The previous `add_contact_request`
/// blindly INSERTed, so a peer's auto-retry could pile up duplicate rows; we
/// dedupe by keeping the most recent row per pubkey (by `time DESC`, ties
/// broken by `id DESC`).
///
/// Idempotent: detects an existing unique index on `pubkey` via
/// `PRAGMA index_list` + `index_info` and short-circuits.
fn fix_contact_requests_unique_pubkey(conn: &Connection) -> Result<(), MimirError> {
    // Bail if any UNIQUE index already covers exactly the `pubkey` column.
    let indexes: Vec<(String, i32)> = {
        let mut stmt = match conn.prepare("PRAGMA index_list('contact_requests')") {
            Ok(s) => s,
            Err(_) => return Ok(()), // table doesn't exist yet (fresh DB)
        };
        stmt.query_map([], |row| Ok((row.get::<_, String>(1)?, row.get::<_, i32>(2)?)))
            .map_err(|e| MimirError::Io(format!("index_list: {e}")))?
            .filter_map(|r| r.ok())
            .collect()
    };
    for (idx_name, unique) in &indexes {
        if *unique == 0 { continue; }
        let cols: Vec<String> = {
            let mut info = match conn.prepare(&format!("PRAGMA index_info('{idx_name}')")) {
                Ok(s) => s,
                Err(_) => continue,
            };
            info.query_map([], |row| row.get::<_, String>(2))
                .map(|rows| rows.filter_map(|r| r.ok()).collect())
                .unwrap_or_default()
        };
        if cols.len() == 1 && cols[0] == "pubkey" {
            return Ok(());
        }
    }

    conn.execute_batch("BEGIN TRANSACTION")
        .map_err(|e| MimirError::Io(format!("begin txn: {e}")))?;
    let result: Result<(), MimirError> = (|| {
        conn.execute_batch(
            "CREATE TABLE contact_requests_new (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                pubkey      BLOB    NOT NULL UNIQUE,
                message     TEXT    NOT NULL DEFAULT '',
                nickname    TEXT    NOT NULL DEFAULT '',
                info        TEXT    NOT NULL DEFAULT '',
                avatar      TEXT    NOT NULL DEFAULT '',
                time        INTEGER NOT NULL
            );"
        ).map_err(|e| MimirError::Io(format!("create new contact_requests: {e}")))?;

        // Dedupe: pick the newest row per pubkey. SQLite's `MAX()`+GROUP BY
        // pattern picks columns from the row that owns the max value of the
        // aggregated column when used like this, but to be robust across
        // engine versions we use a windowless self-join on `(pubkey,
        // max_time)`.
        conn.execute_batch(
            "INSERT INTO contact_requests_new (id, pubkey, message, nickname, info, avatar, time)
             SELECT cr.id, cr.pubkey, cr.message, cr.nickname, cr.info, cr.avatar, cr.time
             FROM contact_requests cr
             INNER JOIN (
                 SELECT pubkey, MAX(time) AS max_time, MAX(id) AS max_id
                 FROM contact_requests GROUP BY pubkey
             ) latest
               ON latest.pubkey = cr.pubkey
              AND latest.max_time = cr.time
              AND latest.max_id = cr.id;

             DROP TABLE contact_requests;
             ALTER TABLE contact_requests_new RENAME TO contact_requests;"
        ).map_err(|e| MimirError::Io(format!("rebuild contact_requests: {e}")))?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            conn.execute_batch("COMMIT")
                .map_err(|e| MimirError::Io(format!("commit fix txn: {e}")))?;
            Ok(())
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// Seed `mediators` from the mediators already referenced by group chats, and
/// make sure exactly one row is flagged as the default for new chats.
///
/// Runs on every open rather than behind a fixup_version gate: both statements
/// are idempotent, and running them unconditionally is self-healing — a chat
/// joined on a previously-unknown mediator (via an invite) shows up in the
/// list after the next restart even if nothing registered it explicitly.
fn backfill_mediators(conn: &Connection) -> Result<(), MimirError> {
    conn.execute_batch(
        "INSERT OR IGNORE INTO mediators (pubkey, name, added_at, is_default)
         SELECT DISTINCT mediator_pubkey, '', 0, 0 FROM group_chats
         WHERE LENGTH(mediator_pubkey) = 32;

         UPDATE mediators SET is_default = 1
         WHERE pubkey = (SELECT pubkey FROM mediators ORDER BY added_at, pubkey LIMIT 1)
           AND NOT EXISTS (SELECT 1 FROM mediators WHERE is_default = 1);"
    ).map_err(|e| MimirError::Io(format!("backfill mediators: {e}")))?;
    Ok(())
}

/// Persist the current applied fix-up generation. Backed by a `mimir_meta`
/// `(key TEXT PRIMARY KEY, value TEXT)` table so we can shoot more meta keys
/// in here later without per-key plumbing.
fn set_fixup_version(conn: &Connection, version: i32) -> Result<(), MimirError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS mimir_meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );"
    ).map_err(|e| MimirError::Io(format!("ensure mimir_meta: {e}")))?;
    conn.execute(
        "INSERT INTO mimir_meta (key, value) VALUES ('fixup_version', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        rusqlite::params![version.to_string()],
    ).map_err(|e| MimirError::Io(format!("write fixup_version: {e}")))?;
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
