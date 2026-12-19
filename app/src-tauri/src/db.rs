//! Local SQLite metadata/cache for Nexa TG Drive.
//!
//! The database stores *metadata only*: folder and file listings, transfer
//! history and app settings. File bytes live in Telegram (and, once
//! downloaded, in the local preview cache directory). No Telegram
//! credentials are stored here — see [`crate::secrets`].

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tauri::{AppHandle, Manager};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Folder {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub unread: i64,
    pub file_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveFile {
    pub id: String,
    pub name: String,
    pub size: i64,
    pub mime: String,
    pub kind: String,
    pub date: i64,
    pub folder_id: String,
    pub favorite: bool,
    pub local_path: Option<String>,
    /// Telegram message id inside the folder's chat, if this row came from Telegram.
    #[serde(default)]
    pub remote_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transfer {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub progress: f64,
    pub status: String,
    pub size: i64,
    pub speed_bps: i64,
    #[serde(default)]
    pub source_path: Option<String>,
    #[serde(default)]
    pub file_id: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub theme: String,
    pub language: String,
    pub device_stats_enabled: bool,
    pub device_stats_endpoint: String,
    /// Automatic error reports (v0.1.14): when a login step fails, the
    /// app sends the scrubbed error text to the owner dashboard.
    /// ON by default; the user can switch it off in Settings.
    pub error_reports_enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: "system".to_string(),
            language: "en".to_string(),
            // Device stats are ON by default (owner decision 2026-11-22):
            // the built-in endpoint is pre-filled so every install counts
            // automatically. The user can switch it off in Settings.
            device_stats_enabled: true,
            device_stats_endpoint: crate::device_stats::DEFAULT_ENDPOINT.to_string(),
            // Error reports are ON by default too (owner decision
            // 2026-11-22): a login failure should reach the owner by
            // itself, without anyone having to screenshot it.
            error_reports_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageInfo {
    pub total_files: i64,
    pub total_bytes: i64,
    pub cache_bytes: i64,
}

pub fn db_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("could not resolve app data dir: {e}"))?;
    Ok(dir.join("nexa.db"))
}

/// Ordered schema migrations. Each runs once, in order, inside its own
/// transaction; the version is recorded in `schema_migrations` only after
/// the migration succeeds, so a failed migration retries on the next
/// startup instead of leaving a half-applied schema behind. The
/// statements use IF NOT EXISTS, so applying version 1 to a database
/// created by an older build (before the ledger existed) is a safe
/// no-op. Future schema changes add a new (version, SQL) entry here —
/// never edit an entry that already shipped.
const MIGRATIONS: &[(u32, &str)] = &[
    (
        1,
        "CREATE TABLE IF NOT EXISTS folders (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            kind TEXT NOT NULL,
            unread INTEGER NOT NULL DEFAULT 0,
            file_count INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS files (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            size INTEGER NOT NULL DEFAULT 0,
            mime TEXT NOT NULL DEFAULT 'application/octet-stream',
            kind TEXT NOT NULL DEFAULT 'other',
            date INTEGER NOT NULL DEFAULT 0,
            folder_id TEXT NOT NULL,
            favorite INTEGER NOT NULL DEFAULT 0,
            local_path TEXT,
            remote_id INTEGER
        );
        CREATE TABLE IF NOT EXISTS transfers (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            progress REAL NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'queued',
            size INTEGER NOT NULL DEFAULT 0,
            speed_bps INTEGER NOT NULL DEFAULT 0,
            source_path TEXT,
            file_id TEXT,
            error TEXT
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );",
    ),
    // v1.0 rebuild: file activity (pins, open counts, display-name
    // override), folder visibility + persisted peer reference, transfer
    // scheduling fields, and the daily bandwidth counter.
    (
        2,
        "ALTER TABLE files ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE files ADD COLUMN open_count INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE files ADD COLUMN last_opened INTEGER;
        ALTER TABLE files ADD COLUMN display_name TEXT;
        ALTER TABLE folders ADD COLUMN is_public INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE folders ADD COLUMN username TEXT;
        ALTER TABLE folders ADD COLUMN peer_ref TEXT;
        ALTER TABLE transfers ADD COLUMN bytes_done INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE transfers ADD COLUMN folder_id TEXT;
        ALTER TABLE transfers ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE transfers ADD COLUMN next_attempt_at INTEGER;
        ALTER TABLE transfers ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE transfers ADD COLUMN dest_dir TEXT;
        ALTER TABLE transfers ADD COLUMN collision TEXT;
        ALTER TABLE transfers ADD COLUMN temp_source INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE transfers ADD COLUMN caption TEXT;
        CREATE TABLE IF NOT EXISTS bandwidth_daily (
            day TEXT PRIMARY KEY,
            up_bytes INTEGER NOT NULL DEFAULT 0,
            down_bytes INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_files_folder ON files(folder_id);
        CREATE INDEX IF NOT EXISTS idx_files_size ON files(size);",
    ),
    // v1.0 servers agent: share links (see share.rs). Passwords are
    // stored only as salted SHA-256 hashes.
    (
        3,
        "CREATE TABLE IF NOT EXISTS share_links (
            id TEXT PRIMARY KEY,
            token TEXT NOT NULL UNIQUE,
            file_id TEXT NOT NULL,
            file_name TEXT NOT NULL,
            password_salt TEXT,
            password_hash TEXT,
            created_at INTEGER NOT NULL,
            expires_at INTEGER,
            downloads INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_share_links_file ON share_links(file_id);",
    ),
    // v1.0 folder sync agent: mappings, per-mapping local/remote index,
    // last-synced snapshot, transfers in flight, open conflicts
    // (see folder_sync/store.rs).
    (
        4,
        "CREATE TABLE IF NOT EXISTS sync_mappings (
            id TEXT PRIMARY KEY,
            local_path TEXT NOT NULL,
            folder_id TEXT NOT NULL,
            direction TEXT NOT NULL DEFAULT 'backup',
            delete_remote INTEGER NOT NULL DEFAULT 0,
            delete_local INTEGER NOT NULL DEFAULT 0,
            ignore_patterns TEXT NOT NULL DEFAULT '',
            pause_on_conflict INTEGER NOT NULL DEFAULT 1,
            same_size INTEGER NOT NULL DEFAULT 1,
            skip_unchanged INTEGER NOT NULL DEFAULT 1,
            verify_hash INTEGER NOT NULL DEFAULT 1,
            paused INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL DEFAULT 0,
            last_checked INTEGER,
            last_error TEXT
        );
        CREATE TABLE IF NOT EXISTS sync_local_index (
            mapping_id TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            size INTEGER NOT NULL,
            mtime INTEGER NOT NULL,
            hash TEXT,
            PRIMARY KEY (mapping_id, rel_path)
        );
        CREATE TABLE IF NOT EXISTS sync_remote_index (
            mapping_id TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            remote_id INTEGER NOT NULL,
            size INTEGER NOT NULL,
            date INTEGER NOT NULL,
            name TEXT NOT NULL,
            PRIMARY KEY (mapping_id, rel_path)
        );
        CREATE TABLE IF NOT EXISTS sync_snapshot (
            mapping_id TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            size INTEGER NOT NULL,
            mtime INTEGER NOT NULL,
            hash TEXT,
            remote_id INTEGER NOT NULL,
            remote_size INTEGER NOT NULL,
            synced_at INTEGER NOT NULL,
            PRIMARY KEY (mapping_id, rel_path)
        );
        CREATE TABLE IF NOT EXISTS sync_pending (
            transfer_id TEXT PRIMARY KEY,
            mapping_id TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            kind TEXT NOT NULL,
            local_size INTEGER NOT NULL DEFAULT 0,
            local_mtime INTEGER NOT NULL DEFAULT 0,
            local_hash TEXT,
            replace_remote_id INTEGER,
            remote_id INTEGER,
            staging_dir TEXT,
            created_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS sync_conflicts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mapping_id TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            local_size INTEGER NOT NULL,
            local_mtime INTEGER NOT NULL,
            remote_id INTEGER NOT NULL,
            remote_size INTEGER NOT NULL,
            remote_date INTEGER NOT NULL,
            detected_at INTEGER NOT NULL,
            UNIQUE (mapping_id, rel_path)
        );
        CREATE INDEX IF NOT EXISTS idx_sync_pending_mapping ON sync_pending(mapping_id);
        CREATE INDEX IF NOT EXISTS idx_sync_snapshot_remote ON sync_snapshot(mapping_id, remote_id);",
    ),
    // Encryption (crypto.rs): pending encrypted uploads (keyed by
    // transfer id = the "encrypt" flag) and known protected files.
    (
        5,
        "CREATE TABLE IF NOT EXISTS crypto_transfers (
            transfer_id TEXT PRIMARY KEY,
            orig_name TEXT NOT NULL,
            orig_mime TEXT NOT NULL,
            protect_name INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS crypto_files (
            file_id TEXT PRIMARY KEY,
            orig_name TEXT NOT NULL,
            orig_mime TEXT NOT NULL,
            plain_size INTEGER NOT NULL DEFAULT 0,
            vault_id TEXT,
            enc_local_path TEXT
        );",
    ),
    // v1.0 library agent (library.rs): tags, collections, saved searches,
    // offline packs, recoverable deletion ("Recently removed" — rows in
    // lib_trash are hidden through the lib_files_live view until purged),
    // and the FTS5 trigram search index kept in sync by triggers.
    (
        6,
        "CREATE TABLE IF NOT EXISTS lib_tags (
            file_id TEXT NOT NULL,
            tag TEXT NOT NULL COLLATE NOCASE,
            added_at INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (file_id, tag)
        );
        CREATE INDEX IF NOT EXISTS idx_lib_tags_tag ON lib_tags(tag);
        CREATE TABLE IF NOT EXISTS lib_collections (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            color TEXT NOT NULL DEFAULT '#3b82f6',
            icon TEXT NOT NULL DEFAULT 'folder',
            cover_file_id TEXT,
            created_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS lib_collection_items (
            collection_id TEXT NOT NULL,
            file_id TEXT NOT NULL,
            added_at INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (collection_id, file_id)
        );
        CREATE TABLE IF NOT EXISTS lib_saved_searches (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            query TEXT NOT NULL,
            created_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS lib_offline_packs (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            created_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS lib_offline (
            file_id TEXT PRIMARY KEY,
            pack_id TEXT NOT NULL,
            dir TEXT NOT NULL,
            transfer_id TEXT,
            added_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS lib_trash (
            file_id TEXT PRIMARY KEY,
            removed_at INTEGER NOT NULL,
            purge_at INTEGER NOT NULL
        );
        CREATE VIEW IF NOT EXISTS lib_files_live AS
            SELECT * FROM files WHERE id NOT IN (SELECT file_id FROM lib_trash);
        CREATE VIRTUAL TABLE IF NOT EXISTS lib_fts USING fts5(name, tags, tokenize = 'trigram');
        INSERT INTO lib_fts (rowid, name, tags)
            SELECT rowid, COALESCE(display_name, name), '' FROM files;
        CREATE TRIGGER IF NOT EXISTS lib_fts_ai AFTER INSERT ON files BEGIN
            INSERT INTO lib_fts (rowid, name, tags) VALUES (new.rowid, COALESCE(new.display_name, new.name),
                COALESCE((SELECT group_concat(tag, ' ') FROM lib_tags WHERE file_id = new.id), ''));
        END;
        CREATE TRIGGER IF NOT EXISTS lib_fts_au AFTER UPDATE OF name, display_name, id ON files BEGIN
            DELETE FROM lib_fts WHERE rowid = old.rowid;
            INSERT INTO lib_fts (rowid, name, tags) VALUES (new.rowid, COALESCE(new.display_name, new.name),
                COALESCE((SELECT group_concat(tag, ' ') FROM lib_tags WHERE file_id = new.id), ''));
        END;
        CREATE TRIGGER IF NOT EXISTS lib_fts_ad AFTER DELETE ON files BEGIN
            DELETE FROM lib_fts WHERE rowid = old.rowid;
        END;
        CREATE TRIGGER IF NOT EXISTS lib_rekey AFTER UPDATE OF id ON files WHEN old.id <> new.id BEGIN
            UPDATE OR REPLACE lib_tags SET file_id = new.id WHERE file_id = old.id;
            UPDATE OR REPLACE lib_collection_items SET file_id = new.id WHERE file_id = old.id;
            UPDATE OR REPLACE lib_offline SET file_id = new.id WHERE file_id = old.id;
            UPDATE OR REPLACE lib_trash SET file_id = new.id WHERE file_id = old.id;
            UPDATE lib_collections SET cover_file_id = new.id WHERE cover_file_id = old.id;
        END;
        CREATE TRIGGER IF NOT EXISTS lib_tags_ai AFTER INSERT ON lib_tags BEGIN
            DELETE FROM lib_fts WHERE rowid = (SELECT rowid FROM files WHERE id = new.file_id);
            INSERT INTO lib_fts (rowid, name, tags)
                SELECT rowid, COALESCE(display_name, name),
                    COALESCE((SELECT group_concat(tag, ' ') FROM lib_tags WHERE file_id = files.id), '')
                FROM files WHERE id = new.file_id;
        END;
        CREATE TRIGGER IF NOT EXISTS lib_tags_ad AFTER DELETE ON lib_tags BEGIN
            DELETE FROM lib_fts WHERE rowid = (SELECT rowid FROM files WHERE id = old.file_id);
            INSERT INTO lib_fts (rowid, name, tags)
                SELECT rowid, COALESCE(display_name, name),
                    COALESCE((SELECT group_concat(tag, ' ') FROM lib_tags WHERE file_id = files.id), '')
                FROM files WHERE id = old.file_id;
        END;",
    ),
    // v1.0.2 thumbnails agent (thumbs.rs): what Telegram has as a
    // thumbnail for each file — the tiny inline JPEG embedded in the
    // message (expanded "stripped" size or a cached size, shown blurred
    // instantly) and the type letter of the small size to download.
    // A separate table so a row can be written before its `files` row
    // exists (right after an upload); kept in step with `files` by the
    // rekey / delete triggers.
    (
        7,
        "CREATE TABLE IF NOT EXISTS file_thumbs (
            file_id TEXT PRIMARY KEY,
            inline BLOB,
            inline_kind TEXT,
            remote_type TEXT,
            remote_w INTEGER NOT NULL DEFAULT 0,
            remote_h INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TRIGGER IF NOT EXISTS file_thumbs_rekey AFTER UPDATE OF id ON files WHEN old.id <> new.id BEGIN
            UPDATE OR REPLACE file_thumbs SET file_id = new.id WHERE file_id = old.id;
        END;
        CREATE TRIGGER IF NOT EXISTS file_thumbs_ad AFTER DELETE ON files BEGIN
            DELETE FROM file_thumbs WHERE file_id = old.id;
        END;",
    ),
    // v1.0.6 backend (v106.rs): per-file extras for cards (video/audio
    // duration from Telegram attributes, PDF page count saved by the
    // frontend) in a side table so a folder-refresh upsert never wipes
    // them; and the notifications list behind the top-bar bell.
    (
        8,
        "CREATE TABLE IF NOT EXISTS file_extras (
            file_id TEXT PRIMARY KEY,
            duration INTEGER,
            page_count INTEGER
        );
        CREATE TRIGGER IF NOT EXISTS file_extras_rekey AFTER UPDATE OF id ON files WHEN old.id <> new.id BEGIN
            UPDATE OR REPLACE file_extras SET file_id = new.id WHERE file_id = old.id;
        END;
        CREATE TRIGGER IF NOT EXISTS file_extras_ad AFTER DELETE ON files BEGIN
            DELETE FROM file_extras WHERE file_id = old.id;
        END;
        CREATE TABLE IF NOT EXISTS notices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            title TEXT NOT NULL,
            body TEXT,
            created_at INTEGER NOT NULL,
            read INTEGER NOT NULL DEFAULT 0,
            ref_id TEXT
        );
        CREATE INDEX IF NOT EXISTS notices_unread ON notices (read);",
    ),
    // v1.0.14 DRIVE worker: per-folder colour + icon (folder_look.rs),
    // the Recycle Bin (recycle_bin.rs: files moved to the hidden
    // "Nexa Recycle Bin" channel, kept 30 days), lib_files_live also hides
    // the bin's own files, and indexes for big folders (scale check).
    (
        9,
        "CREATE TABLE IF NOT EXISTS folder_looks (
            folder_id TEXT PRIMARY KEY,
            color TEXT,
            icon TEXT,
            updated_at INTEGER NOT NULL DEFAULT 0,
            remote_synced INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS recycle_bin (
            file_id TEXT PRIMARY KEY,
            orig_folder TEXT,
            orig_title TEXT,
            orig_remote_id INTEGER,
            deleted_at INTEGER NOT NULL,
            manifest_id INTEGER
        );
        CREATE TRIGGER IF NOT EXISTS recycle_bin_ad AFTER DELETE ON files BEGIN
            DELETE FROM recycle_bin WHERE file_id = old.id;
        END;
        DROP VIEW IF EXISTS lib_files_live;
        CREATE VIEW lib_files_live AS
            SELECT * FROM files WHERE id NOT IN (SELECT file_id FROM lib_trash)
                AND folder_id NOT IN (SELECT id FROM folders WHERE kind = 'bin');
        CREATE INDEX IF NOT EXISTS idx_files_folder_date ON files(folder_id, date);
        CREATE INDEX IF NOT EXISTS idx_files_last_opened ON files(last_opened) WHERE last_opened IS NOT NULL;",
    ),
    // v1.0.14 SYNC worker: sub-folder path per file (nexa_paths.rs; from
    // the `📁 a/b` caption line), > 2 GB files stored in parts
    // (split_files.rs: joined-file part list + finished parts of an
    // upload in flight), and Folder Sync files whose local copy was freed
    // after a verified upload (free_space.rs; they stay in Nexa).
    (
        10,
        "CREATE TABLE IF NOT EXISTS file_dirs (
            file_id TEXT PRIMARY KEY,
            dir TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_file_dirs_dir ON file_dirs(dir);
        CREATE TRIGGER IF NOT EXISTS file_dirs_rekey AFTER UPDATE OF id ON files WHEN old.id <> new.id BEGIN
            UPDATE OR REPLACE file_dirs SET file_id = new.id WHERE file_id = old.id;
        END;
        CREATE TRIGGER IF NOT EXISTS file_dirs_ad AFTER DELETE ON files BEGIN
            DELETE FROM file_dirs WHERE file_id = old.id;
        END;
        CREATE TABLE IF NOT EXISTS file_split (
            file_id TEXT PRIMARY KEY,
            group_id TEXT NOT NULL,
            total INTEGER NOT NULL,
            parts TEXT NOT NULL DEFAULT '[]',
            updated_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TRIGGER IF NOT EXISTS file_split_rekey AFTER UPDATE OF id ON files WHEN old.id <> new.id BEGIN
            UPDATE OR REPLACE file_split SET file_id = new.id WHERE file_id = old.id;
        END;
        CREATE TRIGGER IF NOT EXISTS file_split_ad AFTER DELETE ON files BEGIN
            DELETE FROM file_split WHERE file_id = old.id;
        END;
        CREATE TABLE IF NOT EXISTS split_uploads (
            transfer_id TEXT NOT NULL,
            idx INTEGER NOT NULL,
            msg_id INTEGER NOT NULL,
            size INTEGER NOT NULL,
            PRIMARY KEY (transfer_id, idx)
        );
        CREATE TABLE IF NOT EXISTS sync_freed (
            mapping_id TEXT NOT NULL,
            rel_path TEXT NOT NULL,
            remote_id INTEGER NOT NULL,
            size INTEGER NOT NULL,
            mtime INTEGER NOT NULL DEFAULT 0,
            freed_at INTEGER NOT NULL,
            PRIMARY KEY (mapping_id, rel_path)
        );
        CREATE TABLE IF NOT EXISTS upload_receipts (
            transfer_id TEXT PRIMARY KEY,
            file_id TEXT NOT NULL,
            folder_id TEXT NOT NULL,
            msg_id INTEGER NOT NULL,
            sent_bytes INTEGER NOT NULL,
            src_path TEXT NOT NULL,
            src_size INTEGER NOT NULL,
            src_mtime INTEGER NOT NULL,
            at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_upload_receipts_file ON upload_receipts(file_id);
        CREATE TABLE IF NOT EXISTS gallery_freed (
            media_key TEXT PRIMARY KEY,
            at INTEGER NOT NULL
        );
        -- v1.0.14 scale: the transfer list (newest 500) and the
        -- anything-still-running checks stay fast with 250k queued rows.
        CREATE INDEX IF NOT EXISTS idx_transfers_created ON transfers(created_at);
        CREATE INDEX IF NOT EXISTS idx_transfers_status ON transfers(status);
        CREATE TRIGGER IF NOT EXISTS upload_receipts_rekey AFTER UPDATE OF id ON files WHEN old.id <> new.id BEGIN
            UPDATE upload_receipts SET file_id = new.id, folder_id = new.folder_id, msg_id = COALESCE(new.remote_id, msg_id) WHERE file_id = old.id;
        END;",
    ),
    // v1.0.14 SECURITY worker: password-locked folders (folder_lock.rs) —
    // the lock record per folder (only wrapped keys, never the key), the
    // resumable re-encrypt / decrypt-back jobs, and which key an
    // encrypted upload uses (NULL = the vault, "folder:<id>" = folder).
    (
        11,
        "CREATE TABLE IF NOT EXISTS folder_locks (
            folder_id TEXT PRIMARY KEY,
            lock_id TEXT NOT NULL,
            record TEXT NOT NULL,
            remote_msg_id INTEGER,
            status TEXT NOT NULL DEFAULT 'locked',
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS folder_lock_jobs (
            id TEXT PRIMARY KEY,
            folder_id TEXT NOT NULL,
            direction TEXT NOT NULL,
            file_id TEXT NOT NULL,
            src_msg_id INTEGER NOT NULL,
            orig_name TEXT NOT NULL,
            stage TEXT NOT NULL DEFAULT 'pending',
            work_path TEXT,
            sealed_path TEXT,
            sealed_size INTEGER,
            upload_transfer_id TEXT,
            new_name TEXT,
            new_msg_id INTEGER,
            attempts INTEGER NOT NULL DEFAULT 0,
            error TEXT,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_folder_lock_jobs_folder ON folder_lock_jobs(folder_id, stage);
        ALTER TABLE crypto_transfers ADD COLUMN key_ref TEXT;",
    ),
    // v1.0.15 (CRYPTO, item 16): wrong-password lockout for locked
    // folders — persisted, so it survives an app restart.
    (
        12,
        "CREATE TABLE IF NOT EXISTS folder_lock_attempts (
            folder_id TEXT PRIMARY KEY,
            fails INTEGER NOT NULL DEFAULT 0,
            locked_until INTEGER NOT NULL DEFAULT 0
        );",
    ),
];

fn apply_migrations(conn: &mut Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL
        );",
    )
    .map_err(|e| format!("could not create migration ledger: {e}"))?;
    let applied: Vec<u32> = {
        let mut stmt = conn
            .prepare("SELECT version FROM schema_migrations")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| row.get::<_, u32>(0))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    for (version, sql) in MIGRATIONS {
        if applied.contains(version) {
            continue;
        }
        let tx = conn
            .transaction()
            .map_err(|e| format!("could not start migration {version}: {e}"))?;
        tx.execute_batch(sql)
            .map_err(|e| format!("migration {version} failed: {e}"))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![version, now],
        )
        .map_err(|e| format!("could not record migration {version}: {e}"))?;
        tx.commit()
            .map_err(|e| format!("could not commit migration {version}: {e}"))?;
    }
    Ok(())
}

pub fn open_db(app: &AppHandle) -> Result<Connection, String> {
    open_db_at(&db_path(app)?)
}

/// Open (creating + migrating + seeding if needed) the database at an
/// explicit path — one per Telegram account since v3.0.0 (the active
/// account's is `<app_data>/nexa.db`, a parked/pending account's is
/// `accounts/<id>/nexa.db`; see accounts.rs).
pub fn open_db_at(path: &std::path::Path) -> Result<Connection, String> {
    let path = path.to_path_buf();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("could not create app data dir: {e}"))?;
    }
    let mut conn = Connection::open(&path).map_err(|e| format!("could not open database: {e}"))?;
    apply_migrations(&mut conn)?;

    // Seed the built-in folders.
    for (id, title, kind) in [
        ("saved", "Saved Messages", "saved"),
        ("recent", "Recent", "recent"),
        ("favorites", "Favorites", "favorites"),
    ] {
        conn.execute(
            "INSERT OR IGNORE INTO folders (id, title, kind, unread, file_count) VALUES (?1, ?2, ?3, 0, 0)",
            params![id, title, kind],
        )
        .map_err(|e| format!("could not seed folders: {e}"))?;
    }
    Ok(conn)
}

pub fn list_folders(conn: &Connection) -> Result<Vec<Folder>, String> {
    let mut stmt = conn
        .prepare("SELECT id, title, kind, unread, file_count FROM folders ORDER BY CASE id WHEN 'saved' THEN 0 WHEN 'recent' THEN 1 WHEN 'favorites' THEN 2 ELSE 3 END, title")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok(Folder {
                id: row.get(0)?,
                title: row.get(1)?,
                kind: row.get(2)?,
                unread: row.get(3)?,
                file_count: row.get(4)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub fn upsert_folder(conn: &Connection, folder: &Folder) -> Result<(), String> {
    conn.execute(
        "INSERT INTO folders (id, title, kind, unread, file_count) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(id) DO UPDATE SET title = excluded.title, kind = excluded.kind, unread = excluded.unread, file_count = excluded.file_count",
        params![folder.id, folder.title, folder.kind, folder.unread, folder.file_count],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn file_from_row(row: &rusqlite::Row) -> rusqlite::Result<DriveFile> {
    Ok(DriveFile {
        id: row.get(0)?,
        name: row.get(1)?,
        size: row.get(2)?,
        mime: row.get(3)?,
        kind: row.get(4)?,
        date: row.get(5)?,
        folder_id: row.get(6)?,
        favorite: row.get::<_, i64>(7)? != 0,
        local_path: row.get(8)?,
        remote_id: row.get(9)?,
    })
}

pub fn list_files(conn: &Connection, folder_id: &str) -> Result<Vec<DriveFile>, String> {
    let (sql, param): (&str, String) = match folder_id {
        "recent" => (
            "SELECT id, COALESCE(display_name, name), size, mime, kind, date, folder_id, favorite, local_path, remote_id FROM files ORDER BY date DESC LIMIT 200",
            String::new(),
        ),
        "favorites" => (
            "SELECT id, COALESCE(display_name, name), size, mime, kind, date, folder_id, favorite, local_path, remote_id FROM files WHERE favorite = 1 ORDER BY date DESC LIMIT 200",
            String::new(),
        ),
        _ => (
            "SELECT id, COALESCE(display_name, name), size, mime, kind, date, folder_id, favorite, local_path, remote_id FROM files WHERE folder_id = ?1 ORDER BY date DESC LIMIT 500",
            folder_id.to_string(),
        ),
    };
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = if folder_id == "recent" || folder_id == "favorites" {
        stmt.query_map([], file_from_row)
    } else {
        stmt.query_map(params![param], file_from_row)
    }
    .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub fn get_file(conn: &Connection, file_id: &str) -> Result<Option<DriveFile>, String> {
    let mut stmt = conn
        .prepare("SELECT id, COALESCE(display_name, name), size, mime, kind, date, folder_id, favorite, local_path, remote_id FROM files WHERE id = ?1")
        .map_err(|e| e.to_string())?;
    let mut rows = stmt
        .query_map(params![file_id], file_from_row)
        .map_err(|e| e.to_string())?;
    match rows.next() {
        Some(row) => row.map(Some).map_err(|e| e.to_string()),
        None => Ok(None),
    }
}

pub fn upsert_file(conn: &Connection, file: &DriveFile) -> Result<(), String> {
    // v1.0.15 (CRYPTO, item 5): a refresh reads the sealed Telegram
    // message (`nx-….nxenc`, application/octet-stream, kind "other") and
    // must not clobber the original kind/mime that crypto::record_file
    // stored after the upload/download — otherwise every locked-folder
    // file previews as "not supported" even when unlocked. Once a
    // crypto_files row exists, the stored kind/mime win.
    conn.execute(
        "INSERT INTO files (id, name, size, mime, kind, date, folder_id, favorite, local_path, remote_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, size = excluded.size,
             mime = CASE WHEN lower(excluded.name) LIKE '%.nxenc'
                              AND EXISTS (SELECT 1 FROM crypto_files WHERE file_id = excluded.id)
                         THEN files.mime ELSE excluded.mime END,
             kind = CASE WHEN lower(excluded.name) LIKE '%.nxenc'
                              AND EXISTS (SELECT 1 FROM crypto_files WHERE file_id = excluded.id)
                         THEN files.kind ELSE excluded.kind END,
             date = excluded.date, folder_id = excluded.folder_id,
             favorite = excluded.favorite, local_path = COALESCE(excluded.local_path, files.local_path),
             remote_id = excluded.remote_id",
        params![
            file.id,
            file.name,
            file.size,
            file.mime,
            file.kind,
            file.date,
            file.folder_id,
            file.favorite as i64,
            file.local_path,
            file.remote_id
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn delete_file_row(conn: &Connection, file_id: &str) -> Result<(), String> {
    conn.execute("DELETE FROM files WHERE id = ?1", params![file_id])
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Rename = display-name override (v1.0). Telegram cannot rename a sent
/// document, so the Telegram file name stays in `name` (a refresh keeps
/// writing it) and the user's chosen name lives in `display_name`, which
/// every read prefers.
pub fn rename_file_row(conn: &Connection, file_id: &str, new_name: &str) -> Result<(), String> {
    conn.execute(
        "UPDATE files SET display_name = ?1 WHERE id = ?2",
        params![new_name, file_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Rename a queued transfer row (shown in Transfers / the upload toast).
pub fn set_transfer_name(conn: &Connection, id: &str, name: &str) -> Result<(), String> {
    conn.execute("UPDATE transfers SET name = ?1 WHERE id = ?2", params![name, id])
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// v1.0.15 (LIBRARY, items 12e + 17): same-name rule for uploads into one
/// place (a folder + sub-folder dir). Returns (name to upload as, exact
/// duplicate?). The name compare is case-insensitive, like the duplicates
/// view. An exact duplicate = same name AND same size — the upload is
/// skipped instead (12e). Otherwise the new file gets "name (2).ext",
/// "name (3).ext", … so two files in one place never share a name (17).
/// No stored hash exists for files, so size is the cheap content signal;
/// a same-name file of a different size counts as a new revision, not a
/// duplicate.
pub fn resolve_upload_name(
    conn: &Connection,
    folder_id: &str,
    dir: &str,
    name: &str,
    size: i64,
) -> Result<(String, bool), String> {
    let mut stmt = conn
        .prepare(
            "SELECT COALESCE(display_name, name), size FROM files f \
             LEFT JOIN file_dirs d ON d.file_id = f.id \
             WHERE f.folder_id = ?1 AND COALESCE(d.dir, '') = ?2",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![folder_id, dir], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(|e| e.to_string())?;
    let mut taken: Vec<(String, i64)> = Vec::new();
    for row in rows {
        taken.push(row.map_err(|e| e.to_string())?);
    }
    let lower = name.to_lowercase();
    if taken.iter().any(|(n, s)| n.to_lowercase() == lower && *s == size) {
        return Ok((name.to_string(), true));
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    let mut candidate = name.to_string();
    let mut n = 2;
    while taken.iter().any(|(t, _)| t.to_lowercase() == candidate.to_lowercase()) {
        candidate = format!("{stem} ({n}){ext}");
        n += 1;
    }
    Ok((candidate, false))
}

pub fn move_file_row(conn: &Connection, file_id: &str, folder_id: &str) -> Result<(), String> {
    conn.execute(
        "UPDATE files SET folder_id = ?1 WHERE id = ?2",
        params![folder_id, file_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn toggle_favorite_row(conn: &Connection, file_id: &str) -> Result<bool, String> {
    let current: i64 = conn
        .query_row(
            "SELECT favorite FROM files WHERE id = ?1",
            params![file_id],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    let next = if current == 0 { 1 } else { 0 };
    conn.execute(
        "UPDATE files SET favorite = ?1 WHERE id = ?2",
        params![next, file_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(next == 1)
}

pub fn get_setting(conn: &Connection, key: &str) -> Result<Option<String>, String> {
    let mut stmt = conn
        .prepare("SELECT value FROM settings WHERE key = ?1")
        .map_err(|e| e.to_string())?;
    let mut rows = stmt
        .query_map(params![key], |row| row.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    match rows.next() {
        Some(row) => row.map(Some).map_err(|e| e.to_string()),
        None => Ok(None),
    }
}

pub fn set_setting(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn get_settings(conn: &Connection) -> Result<Settings, String> {
    let mut settings = Settings::default();
    if let Some(v) = get_setting(conn, "theme")? {
        settings.theme = v;
    }
    if let Some(v) = get_setting(conn, "language")? {
        // Bengali was removed in v0.1.18: only "en" is accepted now, so an
        // older install that stored "bn" falls back to English.
        if v == "en" {
            settings.language = v;
        }
    }
    if let Some(v) = get_setting(conn, "device_stats_enabled")? {
        settings.device_stats_enabled = v == "1" || v == "true";
    }
    if let Some(v) = get_setting(conn, "device_stats_endpoint")? {
        settings.device_stats_endpoint = v;
    }
    // Migration for installs from before error reports: no stored key
    // means the Default (ON) stands, so older installs report errors
    // without the user having to turn anything on.
    if let Some(v) = get_setting(conn, "error_reports_enabled")? {
        settings.error_reports_enabled = v == "1" || v == "true";
    }
    // Migration for installs from before the built-in endpoint: an empty
    // endpoint means the ping was never configured, so fill in the default
    // and switch it on. A user who later switches it off in Settings has a
    // non-empty endpoint stored, so this never re-triggers for them.
    if settings.device_stats_endpoint.trim().is_empty() {
        settings.device_stats_endpoint = crate::device_stats::DEFAULT_ENDPOINT.to_string();
        settings.device_stats_enabled = true;
    }
    Ok(settings)
}

pub fn save_settings(conn: &Connection, settings: &Settings) -> Result<(), String> {
    set_setting(conn, "theme", &settings.theme)?;
    set_setting(conn, "language", &settings.language)?;
    set_setting(
        conn,
        "device_stats_enabled",
        if settings.device_stats_enabled {
            "1"
        } else {
            "0"
        },
    )?;
    set_setting(
        conn,
        "device_stats_endpoint",
        &settings.device_stats_endpoint,
    )?;
    set_setting(
        conn,
        "error_reports_enabled",
        if settings.error_reports_enabled {
            "1"
        } else {
            "0"
        },
    )?;
    Ok(())
}

pub fn storage_info(conn: &Connection) -> Result<StorageInfo, String> {
    let (total_files, total_bytes): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM files",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|e| e.to_string())?;
    let cache_bytes: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(size), 0) FROM files WHERE local_path IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    Ok(StorageInfo {
        total_files,
        total_bytes,
        cache_bytes,
    })
}

pub fn list_transfers(conn: &Connection) -> Result<Vec<Transfer>, String> {
    let mut stmt = conn
        .prepare("SELECT id, name, kind, progress, status, size, speed_bps, source_path, file_id, error FROM transfers ORDER BY rowid DESC LIMIT 100")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok(Transfer {
                id: row.get(0)?,
                name: row.get(1)?,
                kind: row.get(2)?,
                progress: row.get(3)?,
                status: row.get(4)?,
                size: row.get(5)?,
                speed_bps: row.get(6)?,
                source_path: row.get(7)?,
                file_id: row.get(8)?,
                error: row.get(9)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub fn get_transfer(conn: &Connection, id: &str) -> Result<Option<Transfer>, String> {
    let mut stmt = conn
        .prepare("SELECT id, name, kind, progress, status, size, speed_bps, source_path, file_id, error FROM transfers WHERE id = ?1")
        .map_err(|e| e.to_string())?;
    let mut rows = stmt
        .query_map(params![id], |row| {
            Ok(Transfer {
                id: row.get(0)?,
                name: row.get(1)?,
                kind: row.get(2)?,
                progress: row.get(3)?,
                status: row.get(4)?,
                size: row.get(5)?,
                speed_bps: row.get(6)?,
                source_path: row.get(7)?,
                file_id: row.get(8)?,
                error: row.get(9)?,
            })
        })
        .map_err(|e| e.to_string())?;
    match rows.next() {
        Some(row) => row.map(Some).map_err(|e| e.to_string()),
        None => Ok(None),
    }
}

/// Newest transfer row for one file, any status (v0.1.22): starting a
/// download reuses the in-flight row instead of opening a second one.
pub fn get_latest_transfer_for_file(
    conn: &Connection,
    file_id: &str,
) -> Result<Option<Transfer>, String> {
    let mut stmt = conn
        .prepare("SELECT id, name, kind, progress, status, size, speed_bps, source_path, file_id, error FROM transfers WHERE file_id = ?1 ORDER BY rowid DESC LIMIT 1")
        .map_err(|e| e.to_string())?;
    let mut rows = stmt
        .query_map(params![file_id], |row| {
            Ok(Transfer {
                id: row.get(0)?,
                name: row.get(1)?,
                kind: row.get(2)?,
                progress: row.get(3)?,
                status: row.get(4)?,
                size: row.get(5)?,
                speed_bps: row.get(6)?,
                source_path: row.get(7)?,
                file_id: row.get(8)?,
                error: row.get(9)?,
            })
        })
        .map_err(|e| e.to_string())?;
    match rows.next() {
        Some(row) => row.map(Some).map_err(|e| e.to_string()),
        None => Ok(None),
    }
}

pub fn upsert_transfer(conn: &Connection, t: &Transfer) -> Result<(), String> {
    conn.execute(
        "INSERT INTO transfers (id, name, kind, progress, status, size, speed_bps, source_path, file_id, error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, kind = excluded.kind, progress = excluded.progress,
             status = excluded.status, size = excluded.size, speed_bps = excluded.speed_bps,
             source_path = excluded.source_path, file_id = excluded.file_id, error = excluded.error",
        params![
            t.id,
            t.name,
            t.kind,
            t.progress,
            t.status,
            t.size,
            t.speed_bps,
            t.source_path,
            t.file_id,
            t.error
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn update_transfer_progress(
    conn: &Connection,
    id: &str,
    progress: f64,
    speed_bps: i64,
) -> Result<(), String> {
    conn.execute(
        "UPDATE transfers SET progress = ?1, speed_bps = ?2,
             bytes_done = CAST(?1 * size / 100.0 AS INTEGER) WHERE id = ?3",
        params![progress, speed_bps, id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn set_transfer_status(
    conn: &Connection,
    id: &str,
    status: &str,
    error: Option<&str>,
) -> Result<(), String> {
    conn.execute(
        "UPDATE transfers SET status = ?1, error = ?2 WHERE id = ?3",
        params![status, error, id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Startup recovery for the durable transfer queue (v0.1.20): a transfer
/// left "active" or "queued" when the app closed (crash, force-quit, power
/// loss) has no running task anymore, so it becomes "paused" — resumable
/// from the TransferQueue with one click, keeping the bytes already
/// downloaded in the .part file (see download_file_chunks). Returns how
/// many rows were recovered.
pub fn reconcile_transfers_on_startup(conn: &Connection) -> Result<usize, String> {
    let changed = conn
        .execute(
            "UPDATE transfers SET status = 'paused', next_attempt_at = NULL, speed_bps = 0, error = 'Interrupted — resume to continue.' WHERE status IN ('active', 'queued', 'waiting_network', 'waiting_flood')",
            [],
        )
        .map_err(|e| e.to_string())?;
    Ok(changed)
}

// ---------------------------------------------------------------- v1.0

/// File row with the v1 activity fields (frontend `DriveFileV1`).
#[derive(Debug, Clone, Serialize)]
pub struct DriveFileV1 {
    #[serde(flatten)]
    pub base: DriveFile,
    pub pinned: bool,
    pub open_count: i64,
    pub last_opened: Option<i64>,
}

/// Folder row with visibility (frontend `FolderV1`).
#[derive(Debug, Clone, Serialize)]
pub struct FolderV1 {
    #[serde(flatten)]
    pub base: Folder,
    pub is_public: bool,
    pub username: Option<String>,
}

/// Transfer row with scheduling fields (frontend `TransferV1`).
#[derive(Debug, Clone, Serialize)]
pub struct TransferV1 {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub progress: f64,
    pub status: String,
    pub size: i64,
    pub speed_bps: i64,
    pub error: Option<String>,
    pub bytes_done: i64,
    pub folder_id: Option<String>,
    pub attempts: i64,
    pub next_attempt_at: Option<i64>,
    pub created_at: i64,
}

/// Extra per-transfer settings the scheduler needs (not sent to the UI).
#[derive(Debug, Clone, Default)]
pub struct TransferExtra {
    pub folder_id: Option<String>,
    pub dest_dir: Option<String>,
    pub collision: Option<String>,
    pub temp_source: bool,
    pub caption: Option<String>,
    pub attempts: i64,
}

const FILE_V1_COLS: &str = "id, COALESCE(display_name, name), size, mime, kind, date, folder_id, favorite, local_path, remote_id, pinned, open_count, last_opened";

fn file_v1_from_row(row: &rusqlite::Row) -> rusqlite::Result<DriveFileV1> {
    Ok(DriveFileV1 {
        base: file_from_row(row)?,
        pinned: row.get::<_, i64>(10)? != 0,
        open_count: row.get(11)?,
        last_opened: row.get(12)?,
    })
}

fn query_files_v1(
    conn: &Connection,
    where_order: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Vec<DriveFileV1>, String> {
    // lib_files_live = files minus "Recently removed" (library.rs, migration 6).
    let sql = format!("SELECT {FILE_V1_COLS} FROM lib_files_live {where_order}");
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(args, file_v1_from_row)
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub fn list_files_v1(conn: &Connection, folder_id: &str) -> Result<Vec<DriveFileV1>, String> {
    query_files_v1(
        conn,
        "WHERE folder_id = ?1 ORDER BY date DESC LIMIT 5000",
        &[&folder_id],
    )
}

pub fn get_file_v1(conn: &Connection, file_id: &str) -> Result<Option<DriveFileV1>, String> {
    Ok(query_files_v1(conn, "WHERE id = ?1", &[&file_id])?
        .into_iter()
        .next())
}

/// Smart views + storage insights over the cached inventory.
pub fn list_smart_view(
    conn: &Connection,
    view: &str,
    now: i64,
) -> Result<Vec<DriveFileV1>, String> {
    const LARGE: i64 = 100 * 1024 * 1024;
    const OLD_SECS: i64 = 180 * 24 * 3600;
    match view {
        "recents" => query_files_v1(
            conn,
            "WHERE last_opened IS NOT NULL ORDER BY last_opened DESC LIMIT 200",
            &[],
        ),
        "favorites" => query_files_v1(conn, "WHERE favorite = 1 ORDER BY date DESC LIMIT 1000", &[]),
        // v1.0.15 (LIBRARY, item 15): smart folders by type. "documents"
        // mirrors the Drive storage overview buckets (pdf / office docs /
        // text / archives), not just the .doc extension.
        // v3.1.2: also match by file-name extension (same lists as
        // telegram::kind_from_name_or_mime and the frontend's typeOfDoc
        // fallback). Files sent as plain documents often carry
        // application/octet-stream, and rows indexed before the kind
        // fallback existed keep kind = 'other' — kind/mime alone missed
        // them, so Photos/Videos/Documents showed only a few (or none).
        "photos" => query_files_v1(
            conn,
            "WHERE kind = 'image' OR mime LIKE 'image/%' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.jpg' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.jpeg' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.png' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.gif' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.webp' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.heic' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.heif' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.bmp' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.tiff' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.tif' \
             ORDER BY date DESC LIMIT 5000",
            &[],
        ),
        "videos" => query_files_v1(
            conn,
            "WHERE kind = 'video' OR mime LIKE 'video/%' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.mp4' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.m4v' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.mov' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.mkv' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.webm' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.avi' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.flv' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.wmv' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.3gp' \
             ORDER BY date DESC LIMIT 5000",
            &[],
        ),
        "documents" => query_files_v1(
            conn,
            "WHERE kind IN ('pdf', 'document', 'archive', 'text', 'spreadsheet', 'presentation') \
             OR mime LIKE 'text/%' OR mime = 'application/pdf' \
             OR mime LIKE 'application/vnd.openxmlformats%' OR mime LIKE 'application/vnd.ms-%' \
             OR mime LIKE 'application/msword%' OR mime LIKE 'application/vnd.oasis%' \
             OR mime IN ('application/zip', 'application/x-rar-compressed', 'application/vnd.rar', \
             'application/x-7z-compressed', 'application/gzip', 'application/x-tar', \
             'application/json', 'application/rtf', 'application/epub+zip') \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.pdf' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.doc' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.docx' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.odt' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.rtf' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.txt' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.md' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.xls' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.xlsx' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.csv' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.ods' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.ppt' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.pptx' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.odp' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.key' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.epub' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.zip' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.rar' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.7z' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.tar' \
             OR LOWER(COALESCE(display_name, name)) LIKE '%.gz' \
             ORDER BY date DESC LIMIT 5000",
            &[],
        ),
        "pinned" => query_files_v1(conn, "WHERE pinned = 1 ORDER BY date DESC LIMIT 1000", &[]),
        "offline" => query_files_v1(
            conn,
            "WHERE local_path IS NOT NULL ORDER BY date DESC LIMIT 1000",
            &[],
        ),
        "large" => query_files_v1(conn, "WHERE size > ?1 ORDER BY size DESC LIMIT 1000", &[&LARGE]),
        "old" => {
            let cutoff = now - OLD_SECS;
            query_files_v1(
                conn,
                "WHERE date > 0 AND date < ?1 ORDER BY date ASC LIMIT 1000",
                &[&cutoff],
            )
        }
        // Duplicates: same size and same (case-insensitive) name, or the
        // same non-trivial size alone (a renamed copy). Grouped together
        // so the UI can show copies side by side.
        "duplicates" => query_files_v1(
            conn,
            "WHERE size > 0 AND (
                (size, LOWER(COALESCE(display_name, name))) IN (
                    SELECT size, LOWER(COALESCE(display_name, name)) FROM lib_files_live WHERE size > 0
                    GROUP BY size, LOWER(COALESCE(display_name, name)) HAVING COUNT(*) > 1)
                OR (size >= 1048576 AND size IN (
                    SELECT size FROM lib_files_live WHERE size >= 1048576 GROUP BY size HAVING COUNT(*) > 1))
            )
            ORDER BY size DESC, LOWER(COALESCE(display_name, name)) LIMIT 2000",
            &[],
        ),
        other => Err(format!("Unknown smart view: {other}")),
    }
}

/// Escape LIKE wildcards in user text (ESCAPE '\').
fn like_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '%' || c == '_' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Local search: every whitespace-separated word must appear in the
/// (display) name, case-insensitive. Optional folder scope.
pub fn search_local(
    conn: &Connection,
    query: &str,
    folder_id: Option<&str>,
) -> Result<Vec<DriveFileV1>, String> {
    let words: Vec<String> = query
        .split_whitespace()
        .take(8)
        .map(|w| format!("%{}%", like_escape(&w.to_lowercase())))
        .collect();
    if words.is_empty() {
        return Ok(Vec::new());
    }
    let mut clauses: Vec<String> = Vec::new();
    let mut args: Vec<&dyn rusqlite::ToSql> = Vec::new();
    for (i, w) in words.iter().enumerate() {
        clauses.push(format!(
            "LOWER(COALESCE(display_name, name)) LIKE ?{} ESCAPE '\\'",
            i + 1
        ));
        args.push(w);
    }
    let folder_owned;
    if let Some(f) = folder_id {
        folder_owned = f.to_string();
        clauses.push(format!("folder_id = ?{}", words.len() + 1));
        args.push(&folder_owned);
    }
    let where_order = format!(
        "WHERE {} ORDER BY date DESC LIMIT 500",
        clauses.join(" AND ")
    );
    query_files_v1(conn, &where_order, &args)
}

pub fn record_file_open(conn: &Connection, file_id: &str, now: i64) -> Result<(), String> {
    let n = conn
        .execute(
            "UPDATE files SET open_count = open_count + 1, last_opened = ?1 WHERE id = ?2",
            params![now, file_id],
        )
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("File not found in the local index.".to_string());
    }
    Ok(())
}

pub fn toggle_pin_row(conn: &Connection, file_id: &str) -> Result<bool, String> {
    let current: i64 = conn
        .query_row(
            "SELECT pinned FROM files WHERE id = ?1",
            params![file_id],
            |row| row.get(0),
        )
        .map_err(|_| "File not found in the local index.".to_string())?;
    let next = if current == 0 { 1 } else { 0 };
    conn.execute(
        "UPDATE files SET pinned = ?1 WHERE id = ?2",
        params![next, file_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(next == 1)
}

pub fn set_file_local_path(conn: &Connection, file_id: &str, path: &str) -> Result<(), String> {
    conn.execute(
        "UPDATE files SET local_path = ?1 WHERE id = ?2",
        params![path, file_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// A file moved to another chat gets a new Telegram message id, so its
/// row id changes too; activity columns (pins, opens, display name) move
/// with it.
pub fn rekey_file_row(
    conn: &Connection,
    old_id: &str,
    new_id: &str,
    folder_id: &str,
    remote_id: Option<i64>,
) -> Result<(), String> {
    if old_id != new_id {
        // A refresh may already have created the target row.
        conn.execute("DELETE FROM files WHERE id = ?1", params![new_id])
            .map_err(|e| e.to_string())?;
    }
    conn.execute(
        "UPDATE files SET id = ?1, folder_id = ?2, remote_id = ?3 WHERE id = ?4",
        params![new_id, folder_id, remote_id, old_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn list_folders_v1(conn: &Connection) -> Result<Vec<FolderV1>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT f.id, f.title, f.kind, f.unread,
                    (SELECT COUNT(*) FROM files WHERE files.folder_id = f.id),
                    f.is_public, f.username
             FROM folders f
             WHERE f.kind IN ('saved', 'channel')
             ORDER BY CASE f.id WHEN 'saved' THEN 0 ELSE 1 END, f.title COLLATE NOCASE",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok(FolderV1 {
                base: Folder {
                    id: row.get(0)?,
                    title: row.get(1)?,
                    kind: row.get(2)?,
                    unread: row.get(3)?,
                    file_count: row.get(4)?,
                },
                is_public: row.get::<_, i64>(5)? != 0,
                username: row.get(6)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub fn get_folder_v1(conn: &Connection, folder_id: &str) -> Result<Option<FolderV1>, String> {
    Ok(list_folders_v1(conn)?
        .into_iter()
        .find(|f| f.base.id == folder_id))
}

/// Folder metadata learned from Telegram: username (public link) and the
/// serialized peer reference so calls work right after a restart.
pub fn set_folder_meta(
    conn: &Connection,
    folder_id: &str,
    username: Option<&str>,
    peer_ref_json: Option<&str>,
) -> Result<(), String> {
    conn.execute(
        "UPDATE folders SET username = ?1, is_public = ?2, peer_ref = COALESCE(?3, peer_ref) WHERE id = ?4",
        params![username, username.is_some() as i64, peer_ref_json, folder_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn get_folder_peer_ref(conn: &Connection, folder_id: &str) -> Result<Option<String>, String> {
    conn.query_row(
        "SELECT peer_ref FROM folders WHERE id = ?1",
        params![folder_id],
        |row| row.get::<_, Option<String>>(0),
    )
    .or_else(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => Ok(None),
        e => Err(e.to_string()),
    })
}

pub fn rename_folder_row(conn: &Connection, folder_id: &str, title: &str) -> Result<(), String> {
    conn.execute(
        "UPDATE folders SET title = ?1 WHERE id = ?2",
        params![title, folder_id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn delete_folder_rows(conn: &Connection, folder_id: &str) -> Result<(), String> {
    // A secret folder deleted on another device is pruned here: its
    // lock record, jobs and attempts go with it, so no stale lock
    // keeps reporting (or hiding) a folder that no longer exists.
    // (Tables are created by migrations; ignore a missing one on a
    // database that predates them.)
    let _ = conn.execute(
        "DELETE FROM crypto_files WHERE file_id IN (SELECT id FROM files WHERE folder_id = ?1)",
        params![folder_id],
    );
    let _ = conn.execute("DELETE FROM folder_lock_jobs WHERE folder_id = ?1", params![folder_id]);
    let _ = conn.execute("DELETE FROM folder_lock_attempts WHERE folder_id = ?1", params![folder_id]);
    let _ = conn.execute("DELETE FROM folder_locks WHERE folder_id = ?1", params![folder_id]);
    let _ = conn.execute("DELETE FROM folder_looks WHERE folder_id = ?1", params![folder_id]);
    conn.execute("DELETE FROM files WHERE folder_id = ?1", params![folder_id])
        .map_err(|e| e.to_string())?;
    conn.execute("DELETE FROM folders WHERE id = ?1", params![folder_id])
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Drop folder rows for chats that are no longer folders (left, deleted,
/// or not a drive folder). Built-in rows are kept. Their file rows go too.
pub fn prune_folders(conn: &Connection, keep: &[String]) -> Result<(), String> {
    let existing: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT id FROM folders WHERE kind NOT IN ('saved', 'recent', 'favorites')")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    for id in existing {
        if !keep.contains(&id) {
            delete_folder_rows(conn, &id)?;
        }
    }
    Ok(())
}

/// Drop cached rows of one folder whose Telegram message no longer
/// exists. `floor`: only rows with remote_id >= floor are considered
/// (the part of the chat the scan covered); None = the whole folder.
pub fn prune_folder_files(
    conn: &Connection,
    folder_id: &str,
    keep_remote_ids: &[i64],
    floor: Option<i64>,
) -> Result<usize, String> {
    let existing: Vec<(String, i64)> = {
        let mut stmt = conn
            .prepare("SELECT id, remote_id FROM files WHERE folder_id = ?1 AND remote_id IS NOT NULL")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![folder_id], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };
    let keep: std::collections::HashSet<i64> = keep_remote_ids.iter().copied().collect();
    let mut removed = 0;
    if floor.is_none() {
        // Placeholder rows from older builds' uploads (no message id);
        // the scan has the real rows for those files.
        removed += conn
            .execute(
                "DELETE FROM files WHERE folder_id = ?1 AND remote_id IS NULL AND id LIKE 'upload-%'",
                params![folder_id],
            )
            .map_err(|e| e.to_string())?;
    }
    for (id, remote_id) in existing {
        if floor.is_some_and(|f| remote_id < f) {
            continue;
        }
        if !keep.contains(&remote_id) {
            delete_file_row(conn, &id)?;
            removed += 1;
        }
    }
    Ok(removed)
}

const TRANSFER_V1_COLS: &str = "id, name, kind, progress, status, size, speed_bps, error,
    CASE WHEN bytes_done > 0 THEN bytes_done ELSE CAST(progress * size / 100.0 AS INTEGER) END,
    folder_id, attempts, next_attempt_at, created_at";

pub fn list_transfers_v1(conn: &Connection) -> Result<Vec<TransferV1>, String> {
    let sql = format!("SELECT {TRANSFER_V1_COLS} FROM transfers ORDER BY created_at DESC, rowid DESC LIMIT 500");
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok(TransferV1 {
                id: row.get(0)?,
                name: row.get(1)?,
                kind: row.get(2)?,
                progress: row.get(3)?,
                status: row.get(4)?,
                size: row.get(5)?,
                speed_bps: row.get(6)?,
                error: row.get(7)?,
                bytes_done: row.get(8)?,
                folder_id: row.get(9)?,
                attempts: row.get(10)?,
                next_attempt_at: row.get(11)?,
                created_at: row.get(12)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

/// Insert a new transfer row with its v1 extras in one go.
pub fn insert_transfer_v1(
    conn: &Connection,
    t: &Transfer,
    extra: &TransferExtra,
    now: i64,
) -> Result<(), String> {
    upsert_transfer(conn, t)?;
    conn.execute(
        "UPDATE transfers SET folder_id = ?1, dest_dir = ?2, collision = ?3, temp_source = ?4,
             caption = ?5, created_at = ?6, attempts = 0, next_attempt_at = NULL WHERE id = ?7",
        params![
            extra.folder_id,
            extra.dest_dir,
            extra.collision,
            extra.temp_source as i64,
            extra.caption,
            now,
            t.id
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn get_transfer_extra(conn: &Connection, id: &str) -> Result<TransferExtra, String> {
    conn.query_row(
        "SELECT folder_id, dest_dir, collision, temp_source, caption, attempts FROM transfers WHERE id = ?1",
        params![id],
        |row| {
            Ok(TransferExtra {
                folder_id: row.get(0)?,
                dest_dir: row.get(1)?,
                collision: row.get(2)?,
                temp_source: row.get::<_, i64>(3)? != 0,
                caption: row.get(4)?,
                attempts: row.get(5)?,
            })
        },
    )
    .map_err(|e| e.to_string())
}

/// Set a waiting state (flood / network) with the automatic retry time.
pub fn set_transfer_waiting(
    conn: &Connection,
    id: &str,
    status: &str,
    error: &str,
    attempts: i64,
    next_attempt_at: Option<i64>,
) -> Result<(), String> {
    conn.execute(
        "UPDATE transfers SET status = ?1, error = ?2, attempts = ?3, next_attempt_at = ?4, speed_bps = 0 WHERE id = ?5",
        params![status, error, attempts, next_attempt_at, id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn clear_transfer_retry(conn: &Connection, id: &str) -> Result<(), String> {
    conn.execute(
        "UPDATE transfers SET next_attempt_at = NULL WHERE id = ?1",
        params![id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn set_transfer_source(conn: &Connection, id: &str, path: &str, size: i64) -> Result<(), String> {
    conn.execute(
        "UPDATE transfers SET source_path = ?1, size = ?2, progress = 0, bytes_done = 0 WHERE id = ?3",
        params![path, size, id],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Ids of transfers in the given statuses (oldest first = FIFO order).
pub fn transfer_ids_with_status(conn: &Connection, statuses: &[&str]) -> Result<Vec<String>, String> {
    let placeholders: Vec<String> = (1..=statuses.len()).map(|i| format!("?{i}")).collect();
    let sql = format!(
        "SELECT id FROM transfers WHERE status IN ({}) ORDER BY created_at ASC, rowid ASC",
        placeholders.join(", ")
    );
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let args: Vec<&dyn rusqlite::ToSql> = statuses.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    let rows = stmt
        .query_map(args.as_slice(), |row| row.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub fn clear_finished_transfers(conn: &Connection) -> Result<usize, String> {
    delete_transfers_with_status(conn, &["done", "cancelled", "skipped"])
}

/// v3.1.1: delete every transfer row in the given statuses
/// (Clear failed / Clear completed). Returns rows removed.
pub fn delete_transfers_with_status(conn: &Connection, statuses: &[&str]) -> Result<usize, String> {
    if statuses.is_empty() {
        return Ok(0);
    }
    let placeholders: Vec<String> = (1..=statuses.len()).map(|i| format!("?{i}")).collect();
    let sql = format!(
        "DELETE FROM transfers WHERE status IN ({})",
        placeholders.join(", ")
    );
    let args: Vec<&dyn rusqlite::ToSql> = statuses.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    conn.execute(&sql, args.as_slice())
        .map_err(|e| e.to_string())
}

/// v3.1.1: delete one transfer row (per-file remove). Returns rows removed.
pub fn delete_transfer(conn: &Connection, id: &str) -> Result<usize, String> {
    conn.execute("DELETE FROM transfers WHERE id = ?1", params![id])
        .map_err(|e| e.to_string())
}

/// Add transferred bytes to today's counter (`day` = local YYYY-MM-DD).
pub fn add_bandwidth(conn: &Connection, day: &str, up: i64, down: i64) -> Result<(), String> {
    conn.execute(
        "INSERT INTO bandwidth_daily (day, up_bytes, down_bytes) VALUES (?1, ?2, ?3)
         ON CONFLICT(day) DO UPDATE SET up_bytes = up_bytes + excluded.up_bytes,
             down_bytes = down_bytes + excluded.down_bytes",
        params![day, up, down],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn bandwidth_for_day(conn: &Connection, day: &str) -> Result<i64, String> {
    conn.query_row(
        "SELECT COALESCE(SUM(up_bytes + down_bytes), 0) FROM bandwidth_daily WHERE day = ?1",
        params![day],
        |row| row.get(0),
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory_db() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        apply_migrations(&mut conn).unwrap();
        conn
    }

    #[test]
    fn migrations_apply_once() {
        let mut conn = Connection::open_in_memory().unwrap();
        apply_migrations(&mut conn).unwrap();
        // Second run is a no-op: every version is already recorded.
        apply_migrations(&mut conn).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, MIGRATIONS.len() as i64);
        // The base tables exist after migrating (seeding is open_db's job).
        let tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('folders', 'files', 'transfers', 'settings')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 4);
    }

    #[test]
    fn settings_round_trip() {
        let conn = memory_db();
        let mut s = Settings::default();
        s.theme = "dark".to_string();
        // Bengali was removed in v0.1.18: a stored "bn" is coerced to "en"
        // on read, so the UI can never render Bengali again.
        s.language = "bn".to_string();
        save_settings(&conn, &s).unwrap();
        let back = get_settings(&conn).unwrap();
        assert_eq!(back.theme, "dark");
        assert_eq!(back.language, "en");
        // Device stats are on by default with the built-in endpoint.
        assert!(back.device_stats_enabled);
        assert_eq!(
            back.device_stats_endpoint,
            crate::device_stats::DEFAULT_ENDPOINT
        );
    }

    #[test]
    fn reconcile_recovers_interrupted_transfers() {
        let conn = memory_db();
        let mk = |id: &str, status: &str| {
            let t = Transfer {
                id: id.to_string(),
                name: format!("{id}.bin"),
                kind: "download".to_string(),
                progress: 40.0,
                status: status.to_string(),
                size: 100,
                speed_bps: 0,
                source_path: None,
                file_id: None,
                error: None,
            };
            upsert_transfer(&conn, &t).unwrap();
        };
        mk("a", "active");
        mk("b", "queued");
        mk("c", "done");
        mk("d", "failed");
        assert_eq!(reconcile_transfers_on_startup(&conn).unwrap(), 2);
        // Interrupted rows become paused (resumable); finished rows are untouched.
        assert_eq!(get_transfer(&conn, "a").unwrap().unwrap().status, "paused");
        assert_eq!(get_transfer(&conn, "b").unwrap().unwrap().status, "paused");
        assert_eq!(get_transfer(&conn, "c").unwrap().unwrap().status, "done");
        assert_eq!(get_transfer(&conn, "d").unwrap().unwrap().status, "failed");
        // Second run is a no-op.
        assert_eq!(reconcile_transfers_on_startup(&conn).unwrap(), 0);
    }

    #[test]
    fn file_favorite_toggle() {
        let conn = memory_db();
        let file = DriveFile {
            id: "f1".to_string(),
            name: "a.png".to_string(),
            size: 10,
            mime: "image/png".to_string(),
            kind: "image".to_string(),
            date: 1,
            folder_id: "saved".to_string(),
            favorite: false,
            local_path: None,
            remote_id: None,
        };
        upsert_file(&conn, &file).unwrap();
        assert!(toggle_favorite_row(&conn, "f1").unwrap());
        assert!(!toggle_favorite_row(&conn, "f1").unwrap());
        assert_eq!(list_files(&conn, "favorites").unwrap().len(), 0);
    }

    /// v1.0.15 (CRYPTO, item 5): a folder refresh reads the sealed
    /// Telegram message and must not clobber the original kind/mime of
    /// an encrypted file once its crypto_files row exists.
    #[test]
    fn upsert_keeps_original_kind_mime_for_sealed_files() {
        let conn = memory_db();
        let sealed = DriveFile {
            id: "f-enc".to_string(),
            name: "nx-abcdef0123456789.nxenc".to_string(),
            size: 2_000_000,
            mime: "application/octet-stream".to_string(),
            kind: "other".to_string(),
            date: 1,
            folder_id: "folder1".to_string(),
            favorite: false,
            local_path: None,
            remote_id: Some(7),
        };
        // No crypto row yet: the refresh's sealed kind/mime are stored.
        upsert_file(&conn, &sealed).unwrap();
        assert_eq!(get_file(&conn, "f-enc").unwrap().unwrap().kind, "other");
        // The upload/download recorded the original identity…
        conn.execute(
            "INSERT INTO crypto_files (file_id, orig_name, orig_mime, plain_size, vault_id, enc_local_path)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
            params!["f-enc", "photo.jpg", "image/jpeg", 1_900_000, "aabbccddeeff00112233445566778899"],
        )
        .unwrap();
        conn.execute(
            "UPDATE files SET kind = 'image', mime = 'image/jpeg' WHERE id = 'f-enc'",
            [],
        )
        .unwrap();
        // …and the next refresh must not clobber it back to sealed values.
        upsert_file(&conn, &sealed).unwrap();
        let back = get_file(&conn, "f-enc").unwrap().unwrap();
        assert_eq!(back.kind, "image");
        assert_eq!(back.mime, "image/jpeg");
        assert_eq!(back.name, "nx-abcdef0123456789.nxenc");
        // A plain file is unaffected: refresh values win as before.
        let plain = DriveFile { id: "f-plain".to_string(), name: "b.png".to_string(), size: 5, mime: "image/png".to_string(), kind: "image".to_string(), date: 1, folder_id: "saved".to_string(), favorite: false, local_path: None, remote_id: None };
        upsert_file(&conn, &plain).unwrap();
        let changed = DriveFile { mime: "image/jpeg".to_string(), kind: "image".to_string(), ..plain.clone() };
        upsert_file(&conn, &changed).unwrap();
        assert_eq!(get_file(&conn, "f-plain").unwrap().unwrap().mime, "image/jpeg");
    }

    #[test]
    fn bulk_clear_and_remove_transfers() {
        let conn = memory_db();
        let mk = |id: &str, status: &str| {
            upsert_transfer(&conn, &Transfer {
                id: id.to_string(), name: format!("{id}.bin"), kind: "upload".to_string(),
                progress: 0.0, status: status.to_string(), size: 10, speed_bps: 0,
                source_path: None, file_id: None, error: None,
            }).unwrap();
        };
        mk("a", "failed"); mk("b", "failed"); mk("c", "done");
        mk("d", "skipped"); mk("e", "active"); mk("f", "cancelled");
        assert_eq!(delete_transfers_with_status(&conn, &["failed"]).unwrap(), 2);
        assert_eq!(delete_transfers_with_status(&conn, &["done", "skipped"]).unwrap(), 2);
        assert_eq!(delete_transfer(&conn, "f").unwrap(), 1);
        assert_eq!(delete_transfer(&conn, "f").unwrap(), 0);
        assert_eq!(transfer_ids_with_status(&conn, &["active"]).unwrap(), vec!["e".to_string()]);
    }

    #[test]
    fn smart_views_match_by_extension_and_folder_count_counts_files() {
        // v3.1.2: rows indexed with kind = 'other' + octet-stream (plain
        // document sends, pre-kind-fallback rows) must still land in
        // Photos / Videos / Documents by name extension.
        let conn = memory_db();
        upsert_folder(&conn, &Folder {
            id: "chan1".to_string(), title: "Chan".to_string(), kind: "channel".to_string(),
            unread: 0, file_count: 0,
        }).unwrap();
        let mk = |id: &str, name: &str| {
            upsert_file(&conn, &DriveFile {
                id: id.to_string(), name: name.to_string(), size: 10,
                mime: "application/octet-stream".to_string(), kind: "other".to_string(),
                date: 1, folder_id: "chan1".to_string(), favorite: false,
                local_path: None, remote_id: None,
            }).unwrap();
        };
        mk("v", "clip.MP4");
        mk("p", "photo.heic");
        mk("d", "report.docx");
        mk("x", "blob.bin");
        let names = |view: &str| {
            list_smart_view(&conn, view, 0).unwrap().iter().map(|f| f.base.name.clone()).collect::<Vec<_>>()
        };
        assert_eq!(names("videos"), vec!["clip.MP4".to_string()]);
        assert_eq!(names("photos"), vec!["photo.heic".to_string()]);
        assert_eq!(names("documents"), vec!["report.docx".to_string()]);
        // Folder card count = indexed files in that folder.
        let folders = list_folders_v1(&conn).unwrap();
        assert_eq!(folders.iter().find(|f| f.base.id == "chan1").unwrap().base.file_count, 4);
    }
}
