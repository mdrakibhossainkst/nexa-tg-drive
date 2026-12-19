//! v1.0.14 (SECURITY, item 16): password-protected folders.
//!
//! * Lock a folder with a password → a random folder key is made, its
//!   wrapped copies (password / recovery code / vault) go into a lock
//!   record (folder_lock_core.rs) that is saved locally and posted as one
//!   text message in the folder's own chat (other devices find it there).
//! * Every file already in the folder is re-encrypted: download → seal
//!   with the folder key → check the sealed copy decrypts to the same
//!   bytes → upload it → check the uploaded size on Telegram → only then
//!   delete the plain message. Each step is a row in `folder_lock_jobs`,
//!   so a crash or going offline never loses a file; the work resumes
//!   (and shows in Transfers as normal download / upload rows).
//! * New uploads into a locked folder are sealed automatically
//!   (`prepare_upload`, called from crypto::before_upload).
//! * While locked, the folder's list, names, downloads and previews stay
//!   closed; unlocking opens it with the password or the recovery code
//!   (fingerprint quick unlock is optional, per device, and never
//!   required). The password is asked on every entry, on every device:
//!   unlocking on one device never unlocks another. It relocks with
//!   the app lock and after the vault's auto-lock time without use.
//! * Removing the lock decrypts the files back the same careful way,
//!   then edits the record into a tombstone so the removal syncs.
//!
//! Cross-device sync (v3.3.4, see folder_lock_core.rs): the same
//! account on any device — fresh login included, unlimited devices,
//! no enrolment — recognises the secret folder, shows its lock and
//! asks for the password. A background sweep re-checks every channel
//! folder against Telegram (About pointer → pinned record → hashtag
//! search → history), so a folder locked / password-changed /
//! unlocked-removed on another device is picked up here without a
//! restart, and a legacy record that Telegram search cannot find is
//! republished by whichever device still has it. Sealed files whose
//! record cannot be found anywhere surface as an "orphan" lock with
//! an explanation instead of a dead `.nxenc` file.
//!
//! Nothing here logs a password, code or key.

use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::crypto::{self, format, vault::KdfParams};
use crate::db::{self, Transfer, TransferExtra};
use crate::folder_lock_core::{self as core, AboutLock, FolderLockout, LocalLock, LockRecord, RemoteLock, SecretCaption, SyncAction, Tombstone};
use crate::{telegram, AppState};

type Db = Arc<std::sync::Mutex<rusqlite::Connection>>;

pub const LOCKED_FOLDER_MSG: &str = "This folder is locked. Unlock it, then retry.";
/// Sealed files whose lock record cannot be found in the folder chat.
/// The folder key is random and only ever wrapped in that record, so
/// the password alone cannot open the files without it — saying so
/// plainly beats a dead file or a wrong-password loop.
pub const ORPHAN_MSG: &str = "This secret folder's lock record could not be found in Telegram, so its password cannot open it on this device yet. Open the folder once on the device where it was created (that republishes the record), then try here again.";
pub const EVENT: &str = "nexa-folder-locks-changed";
const RUN_TICK: Duration = Duration::from_secs(3);
const OP_TIMEOUT: Duration = Duration::from_secs(40);
const MAX_ATTEMPTS: i64 = 6;

static APP: OnceLock<AppHandle> = OnceLock::new();
static WORK: OnceLock<PathBuf> = OnceLock::new();

/// folder id → lock id (every locked folder known on this device).
fn locks() -> &'static Mutex<HashMap<String, [u8; 16]>> {
    static L: OnceLock<Mutex<HashMap<String, [u8; 16]>>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(HashMap::new()))
}

/// When each folder was last synced against Telegram. This used to be
/// a once-per-session set, which is exactly why a folder locked on
/// another device while this app was open never showed its lock here:
/// the folder had been "checked" before the lock existed. Now a check
/// is only fresh for a short while and a background sweep re-checks.
fn checked() -> &'static Mutex<HashMap<String, Instant>> {
    static C: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// How long a sync answer stays fresh: known locks and folders with
/// sealed files are re-checked soon (password changes, removals),
/// plain folders rarely (a new lock there is also caught the moment
/// its first sealed file or the folder list refresh lands).
const SYNC_FRESH_KNOWN: Duration = Duration::from_secs(45);
const SYNC_FRESH_PLAIN: Duration = Duration::from_secs(300);
/// The folder list itself (create / rename / delete on another
/// device) is re-read by the sweep at most this often.
const FOLDER_LIST_EVERY: Duration = Duration::from_secs(300);

/// Folders with sealed files but no lock record found anywhere
/// (folder id → the sealed files' key id, when read from a header).
/// They report as locked with `orphan: true` so the password prompt
/// and an explanation show instead of a dead file.
fn orphans() -> &'static Mutex<HashMap<String, Option<String>>> {
    static O: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();
    O.get_or_init(|| Mutex::new(HashMap::new()))
}

fn mark_checked(folder_id: &str) {
    checked().lock().unwrap().insert(folder_id.to_string(), Instant::now());
}

fn sync_is_fresh(folder_id: &str, known_or_sealed: bool) -> bool {
    let ttl = if known_or_sealed { SYNC_FRESH_KNOWN } else { SYNC_FRESH_PLAIN };
    checked()
        .lock()
        .unwrap()
        .get(folder_id)
        .is_some_and(|t| t.elapsed() < ttl)
}

/// Secret folders the user has left (or locked by hand) while work they
/// started still needs the key: an active download's decrypt, an upload
/// being sealed, or the encrypt/decrypt jobs of locking/unlocking the
/// folder itself. The folder already reads as locked everywhere
/// (`is_folder_hidden`, `FolderLockInfo::locked`) and the password is
/// asked on the next entry; only the key drop waits until that
/// pre-existing work ends. Value = when the relock was asked for, so
/// work started afterwards never extends the wait.
fn pending_relock() -> &'static Mutex<HashMap<String, i64>> {
    static P: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

fn relock_pending(folder_id: &str) -> bool {
    pending_relock().lock().unwrap().contains_key(folder_id)
}

fn wake() -> &'static tokio::sync::Notify {
    static N: OnceLock<tokio::sync::Notify> = OnceLock::new();
    N.get_or_init(tokio::sync::Notify::new)
}

fn notify() {
    if let Some(app) = APP.get() {
        let _ = app.emit(EVENT, ());
    }
}

fn now() -> i64 {
    telegram::now_unix()
}

fn db_of(app: &AppHandle) -> Option<Db> {
    app.try_state::<AppState>().map(|s| Arc::clone(&s.db))
}

pub fn init(app: &AppHandle) {
    let _ = APP.set(app.clone());
    if let Ok(data) = app.path().app_data_dir() {
        let work = data.join("cache").join("nxlockwork");
        // Plain work copies never survive a restart (they are made again).
        let _ = std::fs::remove_dir_all(&work);
        let _ = WORK.set(work);
    }
    if let Some(db) = db_of(app) {
        let conn = db.lock().unwrap();
        reload_cache(&conn);
        // A job cut off mid-step goes back to a safe resume point.
        let _ = conn.execute(
            "UPDATE folder_lock_jobs SET stage = 'pending', work_path = NULL
             WHERE stage IN ('downloading', 'sealing')",
            [],
        );
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            let limit = Duration::from_secs(crypto::auto_lock_minutes() as u64 * 60);
            // v1.0.15 (CRYPTO, item 5): a folder whose files are still
            // downloading does not relock mid-download — the decrypt in
            // after_download needs the key after the bytes arrive.
            let mut idle = crypto::idle_folder_keys(limit);
            if let Some(state) = app.try_state::<AppState>() {
                let conn = state.db.lock().unwrap();
                idle.retain(|fid| !has_active_download(&conn, fid));
            }
            for fid in idle {
                relock(&fid, "idle");
            }
            // Deferred relocks (user left the folder): drop the key as
            // soon as the work that was running then has ended.
            let pending: Vec<(String, i64)> = pending_relock().lock().unwrap().iter().map(|(f, s)| (f.clone(), *s)).collect();
            for (fid, since) in pending {
                let busy = app
                    .try_state::<AppState>()
                    .map(|state| {
                        let conn = state.db.lock().unwrap();
                        has_work_needing_key(&conn, &fid, since)
                    })
                    .unwrap_or(false);
                if !busy {
                    pending_relock().lock().unwrap().remove(&fid);
                    relock(&fid, "left folder");
                }
            }
            run_jobs(&app).await;
            sync_sweep(&app).await;
            let _ = tokio::time::timeout(RUN_TICK, wake().notified()).await;
        }
    });
}

/// A download transfer of this folder's files is still running (or
/// waiting to retry): relocking now would fail its decrypt.
fn has_active_download(conn: &rusqlite::Connection, folder_id: &str) -> bool {
    conn.query_row(
        "SELECT COUNT(*) FROM transfers t JOIN files f ON f.id = t.file_id
         WHERE t.kind = 'download'
           AND t.status IN ('queued', 'active', 'waiting_network', 'waiting_flood')
           AND f.folder_id = ?1",
        [folder_id],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
        > 0
}

/* ------------------------------------------- v1.0.15 item 16: lockout */

/// Wrong-password state of one folder (persisted, so a lockout survives
/// an app restart). Table `folder_lock_attempts` (migration 12).
fn load_lockout(conn: &rusqlite::Connection, folder_id: &str) -> FolderLockout {
    conn.query_row(
        "SELECT fails, locked_until FROM folder_lock_attempts WHERE folder_id = ?1",
        [folder_id],
        |r| Ok(FolderLockout { fails: r.get(0)?, locked_until: r.get(1)? }),
    )
    .unwrap_or_default()
}

fn save_lockout(conn: &rusqlite::Connection, folder_id: &str, s: &FolderLockout) -> Result<(), String> {
    conn.execute(
        "INSERT INTO folder_lock_attempts (folder_id, fails, locked_until) VALUES (?1, ?2, ?3)
         ON CONFLICT(folder_id) DO UPDATE SET fails = ?2, locked_until = ?3",
        rusqlite::params![folder_id, s.fails, s.locked_until],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn clear_lockout(conn: &rusqlite::Connection, folder_id: &str) {
    // A correct password resets the counter (a zeroed row reads the
    // same as no row; the row itself is deleted with the folder lock).
    let mut s = load_lockout(conn, folder_id);
    s.clear();
    let _ = save_lockout(conn, folder_id, &s);
}

/// Seconds of lockout left (0 = none).
fn lockout_remaining(conn: &rusqlite::Connection, folder_id: &str) -> i64 {
    load_lockout(conn, folder_id).remaining(now())
}

/// Record a wrong folder password. Returns the lockout seconds when
/// this try triggered the lockout, 0 otherwise.
fn record_failed_attempt(conn: &rusqlite::Connection, folder_id: &str) -> i64 {
    let mut s = load_lockout(conn, folder_id);
    let triggered = s.record_failure(now());
    let _ = save_lockout(conn, folder_id, &s);
    triggered
}

fn reload_cache(conn: &rusqlite::Connection) {
    let rows: Vec<(String, String)> = conn
        .prepare("SELECT folder_id, lock_id FROM folder_locks")
        .and_then(|mut st| st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
        .unwrap_or_default();
    let mut m = locks().lock().unwrap();
    m.clear();
    for (f, id) in rows {
        if let Ok(b) = crypto::vault::unhex16(&id) {
            m.insert(f, b);
        }
    }
}

/* ------------------------------------------------- queries for others */

pub fn is_locked_folder(folder_id: &str) -> bool {
    locks().lock().unwrap().contains_key(folder_id)
}

/// Locked and not unlocked right now: contents stay hidden. A folder
/// whose relock is only waiting for running work to end is hidden too.
pub fn is_folder_hidden(folder_id: &str) -> bool {
    is_locked_folder(folder_id) && (!crypto::folder_key_unlocked(folder_id) || relock_pending(folder_id))
}

pub fn hidden_folders(_conn: &rusqlite::Connection) -> HashSet<String> {
    let ids: Vec<String> = locks().lock().unwrap().keys().cloned().collect();
    ids.into_iter().filter(|f| is_folder_hidden(f)).collect()
}

pub fn is_known_lock_id(id: &[u8; 16]) -> bool {
    locks().lock().unwrap().values().any(|v| v == id)
}

pub fn relock_all(reason: &str) {
    let ids: Vec<String> = locks().lock().unwrap().keys().cloned().collect();
    for f in ids {
        relock(&f, reason);
    }
}

fn relock(folder_id: &str, reason: &str) {
    pending_relock().lock().unwrap().remove(folder_id);
    if crypto::folder_key_unlocked(folder_id) {
        crypto::remove_folder_key(folder_id);
        if let Some(w) = WORK.get() {
            let _ = std::fs::remove_dir_all(w.join(safe(folder_id)));
        }
        clear_thumbs(folder_id);
        crate::app_log::info(&format!("locked folder relocked ({reason})"));
        notify();
    }
}

/// Work started at or before `since` that still needs the folder key:
/// downloads of its files (decrypt after the bytes arrive), uploads
/// into it (sealing), and its encrypt/decrypt jobs.
fn has_work_needing_key(conn: &rusqlite::Connection, folder_id: &str, since: i64) -> bool {
    let active = "'queued', 'active', 'waiting_network', 'waiting_flood'";
    let downloads = conn
        .query_row(
            &format!(
                "SELECT COUNT(*) FROM transfers t JOIN files f ON f.id = t.file_id
                 WHERE t.kind = 'download' AND t.status IN ({active})
                   AND f.folder_id = ?1 AND COALESCE(t.created_at, 0) <= ?2"
            ),
            rusqlite::params![folder_id, since],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0);
    let uploads = conn
        .query_row(
            &format!(
                "SELECT COUNT(*) FROM transfers
                 WHERE kind = 'upload' AND status IN ({active})
                   AND folder_id = ?1 AND COALESCE(created_at, 0) <= ?2"
            ),
            rusqlite::params![folder_id, since],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0);
    let jobs = conn
        .query_row(
            "SELECT COUNT(*) FROM folder_lock_jobs
             WHERE folder_id = ?1 AND stage NOT IN ('done', 'failed') AND created_at <= ?2",
            rusqlite::params![folder_id, since],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0);
    downloads + uploads + jobs > 0
}

/// The user left the folder (or tapped Lock now): it is locked from
/// this moment — contents hidden, password asked on the next entry —
/// and the key is dropped at once unless work the user already started
/// still needs it, in which case `init`'s loop drops it when that work
/// ends. App lock / idle still relock immediately via `relock`.
pub fn request_relock(state: &AppState, folder_id: &str) {
    if !crypto::folder_key_unlocked(folder_id) {
        return;
    }
    let since = now();
    let busy = {
        let conn = state.db.lock().unwrap();
        has_work_needing_key(&conn, folder_id, since)
    };
    if busy {
        pending_relock().lock().unwrap().insert(folder_id.to_string(), since);
        // Plain thumbnails go now, not when the key finally drops.
        clear_thumbs(folder_id);
        notify();
    } else {
        relock(folder_id, "left folder");
    }
}

fn safe(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect()
}

/// Remove every cached thumbnail of the folder's files (local JPEGs and
/// Telegram's inline previews), so nothing of its contents shows.
fn clear_thumbs(folder_id: &str) {
    let Some(app) = APP.get() else { return };
    let Some(db) = db_of(app) else { return };
    let ids: Vec<String> = {
        let conn = db.lock().unwrap();
        let ids = conn
            .prepare("SELECT id FROM files WHERE folder_id = ?1")
            .and_then(|mut st| st.query_map([folder_id], |r| r.get(0))?.collect())
            .unwrap_or_default();
        let _ = conn.execute(
            "DELETE FROM file_thumbs WHERE file_id IN (SELECT id FROM files WHERE folder_id = ?1)",
            [folder_id],
        );
        ids
    };
    for id in ids {
        if let Ok(p) = crate::media::thumb_path(app, &id) {
            let _ = std::fs::remove_file(p);
        }
    }
}

/* ------------------------------------------------------- upload hook */

fn random_name() -> String {
    let mut b = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    format!("nx-{}{}", crypto::vault::hex(&b), format::SUFFIX)
}

/// Called by crypto::before_upload for every upload. An upload into a
/// locked folder is marked to be sealed with the folder key. Returns the
/// random Telegram name to use when the transfer was renamed.
pub fn prepare_upload(db: &Db, transfer: &Transfer, plain: &Path) -> Result<Option<String>, String> {
    let folder_id = {
        let conn = db.lock().unwrap();
        db::get_transfer_extra(&conn, &transfer.id).ok().and_then(|e| e.folder_id)
    };
    let Some(folder_id) = folder_id else { return Ok(None) };
    if !is_locked_folder(&folder_id) {
        return Ok(None);
    }
    let conn = db.lock().unwrap();
    let status: Option<String> = conn
        .query_row("SELECT status FROM folder_locks WHERE folder_id = ?1", [&folder_id], |r| r.get(0))
        .ok();
    if status.as_deref() == Some("removing") {
        // Taking the lock off: files go back as they are.
        return Ok(None);
    }
    let key_ref = format!("folder:{folder_id}");
    let existing: Option<Option<String>> = conn
        .query_row(
            "SELECT key_ref FROM crypto_transfers WHERE transfer_id = ?1",
            [&transfer.id],
            |r| r.get::<_, Option<String>>(0),
        )
        .ok();
    let needs_name = !transfer.name.starts_with("nx-") || !crypto::is_protected_name(&transfer.name);
    match existing {
        Some(Some(k)) if k == key_ref => {
            return Ok(None);
        }
        Some(_) => {
            // Asked to be vault-encrypted: in a locked folder the folder key
            // is used instead, so the folder password opens it.
            if !crypto::folder_key_unlocked(&folder_id) {
                return Err(LOCKED_FOLDER_MSG.to_string());
            }
            conn.execute(
                "UPDATE crypto_transfers SET key_ref = ?1, protect_name = 1 WHERE transfer_id = ?2",
                rusqlite::params![key_ref, transfer.id],
            )
            .map_err(|e| e.to_string())?;
        }
        None => {
            if !crypto::folder_key_unlocked(&folder_id) {
                return Err(LOCKED_FOLDER_MSG.to_string());
            }
            let orig = Path::new(&transfer.name)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_string());
            conn.execute(
                "INSERT OR REPLACE INTO crypto_transfers (transfer_id, orig_name, orig_mime, protect_name, created_at, key_ref)
                 VALUES (?1, ?2, ?3, 1, ?4, ?5)",
                rusqlite::params![transfer.id, orig, crate::guess_mime(plain), now(), key_ref],
            )
            .map_err(|e| e.to_string())?;
        }
    }
    if needs_name {
        let name = random_name();
        let _ = conn.execute("UPDATE transfers SET name = ?1 WHERE id = ?2", rusqlite::params![name, transfer.id]);
        return Ok(Some(name));
    }
    Ok(None)
}

/* ---------------------------------------------------------- records */

fn load_record(conn: &rusqlite::Connection, folder_id: &str) -> Option<(LockRecord, Option<i64>, String)> {
    conn.query_row(
        "SELECT record, remote_msg_id, status FROM folder_locks WHERE folder_id = ?1",
        [folder_id],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, String>(2)?)),
    )
    .ok()
    .and_then(|(j, m, s)| serde_json::from_str::<LockRecord>(&j).ok().map(|r| (r, m, s)))
}

fn save_record(conn: &rusqlite::Connection, folder_id: &str, rec: &LockRecord, msg: Option<i64>, status: &str) -> Result<(), String> {
    let json = serde_json::to_string(rec).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO folder_locks (folder_id, lock_id, record, remote_msg_id, status, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
         ON CONFLICT(folder_id) DO UPDATE SET lock_id = ?2, record = ?3, remote_msg_id = ?4, status = ?5, updated_at = ?6",
        rusqlite::params![folder_id, rec.lock_id, json, msg, status, now()],
    )
    .map_err(|e| e.to_string())?;
    reload_cache(conn);
    Ok(())
}

async fn client_and_peer(
    state: &AppState,
    folder_id: &str,
) -> Result<(grammers_client::Client, grammers_session::types::PeerRef), String> {
    let peer = state.telegram.peer_for(&state.db, folder_id).await?;
    let client = state.telegram.ensure_client().await?;
    if !state.telegram.is_authorized().await? {
        return Err("Sign in to Telegram first.".to_string());
    }
    Ok((client, peer))
}

/* ------------------------------------------------- record publishing */

/// Read the channel About text (folder-look sync uses the same text).
async fn read_about(state: &AppState, folder_id: &str) -> Result<String, String> {
    use grammers_client::tl;
    let (client, peer) = client_and_peer(state, folder_id).await?;
    let req = tl::functions::channels::GetFullChannel { channel: peer.into() };
    let full = telegram::guarded("folder-lock-about", OP_TIMEOUT, async move { client.invoke(&req).await })
        .await?
        .map_err(|e| format!("could not read the folder info: {e}"))?;
    let tl::enums::messages::ChatFull::Full(full) = full;
    Ok(match full.full_chat {
        tl::enums::ChatFull::ChannelFull(c) => c.about,
        tl::enums::ChatFull::Full(c) => c.about,
        _ => String::new(),
    })
}

/// Point the channel About at the record message (best effort: the
/// pinned record + hashtag search still find it if this fails, e.g.
/// the folder is a megagroup whose About needs other rights).
async fn write_about_pointer(state: &AppState, folder_id: &str, lock: Option<&AboutLock>) {
    use grammers_client::tl;
    let about = match read_about(state, folder_id).await {
        Ok(a) => a,
        Err(e) => {
            crate::app_log::warn(&format!("folder lock: about read failed: {e}"));
            return;
        }
    };
    if core::parse_about_lock(&about).as_ref() == lock {
        return;
    }
    let next = core::with_about_lock(&about, lock);
    if next == about {
        return;
    }
    let Ok((client, peer)) = client_and_peer(state, folder_id).await else { return };
    let req = tl::functions::messages::EditChatAbout { peer: peer.into(), about: next };
    match telegram::guarded("folder-lock-about-write", OP_TIMEOUT, async move { client.invoke(&req).await }).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if e.is("CHAT_ABOUT_NOT_MODIFIED") => {}
        Ok(Err(e)) => crate::app_log::warn(&format!("folder lock: about pointer not saved: {e}")),
        Err(e) => crate::app_log::warn(&format!("folder lock: about pointer not saved: {e}")),
    }
}

/// Sealed / plain file rows this device knows for the folder.
fn file_counts(conn: &rusqlite::Connection, folder_id: &str) -> (i64, i64) {
    let sealed = conn
        .query_row(
            "SELECT COUNT(*) FROM files WHERE folder_id = ?1 AND lower(name) LIKE '%.nxenc'",
            [folder_id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0);
    let total = conn
        .query_row("SELECT COUNT(*) FROM files WHERE folder_id = ?1", [folder_id], |r| r.get::<_, i64>(0))
        .unwrap_or(0);
    (sealed, (total - sealed).max(0))
}

/// Post (or update) the record message in the folder's chat, pin it,
/// and point the channel About at it. Returns the message id.
async fn publish_record(state: &AppState, folder_id: &str, rec: &LockRecord, msg: Option<i64>) -> Result<i64, String> {
    let (client, peer) = client_and_peer(state, folder_id).await?;
    let text = rec.to_message()?;
    let mut id: Option<i64> = None;
    if let Some(old) = msg {
        let c = client.clone();
        let t = text.clone();
        let edited = telegram::guarded("folder-lock-record", OP_TIMEOUT, async move {
            c.edit_message(peer, old as i32, grammers_client::message::InputMessage::new().text(t)).await
        })
        .await?;
        match edited {
            Ok(()) => id = Some(old),
            Err(e) if e.is("MESSAGE_NOT_MODIFIED") => id = Some(old),
            Err(_) => {} // gone: post a new one below
        }
    }
    let id = match id {
        Some(id) => id,
        None => {
            let c = client.clone();
            let sent = telegram::guarded("folder-lock-record", OP_TIMEOUT, async move {
                c.send_message(peer, grammers_client::message::InputMessage::new().text(text).silent(true)).await
            })
            .await?
            .map_err(|e| format!("could not save the folder lock in Telegram: {e}"))?;
            let new_id = sent.id();
            if let Some(old) = msg {
                let c = client.clone();
                let _ = telegram::guarded("folder-lock-old", OP_TIMEOUT, async move {
                    c.delete_messages(peer, &[old as i32]).await
                })
                .await;
            }
            new_id as i64
        }
    };
    // Pinned so it is easy to find in Telegram (best effort).
    let c = client.clone();
    let _ = telegram::guarded("folder-lock-pin", OP_TIMEOUT, async move { c.pin_message(peer, id as i32).await }).await;
    write_about_pointer(
        state,
        folder_id,
        Some(&AboutLock { lock_id: rec.lock_id.clone(), msg_id: id, rev: rec.rev, file_count: rec.file_count }),
    )
    .await;
    Ok(id)
}

/// Edit the record message into a removal tombstone (or post one) and
/// point the About at it, so every device learns the lock is gone —
/// including a fresh login that never saw the lock.
async fn publish_tombstone(state: &AppState, folder_id: &str, tomb: &Tombstone, msg: Option<i64>) -> Result<i64, String> {
    let (client, peer) = client_and_peer(state, folder_id).await?;
    let text = tomb.to_message()?;
    let mut id: Option<i64> = None;
    if let Some(old) = msg {
        let c = client.clone();
        let t = text.clone();
        let edited = telegram::guarded("folder-lock-tombstone", OP_TIMEOUT, async move {
            c.edit_message(peer, old as i32, grammers_client::message::InputMessage::new().text(t)).await
        })
        .await?;
        match edited {
            Ok(()) => id = Some(old),
            Err(e) if e.is("MESSAGE_NOT_MODIFIED") => id = Some(old),
            Err(_) => {}
        }
    }
    let id = match id {
        Some(id) => id,
        None => {
            let c = client.clone();
            let sent = telegram::guarded("folder-lock-tombstone", OP_TIMEOUT, async move {
                c.send_message(peer, grammers_client::message::InputMessage::new().text(text).silent(true)).await
            })
            .await?
            .map_err(|e| format!("could not save the folder unlock in Telegram: {e}"))?;
            sent.id() as i64
        }
    };
    write_about_pointer(
        state,
        folder_id,
        Some(&AboutLock { lock_id: tomb.lock_id.clone(), msg_id: id, rev: tomb.rev, file_count: 0 }),
    )
    .await;
    Ok(id)
}

/* ------------------------------------------------------ discovery */

/// What Telegram says about one folder's lock right now.
struct Discovered {
    remote: Option<RemoteLock>,
    about: Option<AboutLock>,
}

fn keep_newest(best: &mut Option<RemoteLock>, cand: Option<RemoteLock>) {
    if let Some(c) = cand {
        if best.as_ref().is_none_or(|b| c.is_newer_than(b)) {
            *best = Some(c);
        }
    }
}

/// Look for the lock record / tombstone in the folder's chat through
/// every independent route (see folder_lock_core.rs). Search alone
/// was the bug: `NXLOCK1:<base64>` is one giant token and Telegram
/// search did not reliably return it, so the other device showed no
/// lock and the sealed file did nothing when tapped.
async fn discover(state: &AppState, folder_id: &str, suspicious: bool, full: bool) -> Result<Discovered, String> {
    let (client, peer) = client_and_peer(state, folder_id).await?;
    let mut best: Option<RemoteLock> = None;
    let mut errors: Vec<String> = Vec::new();

    // 1) About pointer → fetch the record message directly by id.
    //    This is the fresh-login route: no search, no local state.
    let about = match read_about(state, folder_id).await {
        Ok(text) => core::parse_about_lock(&text),
        Err(e) => {
            errors.push(e);
            None
        }
    };
    let mut fetched: HashSet<i64> = HashSet::new();
    if let Some(ptr) = &about {
        fetched.insert(ptr.msg_id);
        let c = client.clone();
        let want = ptr.msg_id as i32;
        match telegram::guarded("folder-lock-by-id", OP_TIMEOUT, async move {
            c.get_messages_by_id(peer, &[want]).await
        })
        .await
        {
            Ok(Ok(msgs)) => {
                if let Some(Some(m)) = msgs.into_iter().next() {
                    keep_newest(&mut best, core::parse_message(m.text(), m.id() as i64));
                }
            }
            Ok(Err(e)) => errors.push(format!("record fetch: {e}")),
            Err(e) => errors.push(e),
        }
        // The pointer answered with exactly what it promised: done.
        if best.as_ref().is_some_and(|b| b.lock_id() == ptr.lock_id && b.msg_id() == ptr.msg_id) {
            return Ok(Discovered { remote: best, about });
        }
    }

    // 2) The message this device last knew (password changes edit it
    //    in place, so this also catches a stale About pointer).
    let known_msg: Option<i64> = {
        let conn = state.db.lock().unwrap();
        load_record(&conn, folder_id).and_then(|(_, m, _)| m)
    };
    if let Some(km) = known_msg.filter(|m| !fetched.contains(m)) {
        fetched.insert(km);
        let c = client.clone();
        match telegram::guarded("folder-lock-by-id", OP_TIMEOUT, async move {
            c.get_messages_by_id(peer, &[km as i32]).await
        })
        .await
        {
            Ok(Ok(msgs)) => {
                if let Some(Some(m)) = msgs.into_iter().next() {
                    keep_newest(&mut best, core::parse_message(m.text(), m.id() as i64));
                }
            }
            Ok(Err(e)) => errors.push(format!("record fetch: {e}")),
            Err(e) => errors.push(e),
        }
    }

    // 3) The pinned message (the record is pinned when published).
    {
        let c = client.clone();
        match telegram::guarded("folder-lock-pinned", OP_TIMEOUT, async move { c.get_pinned_message(peer).await }).await {
            Ok(Ok(Some(m))) => keep_newest(&mut best, core::parse_message(m.text(), m.id() as i64)),
            Ok(Ok(None)) => {}
            Ok(Err(e)) => errors.push(format!("pinned: {e}")),
            Err(e) => errors.push(e),
        }
    }
    if !full {
        // Light sweep of a plain folder: About + pinned already
        // answered. Search/history run on explicit checks and for
        // folders that look secret, so the sweep stays flood-safe.
        return Ok(Discovered { remote: best, about });
    }

    // 4) Search: the standalone hashtag (new records), then the old
    //    marker word (legacy records). Both are real search tokens,
    //    unlike the old `NXLOCK1:` query with its trailing colon.
    for query in [core::SEARCH_TAG, "NXLOCK1"] {
        let c = client.clone();
        let q = query.to_string();
        let found = telegram::guarded("folder-lock-find", OP_TIMEOUT, async move {
            let mut it = c.search_messages(peer).query(&q).limit(20);
            let mut out = Vec::new();
            while let Some(m) = it.next().await? {
                if let Some(r) = core::parse_message(m.text(), m.id() as i64) {
                    out.push(r);
                }
            }
            Ok::<_, grammers_client::InvocationError>(out)
        })
        .await;
        match found {
            Ok(Ok(list)) => {
                for r in list {
                    keep_newest(&mut best, Some(r));
                }
            }
            Ok(Err(e)) => errors.push(format!("search {query}: {e}")),
            Err(e) => errors.push(e),
        }
    }

    // 5) Bounded history scan, only when the folder looks secret
    //    (sealed files or a local record) and nothing above answered:
    //    a legacy record buried under many files is still found.
    if best.is_none() && suspicious {
        let c = client.clone();
        let found = telegram::guarded("folder-lock-scan", Duration::from_secs(120), async move {
            let mut it = c.iter_messages(peer).limit(1000);
            let mut out = Vec::new();
            while let Some(m) = it.next().await? {
                if let Some(r) = core::parse_message(m.text(), m.id() as i64) {
                    out.push(r);
                }
            }
            Ok::<_, grammers_client::InvocationError>(out)
        })
        .await;
        match found {
            Ok(Ok(list)) => {
                for r in list {
                    keep_newest(&mut best, Some(r));
                }
            }
            Ok(Err(e)) => errors.push(format!("history scan: {e}")),
            Err(e) => errors.push(e),
        }
    }

    if best.is_none() && about.is_none() && !errors.is_empty() && errors.iter().all(|e| e.contains("FLOOD")) {
        return Err(errors.join("; "));
    }
    if best.is_none() && !errors.is_empty() {
        crate::app_log::warn(&format!("folder lock discovery incomplete: {}", errors.join("; ")));
    }
    Ok(Discovered { remote: best, about })
}

/* --------------------------------------------------------- statuses */

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderLockInfo {
    pub folder_id: String,
    /// Contents hidden now.
    pub locked: bool,
    /// "locked" | "removing"
    pub status: String,
    pub has_vault_route: bool,
    pub quick_system: bool,
    pub quick_pin: bool,
    pub jobs_pending: i64,
    pub jobs_failed: i64,
    pub jobs_done: i64,
    pub jobs_waiting_unlock: bool,
    pub last_error: Option<String>,
    /// v1.0.15 (item 16): wrong passwords so far (0–2) and lockout
    /// seconds left (0 = not locked out).
    pub failed_attempts: u32,
    pub lockout_seconds: i64,
    /// Sealed files in the folder: the larger of the rows this device
    /// has listed and the count synced in the lock metadata, so the
    /// locked card on a fresh device shows the real number, not 0,
    /// before the first unlock.
    pub sealed_count: i64,
    /// All files known in the folder (sealed + plain), same rule.
    pub file_count: i64,
    /// Sealed files exist but no lock record could be found anywhere:
    /// the password prompt shows with an explanation (see
    /// `nexa_folder_unlock`) instead of a dead `.nxenc` file.
    pub orphan: bool,
    /// Sync revision of the record this device holds (0 = legacy /
    /// orphan). Lets the UI tell a password change landed.
    pub rev: u64,
}

fn info_for(conn: &rusqlite::Connection, folder_id: &str) -> Option<FolderLockInfo> {
    let (sealed_rows, plain_rows) = file_counts(conn, folder_id);
    let Some((rec, _, status)) = load_record(conn, folder_id) else {
        // Orphan: sealed files, no record anywhere. Report as locked
        // so the badge + password prompt show; contents stay hidden
        // by the UI, and unlock explains what is missing.
        if !orphans().lock().unwrap().contains_key(folder_id) {
            return None;
        }
        let lockout = load_lockout(conn, folder_id);
        return Some(FolderLockInfo {
            folder_id: folder_id.to_string(),
            locked: true,
            status: "locked".to_string(),
            has_vault_route: false,
            quick_system: false,
            quick_pin: false,
            jobs_pending: 0,
            jobs_failed: 0,
            jobs_done: 0,
            jobs_waiting_unlock: false,
            last_error: None,
            failed_attempts: lockout.fails,
            lockout_seconds: lockout.remaining(now()),
            sealed_count: sealed_rows,
            file_count: sealed_rows + plain_rows,
            orphan: true,
            rev: 0,
        });
    };
    let count = |stage_sql: &str| -> i64 {
        conn.query_row(
            &format!("SELECT COUNT(*) FROM folder_lock_jobs WHERE folder_id = ?1 AND {stage_sql}"),
            [folder_id],
            |r| r.get(0),
        )
        .unwrap_or(0)
    };
    let pending = count("stage NOT IN ('done', 'failed')");
    let last_error: Option<String> = conn
        .query_row(
            "SELECT error FROM folder_lock_jobs WHERE folder_id = ?1 AND error IS NOT NULL ORDER BY updated_at DESC LIMIT 1",
            [folder_id],
            |r| r.get(0),
        )
        .ok();
    let (qs, _qp) = crate::quick_unlock::target_methods(&format!("folder:{folder_id}"));
    let unlocked = crypto::folder_key_unlocked(folder_id);
    let lockout = load_lockout(conn, folder_id);
    let sealed_count = sealed_rows.max(rec.file_count);
    Some(FolderLockInfo {
        folder_id: folder_id.to_string(),
        // A deferred relock (work still finishing) already counts as
        // locked: contents hidden, password on the next entry.
        locked: !unlocked || relock_pending(folder_id),
        status,
        has_vault_route: false,
        quick_system: qs,
        quick_pin: false,
        jobs_pending: pending,
        jobs_failed: count("stage = 'failed'"),
        jobs_done: count("stage = 'done'"),
        jobs_waiting_unlock: pending > 0 && !unlocked,
        last_error,
        failed_attempts: lockout.fails,
        lockout_seconds: lockout.remaining(now()),
        sealed_count,
        file_count: (sealed_rows + plain_rows).max(sealed_count),
        orphan: false,
        rev: rec.rev,
    })
}

#[tauri::command]
pub async fn nexa_folder_locks(state: State<'_, AppState>) -> Result<Vec<FolderLockInfo>, String> {
    let conn = state.db.lock().unwrap();
    // Reconcile the in-memory cache with the DB first: a folder
    // deleted on another device (pruned from `folders`) must not
    // keep reporting a lock, and an account switch swaps the DB.
    reload_cache(&conn);
    let mut ids: Vec<String> = locks().lock().unwrap().keys().cloned().collect();
    for id in orphans().lock().unwrap().keys() {
        if !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    Ok(ids.iter().filter_map(|f| info_for(&conn, f)).collect())
}

/* ------------------------------------------------------------ sync */

fn delete_local_lock(conn: &rusqlite::Connection, folder_id: &str) {
    let _ = conn.execute("DELETE FROM folder_lock_jobs WHERE folder_id = ?1", [folder_id]);
    let _ = conn.execute("DELETE FROM folder_locks WHERE folder_id = ?1", [folder_id]);
    let _ = conn.execute("DELETE FROM folder_lock_attempts WHERE folder_id = ?1", [folder_id]);
    reload_cache(conn);
}

/// This device no longer holds the folder open: drop key, quick
/// unlock seals and cached thumbnails.
fn forget_open_folder(folder_id: &str) {
    crypto::remove_folder_key(folder_id);
    crate::quick_unlock::remove_target(&format!("folder:{folder_id}"));
    clear_thumbs(folder_id);
}

/// Probe one sealed file's header for its key id, to tell a secret
/// folder's files from vault / per-file-locked ones before calling a
/// folder an orphan. Reads only the first bytes from Telegram.
async fn probe_sealed_key_id(state: &AppState, folder_id: &str) -> Option<String> {
    let file = {
        let conn = state.db.lock().unwrap();
        let id: Option<String> = conn
            .query_row(
                "SELECT id FROM files WHERE folder_id = ?1 AND lower(name) LIKE '%.nxenc' AND remote_id IS NOT NULL ORDER BY date DESC LIMIT 1",
                [folder_id],
                |r| r.get(0),
            )
            .ok();
        id.and_then(|id| db::get_file(&conn, &id).ok().flatten())?
    };
    let (client, peer) = client_and_peer(state, folder_id).await.ok()?;
    let remote_id = file.remote_id? as i32;
    let c = client.clone();
    let msgs = telegram::guarded("folder-lock-probe", OP_TIMEOUT, async move {
        c.get_messages_by_id(peer, &[remote_id]).await
    })
    .await
    .ok()?
    .ok()?;
    let media = msgs.into_iter().next().flatten()?.media()?;
    let mut it = client.iter_download(&media);
    let mut head: Vec<u8> = Vec::new();
    while head.len() < 128 * 1024 {
        match tokio::time::timeout(OP_TIMEOUT, it.next()).await {
            Ok(Ok(Some(chunk))) => {
                if chunk.is_empty() {
                    break;
                }
                head.extend_from_slice(&chunk);
            }
            _ => break,
        }
    }
    let header = format::read_header(&mut std::io::Cursor::new(&head)).ok()?;
    Some(crypto::vault::hex(&header.vault_id))
}

/// True when a sealed file's key id belongs to something else this
/// device knows (the vault, a per-file lock, another folder lock):
/// then the folder is not an orphan secret folder.
fn key_id_is_known_elsewhere(state: &AppState, folder_id: &str, key_hex: &str) -> bool {
    if crypto::known_vault_id().as_deref() == Some(key_hex) {
        return true;
    }
    if let Ok(bytes) = crypto::vault::unhex16(key_hex) {
        if crate::crypto::file_lock::is_known_file_lock_id(&bytes) {
            return true;
        }
        let locks = locks().lock().unwrap();
        if locks.iter().any(|(f, id)| f != folder_id && *id == bytes) {
            return true;
        }
    }
    // Note: crypto_files.vault_id holds the folder lock id for secret
    // files this device recorded, so it must NOT count as "known
    // elsewhere" — that would suppress a real orphan.
    let _ = state;
    false
}

/// Sync one folder's lock state with Telegram and apply the decision
/// (folder_lock_core::decide). `explicit` = the UI asked (entry /
/// preview / its once-a-minute re-ask): re-check after 45 s even for
/// a plain folder, so a lock created on another device while this
/// app stays open is rediscovered. The background sweep uses the
/// longer plain-folder interval. Never errors to the caller for a
/// network failure: the last known state is returned and the next
/// sweep retries.
async fn sync_folder(state: &AppState, folder_id: &str, force: bool, explicit: bool) -> Option<FolderLockInfo> {
    if matches!(folder_id, "recent" | "favorites" | "saved") {
        return None;
    }
    let (is_channel, local, mut sealed_rows, mut plain_rows) = {
        let conn = state.db.lock().unwrap();
        let kind = db::get_folder_v1(&conn, folder_id)
            .ok()
            .flatten()
            .map(|f| f.base.kind)
            .unwrap_or_default();
        let local = load_record(&conn, folder_id);
        let (s, p) = file_counts(&conn, folder_id);
        (kind == "channel", local, s, p)
    };
    if !is_channel {
        let conn = state.db.lock().unwrap();
        return info_for(&conn, folder_id);
    }
    let known_or_sealed = local.is_some() || sealed_rows > 0 || orphans().lock().unwrap().contains_key(folder_id);
    let fresh = if explicit {
        checked()
            .lock()
            .unwrap()
            .get(folder_id)
            .is_some_and(|t| t.elapsed() < SYNC_FRESH_KNOWN)
    } else {
        sync_is_fresh(folder_id, known_or_sealed)
    };
    if !force && fresh {
        let conn = state.db.lock().unwrap();
        return info_for(&conn, folder_id);
    }
    // Claim the slot before the network work so overlapping checks
    // (home list + entry + sweep) share one discovery.
    mark_checked(folder_id);

    let suspicious = known_or_sealed;
    let discovered = match discover(state, folder_id, suspicious, suspicious || explicit || force).await {
        Ok(d) => d,
        Err(e) => {
            // Flood / offline: back off, keep the last known state.
            crate::app_log::warn(&format!("folder lock sync failed: {e}"));
            let conn = state.db.lock().unwrap();
            return info_for(&conn, folder_id);
        }
    };
    let remote = discovered.remote;

    // A folder never listed on this device has no rows: list it once
    // when the answer matters (explicit entry/preview, a known lock
    // whose synced count disagrees, or sealed files may be hiding
    // behind an orphan verdict). The listing stays hidden while
    // locked; it only makes rows + count real.
    let count_disagrees = local
        .as_ref()
        .is_some_and(|(rec, _, _)| rec.file_count != sealed_rows);
    if sealed_rows + plain_rows == 0 && (explicit || count_disagrees) {
        if state.telegram.refresh_files(&state.db, folder_id).await.is_ok() {
            let conn = state.db.lock().unwrap();
            (sealed_rows, plain_rows) = file_counts(&conn, folder_id);
        }
    }

    // Counts for the decision: rows this device has listed. A folder
    // never listed here has none — the About/record count still
    // reports on the card, and adopting a lock lists the folder once
    // (below) so the rows and count become real.
    let local_lock = local.as_ref().map(|(rec, msg, status)| LocalLock {
        lock_id: rec.lock_id.clone(),
        rev: rec.rev,
        updated_at: rec.updated_at,
        remote_msg_id: *msg,
        removing: status == "removing",
        same_as_remote: match &remote {
            Some(RemoteLock::Record { rec: r, .. }) => {
                serde_json::to_string(rec).ok() == serde_json::to_string(r).ok()
            }
            _ => false,
        },
    });
    let action = core::decide(local_lock.as_ref(), remote.as_ref(), sealed_rows > 0, plain_rows > 0);

    match action {
        SyncAction::AdoptRemote => {
            if let Some(RemoteLock::Record { rec, msg_id }) = &remote {
                let new_lock = local.as_ref().is_none_or(|(old, _, _)| old.lock_id != rec.lock_id);
                {
                    let conn = state.db.lock().unwrap();
                    if let Err(e) = save_record(&conn, folder_id, rec, Some(*msg_id), "locked") {
                        crate::app_log::warn(&format!("folder lock sync save failed: {e}"));
                    }
                }
                orphans().lock().unwrap().remove(folder_id);
                if new_lock {
                    // Fresh lock from another device: nothing of its
                    // contents may stay visible here, and any quick
                    // unlock sealed for a previous lock is dropped
                    // (fingerprint is per device and re-enabled by
                    // choice after a password unlock).
                    forget_open_folder(folder_id);
                }
                // Migrate a legacy folder: point the About at the
                // record so the next fresh device finds it directly.
                let want = AboutLock {
                    lock_id: rec.lock_id.clone(),
                    msg_id: *msg_id,
                    rev: rec.rev,
                    file_count: rec.file_count,
                };
                if discovered.about.as_ref() != Some(&want) {
                    write_about_pointer(state, folder_id, Some(&want)).await;
                }
                // List the folder once so sealed rows + count are
                // real on this device (the listing itself stays
                // hidden while locked).
                if sealed_rows == 0 && rec.file_count > 0 {
                    let _ = state.telegram.refresh_files(&state.db, folder_id).await;
                }
                crate::app_log::info("folder lock record synced from Telegram");
                notify();
            }
        }
        SyncAction::RemoveLocal => {
            {
                let conn = state.db.lock().unwrap();
                delete_local_lock(&conn, folder_id);
            }
            orphans().lock().unwrap().remove(folder_id);
            forget_open_folder(folder_id);
            crate::app_log::info("folder lock was removed on another device");
            notify();
        }
        SyncAction::RepublishLocal => {
            if let Some((rec, msg, status)) = &local {
                if status != "removing" {
                    // Refresh the synced count while republishing.
                    let mut rec = rec.clone();
                    if sealed_rows > 0 {
                        rec.file_count = sealed_rows;
                    }
                    match publish_record(state, folder_id, &rec, *msg).await {
                        Ok(id) => {
                            let conn = state.db.lock().unwrap();
                            let _ = save_record(&conn, folder_id, &rec, Some(id), "locked");
                            crate::app_log::info("folder lock record republished to Telegram");
                        }
                        Err(e) => {
                            crate::app_log::warn(&format!("folder lock republish failed: {e}"));
                        }
                    }
                }
            }
            orphans().lock().unwrap().remove(folder_id);
        }
        SyncAction::Orphan => {
            // Confirm the sealed files are not vault / per-file-lock
            // files before calling the folder a secret orphan.
            let cached = orphans().lock().unwrap().get(folder_id).cloned().flatten();
            let key_hex = match cached {
                Some(k) => Some(k),
                None => probe_sealed_key_id(state, folder_id).await,
            };
            let elsewhere = key_hex
                .as_deref()
                .is_some_and(|k| key_id_is_known_elsewhere(state, folder_id, k));
            if elsewhere {
                orphans().lock().unwrap().remove(folder_id);
            } else {
                let is_new = !orphans().lock().unwrap().contains_key(folder_id);
                orphans().lock().unwrap().insert(folder_id.to_string(), key_hex);
                if is_new {
                    crate::app_log::warn("sealed files found with no lock record (orphan secret folder)");
                    notify();
                }
            }
        }
        SyncAction::None => {
            if local.is_some() || matches!(remote, Some(RemoteLock::Tombstone { .. })) {
                orphans().lock().unwrap().remove(folder_id);
            }
            // Keep the synced count honest: if this device lists a
            // different sealed count than the record carries, update
            // the metadata (wraps and rev untouched). Any device may
            // do this; concurrent updates carry the same count.
            if let (Some((rec, msg, status)), Some(RemoteLock::Record { .. })) = (&local, &remote) {
                // Throttled: a bulk upload must not edit the record
                // message on every sweep.
                static LAST_COUNT: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
                let due = {
                    let mut last = LAST_COUNT.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap();
                    if last.get(folder_id).is_some_and(|t| t.elapsed() < Duration::from_secs(120)) {
                        false
                    } else {
                        last.insert(folder_id.to_string(), Instant::now());
                        true
                    }
                };
                if due && status != "removing" && rec.file_count != sealed_rows && (sealed_rows + plain_rows > 0 || explicit) {
                    let mut rec = rec.clone();
                    rec.file_count = sealed_rows;
                    if let Ok(id) = publish_record(state, folder_id, &rec, *msg).await {
                        let conn = state.db.lock().unwrap();
                        let _ = save_record(&conn, folder_id, &rec, Some(id), "locked");
                    }
                }
            }
        }
    }
    let conn = state.db.lock().unwrap();
    info_for(&conn, folder_id)
}

/// Sync the lock record with Telegram — learn a lock another device
/// made, pick up a password/recovery change made there (same key,
/// new wraps), and notice a lock that was removed there. The record
/// message in the folder chat is the shared truth; the password
/// itself never leaves a device. Re-asked by the UI at most once a
/// minute; a check older than 45 s always re-discovers, so changes
/// made on another device while this app stays open are picked up.
/// Sync one folder now (preview of a sealed file, rename guard):
/// same re-discovery rule as the UI check.
pub async fn sync_folder_now(state: &AppState, folder_id: &str) -> Option<FolderLockInfo> {
    sync_folder(state, folder_id, false, true).await
}

#[tauri::command]
pub async fn nexa_folder_lock_check(state: State<'_, AppState>, folder_id: String) -> Result<Option<FolderLockInfo>, String> {
    Ok(sync_folder(&state, &folder_id, false, true).await)
}

/// Background sweep: re-check due folders against Telegram so lock
/// state converges on every device without a restart or a UI ask,
/// and re-read the folder list now and then so a folder created /
/// renamed / deleted on another device appears / updates / goes.
/// Staggered (a few folders per tick) to stay far from flood limits.
async fn sync_sweep(app: &AppHandle) {
    static LAST_LIST: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
    static LAST_GEN: OnceLock<Mutex<u64>> = OnceLock::new();
    let Some(state) = app.try_state::<AppState>() else { return };
    if crate::accounts::is_switching() {
        return;
    }
    // Account switch: the DB (and its locks) changed under us.
    let acct_gen = crate::accounts::generation();
    {
        let mut last = LAST_GEN.get_or_init(|| Mutex::new(acct_gen)).lock().unwrap();
        if *last != acct_gen {
            *last = acct_gen;
            checked().lock().unwrap().clear();
            orphans().lock().unwrap().clear();
            let conn = state.db.lock().unwrap();
            reload_cache(&conn);
        }
    }
    if !state.telegram.is_authorized().await.unwrap_or(false) {
        return;
    }
    // Folder list (create / rename / delete elsewhere), occasionally.
    let list_due = {
        let mut last = LAST_LIST.get_or_init(|| Mutex::new(None)).lock().unwrap();
        if last.is_none_or(|t| t.elapsed() >= FOLDER_LIST_EVERY) {
            *last = Some(Instant::now());
            true
        } else {
            false
        }
    };
    if list_due {
        match state.telegram.refresh_folders(&state.db).await {
            Ok(_) => {
                // Pruned folders lose their lock rows in db.rs;
                // reconcile the cache and tell the UI to re-list.
                {
                    let conn = state.db.lock().unwrap();
                    reload_cache(&conn);
                }
                let _ = app.emit("drive-changed", serde_json::json!({ "folders": [] }));
                notify();
            }
            Err(e) => crate::app_log::warn(&format!("folder list refresh failed: {e}")),
        }
    }
    // Due folders: known locks / sealed folders first.
    let mut due: Vec<(u8, String)> = {
        let conn = state.db.lock().unwrap();
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT f.id,
                    EXISTS(SELECT 1 FROM folder_locks l WHERE l.folder_id = f.id),
                    EXISTS(SELECT 1 FROM files x WHERE x.folder_id = f.id AND lower(x.name) LIKE '%.nxenc')
             FROM folders f WHERE f.kind = 'channel'",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, i64>(2)? != 0))
            }) {
                for row in rows.flatten() {
                    let (id, known, sealed) = row;
                    if !sync_is_fresh(&id, known || sealed) {
                        out.push((if known || sealed { 0 } else { 1 }, id));
                    }
                }
            }
        }
        out
    };
    due.sort();
    for (_, folder_id) in due.into_iter().take(3) {
        sync_folder(&state, &folder_id, false, false).await;
        // Caption sync for a folder open right now (renames made on
        // another device while this one sits unlocked).
        if crypto::folder_key_unlocked(&folder_id) {
            sync_secret_captions(&state, &folder_id, false).await;
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
    }
}

/* ------------------------------------------- sealed name captions */

/// Lines of a split-file caption that must survive a caption rewrite
/// (the part marker + manifest; never the human name line).
fn split_lines(caption: &str) -> Vec<String> {
    caption
        .lines()
        .filter(|l| l.contains("#nexasplit") || l.trim_start().starts_with("parts="))
        .map(|l| l.to_string())
        .collect()
}

/// The caption a secret-folder file should carry: the sealed
/// name/dir line, plus any split-file manifest lines.
fn secret_caption_text(cap: &SecretCaption, key: &format::Key32, lock_id: &str, msg_id: i64, old_caption: &str) -> Option<String> {
    if cap.is_empty() {
        return None;
    }
    let line = cap.seal_line(key, lock_id, msg_id).ok()?;
    let mut lines = vec![line];
    lines.extend(split_lines(old_caption));
    Some(lines.join("\n"))
}

/// What this device knows about one secret file's name/dir.
fn local_caption(conn: &rusqlite::Connection, file_id: &str) -> SecretCaption {
    let display: Option<String> = conn
        .query_row("SELECT display_name FROM files WHERE id = ?1", [file_id], |r| r.get(0))
        .ok()
        .flatten();
    let orig: Option<String> = conn
        .query_row("SELECT orig_name FROM crypto_files WHERE file_id = ?1", [file_id], |r| r.get(0))
        .ok();
    let dir: Option<String> = conn
        .query_row("SELECT dir FROM file_dirs WHERE file_id = ?1", [file_id], |r| r.get(0))
        .ok()
        .filter(|d: &String| !d.is_empty());
    SecretCaption { name: display.or(orig), dir }
}

/// Apply one decrypted caption locally: display name, the recorded
/// original name (so the name map shows it without a preview) and
/// the sub-folder path.
fn apply_caption(conn: &rusqlite::Connection, file_id: &str, cap: &SecretCaption) {
    if let Some(name) = cap.name.as_deref().filter(|n| !n.is_empty()) {
        let _ = db::rename_file_row(conn, file_id, name);
        let _ = conn.execute(
            "UPDATE crypto_files SET orig_name = ?1 WHERE file_id = ?2",
            rusqlite::params![name, file_id],
        );
    }
    match cap.dir.as_deref().filter(|d| !d.is_empty()) {
        Some(dir) => {
            let _ = conn.execute(
                "INSERT INTO file_dirs (file_id, dir) VALUES (?1, ?2)
                 ON CONFLICT(file_id) DO UPDATE SET dir = excluded.dir",
                rusqlite::params![file_id, dir],
            );
        }
        // A full caption (name present) states the dir exactly: no
        // dir means the file sits at the root on every device.
        None if cap.name.is_some() => {
            let _ = conn.execute("DELETE FROM file_dirs WHERE file_id = ?1", [file_id]);
        }
        None => {}
    }
}

/// Two-way name/dir sync for an unlocked secret folder, through the
/// sealed captions on the messages themselves:
///
/// * a sealed caption from another device is applied here, so names
///   and sub-folders show after unlock without previewing each file;
/// * a name/dir only this device knows (a rename, an upload into a
///   sub-folder, a legacy file with no caption yet) is written as a
///   sealed caption, so every other device learns it;
/// * a plain caption carrying the real name (an older app's rename)
///   is replaced with the sealed form, so the name stops leaking.
///
/// Bounded to the newest 1000 messages, like a folder refresh, and
/// throttled per folder. Runs on unlock and from the sweep while the
/// folder stays open.
async fn sync_secret_captions(state: &AppState, folder_id: &str, force: bool) {
    static LAST: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    {
        let mut last = LAST.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap();
        if !force && last.get(folder_id).is_some_and(|t| t.elapsed() < Duration::from_secs(120)) {
            return;
        }
        last.insert(folder_id.to_string(), Instant::now());
    }
    let Some((key, key_id)) = crypto::folder_key(folder_id) else { return };
    let lock_id = crypto::vault::hex(&key_id);
    let Ok((client, peer)) = client_and_peer(state, folder_id).await else { return };
    let fid = folder_id.to_string();
    let messages = telegram::guarded("folder-lock-captions", Duration::from_secs(120), async move {
        let mut it = client.iter_messages(peer).limit(1000);
        let mut out = Vec::new();
        while let Some(m) = it.next().await? {
            if let Some(f) = telegram::file_from_message(&fid, &m) {
                out.push((f, m.text().to_string()));
            }
        }
        Ok::<_, grammers_client::InvocationError>(out)
    })
    .await;
    let messages = match messages {
        Ok(Ok(list)) => list,
        _ => return,
    };
    let mut changed = false;
    // Caption writes per pass are capped: migrating a large legacy
    // folder must not flood Telegram with a thousand edits at once.
    // The sweep continues the migration while the folder stays open,
    // and every later unlock picks it up again.
    let mut writes = 0usize;
    for (file, caption) in messages {
        let Some(msg_id) = file.remote_id else { continue };
        if !crypto::is_protected_name(&file.name) {
            continue;
        }
        // Remote sealed caption wins: it is the shared truth.
        if let Some(cap) = SecretCaption::open_caption(&caption, &key, &lock_id, msg_id) {
            let conn = state.db.lock().unwrap();
            let before = local_caption(&conn, &file.id);
            let effective = SecretCaption {
                name: cap.name.clone().or_else(|| before.name.clone()),
                dir: cap.dir.clone(),
            };
            if before != effective {
                apply_caption(&conn, &file.id, &cap);
                changed = true;
            }
            continue;
        }
        // No readable sealed caption: publish what this device knows,
        // and scrub a plain-name caption an older app left behind.
        let local = {
            let conn = state.db.lock().unwrap();
            local_caption(&conn, &file.id)
        };
        let plain_leak = !caption.trim().is_empty()
            && !SecretCaption::caption_has_sealed_line(&caption)
            && split_lines(&caption).len() < caption.lines().filter(|l| !l.trim().is_empty()).count();
        if local.is_empty() && !plain_leak {
            continue;
        }
        let cap = if local.is_empty() {
            // Only the leak to scrub; keep the name it carried.
            let name = caption
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.contains("#nexasplit") && !l.starts_with("parts=") && !l.starts_with('📁'))
                .map(|l| l.to_string());
            SecretCaption { name, dir: None }
        } else {
            local
        };
        if writes >= 25 {
            continue;
        }
        if let Some(text) = secret_caption_text(&cap, &key, &lock_id, msg_id, &caption) {
            if text != caption {
                writes += 1;
                match state.telegram.set_message_caption(&state.db, folder_id, msg_id as i32, &text).await {
                    Ok(()) => changed = true,
                    Err(e) => crate::app_log::warn(&format!("secret caption not saved: {e}")),
                }
            }
        }
    }
    if changed {
        notify();
        if let Some(app) = APP.get() {
            let _ = app.emit("drive-changed", serde_json::json!({ "folders": [folder_id] }));
        }
    }
}

/// Rename a file inside a secret folder: the new name is stored
/// locally and as a sealed caption on the message, so it reaches
/// every device after unlock and the plain name never reaches
/// Telegram (the old rename put it in the caption in clear text).
/// The folder must be unlocked — a locked folder's files cannot be
/// renamed, just as they cannot be viewed.
pub async fn rename_secret_file(state: &AppState, file_id: &str, new_name: &str) -> Result<bool, String> {
    let file = {
        let conn = state.db.lock().unwrap();
        db::get_file(&conn, file_id)?.ok_or("File not found in the local index.")?
    };
    if !is_locked_folder(&file.folder_id) {
        // Locked on another device and not discovered here yet: sync
        // before deciding, so the plain name never reaches a caption.
        if crypto::is_protected_name(&file.name) {
            if let Some(info) = sync_folder_now(state, &file.folder_id).await {
                if info.orphan {
                    return Err(ORPHAN_MSG.to_string());
                }
            }
        }
        if !is_locked_folder(&file.folder_id) {
            return Ok(false);
        }
    }
    if is_folder_hidden(&file.folder_id) {
        return Err(LOCKED_FOLDER_MSG.to_string());
    }
    let (key, key_id) = crypto::folder_key(&file.folder_id).ok_or(LOCKED_FOLDER_MSG)?;
    let lock_id = crypto::vault::hex(&key_id);
    let dir = {
        let conn = state.db.lock().unwrap();
        db::rename_file_row(&conn, file_id, new_name)?;
        let _ = conn.execute(
            "UPDATE crypto_files SET orig_name = ?1 WHERE file_id = ?2",
            rusqlite::params![new_name, file_id],
        );
        conn.query_row("SELECT dir FROM file_dirs WHERE file_id = ?1", [file_id], |r| r.get::<_, String>(0))
            .ok()
            .filter(|d| !d.is_empty())
    };
    if let Some(msg_id) = file.remote_id {
        // Preserve a split-file manifest already on the message.
        let old_caption = match client_and_peer(state, &file.folder_id).await {
            Ok((client, peer)) => {
                let c = client.clone();
                telegram::guarded("folder-lock-rename-read", OP_TIMEOUT, async move {
                    c.get_messages_by_id(peer, &[msg_id as i32]).await
                })
                .await
                .ok()
                .and_then(|r| r.ok())
                .and_then(|msgs| msgs.into_iter().next().flatten())
                .map(|m| m.text().to_string())
                .unwrap_or_default()
            }
            Err(_) => String::new(),
        };
        let cap = SecretCaption { name: Some(new_name.to_string()), dir };
        if let Some(text) = secret_caption_text(&cap, &key, &lock_id, msg_id, &old_caption) {
            // Offline is not fatal: the caption sweep republishes the
            // local name the next time the folder is open online.
            if let Err(e) = state.telegram.set_message_caption(&state.db, &file.folder_id, msg_id as i32, &text).await {
                crate::app_log::warn(&format!("secret rename caption not saved yet: {e}"));
            }
        }
    }
    notify();
    Ok(true)
}

/// The folder was deleted (here or, via prune, elsewhere): forget
/// every local trace of its lock.
pub fn forget_folder(state: &AppState, folder_id: &str) {
    {
        let conn = state.db.lock().unwrap();
        delete_local_lock(&conn, folder_id);
    }
    orphans().lock().unwrap().remove(folder_id);
    checked().lock().unwrap().remove(folder_id);
    forget_open_folder(folder_id);
    notify();
}

/* --------------------------------------------------------- commands */

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LockResult {
    pub recovery_code: String,
    pub queued: i64,
    pub info: Option<FolderLockInfo>,
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("background task failed: {e}"))?
}

fn check_folder_kind(folder_id: &str) -> Result<(), String> {
    if matches!(folder_id, "recent" | "favorites") {
        return Err("This is a view, not a folder.".to_string());
    }
    Ok(())
}

/// Lock a folder with a password. Returns the recovery code (shown once)
/// and how many existing files will be re-encrypted.
#[tauri::command]
pub async fn nexa_folder_lock(
    state: State<'_, AppState>,
    folder_id: String,
    password: String,
    confirm: String,
) -> Result<LockResult, String> {
    check_folder_kind(&folder_id)?;
    core::check_password(&password, &confirm)?;
    if is_locked_folder(&folder_id) {
        return Err("This folder is already locked.".to_string());
    }
    {
        let conn = state.db.lock().unwrap();
        match db::get_folder_v1(&conn, &folder_id)? {
            None => {
                return Err("That folder was not found. Refresh the folder list and try again.".to_string());
            }
            // A secret folder is private by definition: a public
            // channel would expose its (encrypted) messages and the
            // lock record to anyone with the link.
            Some(f) if f.is_public => {
                return Err("This folder is public. Make it private first, then lock it with a password.".to_string());
            }
            Some(_) => {}
        }
    }
    // Another device may have locked it already (fresh sync, every
    // route). An orphan folder must not be locked over: a new key
    // would leave its sealed files unreadable forever.
    if let Some(info) = sync_folder(&state, &folder_id, true, true).await {
        if info.orphan {
            return Err(ORPHAN_MSG.to_string());
        }
        return Err("This folder was already locked on another device. Unlock it with that password.".to_string());
    }
    let vault = crypto::unlocked_key().map(|(k, id)| (k, crypto::vault::hex(&id)));
    let (mut rec, key, code) = blocking(move || {
        LockRecord::create(&password, vault.as_ref().map(|(k, id)| (k, id.as_str())), KdfParams::DEFAULT, telegram::now_unix())
    })
    .await?;
    {
        let conn = state.db.lock().unwrap();
        let (sealed, plain) = file_counts(&conn, &folder_id);
        rec.file_count = sealed + plain;
    }
    // The record reaches Telegram before anything is encrypted.
    let msg = publish_record(&state, &folder_id, &rec, None).await?;
    {
        let conn = state.db.lock().unwrap();
        save_record(&conn, &folder_id, &rec, Some(msg), "locked")?;
    }
    pending_relock().lock().unwrap().remove(&folder_id);
    crypto::add_folder_key(&folder_id, rec.id_bytes()?, key);
    mark_checked(&folder_id);
    orphans().lock().unwrap().remove(&folder_id);
    clear_thumbs(&folder_id);
    let queued = queue_jobs(&state, &folder_id, "encrypt").await?;
    crate::app_log::info(&format!("folder locked; {queued} file(s) to encrypt"));
    wake().notify_one();
    notify();
    let conn = state.db.lock().unwrap();
    Ok(LockResult { recovery_code: code, queued, info: info_for(&conn, &folder_id) })
}

/// Unlock a locked folder: `method` = "password" | "recovery", plus
/// OPTIONAL "system" fingerprint where the device has one and the user
/// turned it on (owner 2026-12-19). Never required, no device-lock
/// activation prompt, no PIN / vault route.
#[tauri::command]
pub async fn nexa_folder_unlock(
    app: AppHandle,
    state: State<'_, AppState>,
    folder_id: String,
    method: String,
    secret: Option<String>,
) -> Result<Option<FolderLockInfo>, String> {
    // Pick up a lock / password change / removal made on another
    // device first (re-discovery at most every 45 s, and once more
    // below if the password is refused).
    let info = sync_folder(&state, &folder_id, false, true).await;
    if info.as_ref().is_some_and(|i| i.orphan) {
        return Err(ORPHAN_MSG.to_string());
    }
    let rec = {
        let conn = state.db.lock().unwrap();
        load_record(&conn, &folder_id).map(|(r, _, _)| r).ok_or("This folder is not locked.")?
    };
    let secret = secret.unwrap_or_default();
    // v1.0.15 (item 16): 3 wrong passwords (password or recovery code)
    // lock the folder for 2 minutes. The wait survives a restart
    // (folder_lock_attempts); a correct password is still required
    // after it.
    let secret_method = matches!(method.as_str(), "password" | "recovery");
    if secret_method {
        let remaining = {
            let conn = state.db.lock().unwrap();
            lockout_remaining(&conn, &folder_id)
        };
        if remaining > 0 {
            return Err(format!("FOLDER_LOCKOUT:{remaining}"));
        }
    }
    let mut rec = rec;
    let mut opened = match method.as_str() {
        "password" => {
            let r = rec.clone();
            let secret = secret.clone();
            blocking(move || r.open_password(&secret)).await
        }
        "recovery" => {
            let r = rec.clone();
            let secret = secret.clone();
            blocking(move || r.open_recovery(&secret)).await
        }
        "system" => crate::quick_unlock::open_target_system(&app, &format!("folder:{folder_id}"), "open your secret folder").await,
        _ => Err("This folder opens with its password or recovery key.".to_string()),
    };
    if opened.is_err() && secret_method {
        // The password may have been changed on another device seconds
        // ago, inside the 45 s freshness window: force one re-sync and
        // retry with the newer record before counting a failure.
        sync_folder(&state, &folder_id, true, true).await;
        let fresh = {
            let conn = state.db.lock().unwrap();
            load_record(&conn, &folder_id).map(|(r, _, _)| r)
        };
        if let Some(fresh) = fresh.filter(|f| f.rev != rec.rev || f.lock_id != rec.lock_id) {
            rec = fresh;
            opened = match method.as_str() {
                "password" => {
                    let r = rec.clone();
                    let secret = secret.clone();
                    blocking(move || r.open_password(&secret)).await
                }
                _ => {
                    let r = rec.clone();
                    let secret = secret.clone();
                    blocking(move || r.open_recovery(&secret)).await
                }
            };
        }
    }
    let key = match opened {
        Ok(k) => k,
        Err(e) => {
            if secret_method {
                let triggered = {
                    let conn = state.db.lock().unwrap();
                    record_failed_attempt(&conn, &folder_id)
                };
                notify(); // the dialog shows the tries left / countdown
                if triggered > 0 {
                    return Err(format!("FOLDER_LOCKOUT:{triggered}"));
                }
            }
            return Err(e);
        }
    };
    if secret_method {
        let conn = state.db.lock().unwrap();
        clear_lockout(&conn, &folder_id);
    }
    if core::folder_check(&key) != rec.check {
        crate::quick_unlock::remove_target(&format!("folder:{folder_id}"));
        return Err("Quick unlock no longer matches this folder. Use its password.".to_string());
    }
    pending_relock().lock().unwrap().remove(&folder_id);
    crypto::add_folder_key(&folder_id, rec.id_bytes()?, key);
    wake().notify_one();
    notify();
    // Names / sub-folders from other devices (sealed captions) land
    // in the background; the folder opens at once.
    if let Some(app) = APP.get().cloned() {
        let fid = folder_id.clone();
        tauri::async_runtime::spawn(async move {
            if let Some(state) = app.try_state::<AppState>() {
                sync_secret_captions(&state, &fid, true).await;
            }
        });
    }
    let conn = state.db.lock().unwrap();
    Ok(info_for(&conn, &folder_id))
}

#[tauri::command]
pub async fn nexa_folder_relock(state: State<'_, AppState>, folder_id: String) -> Result<Option<FolderLockInfo>, String> {
    request_relock(&state, &folder_id);
    let conn = state.db.lock().unwrap();
    Ok(info_for(&conn, &folder_id))
}

/// Keeps an open locked folder from relocking while it is in use.
#[tauri::command]
pub async fn nexa_folder_touch(folder_id: String) -> Result<(), String> {
    crypto::touch_folder_key(&folder_id);
    Ok(())
}

fn unlocked_folder_key(folder_id: &str) -> Result<format::Key32, String> {
    crypto::folder_key(folder_id)
        .map(|(k, _)| k)
        .ok_or_else(|| "Unlock the folder first.".to_string())
}

/// New folder password (folder must be unlocked — e.g. right after a
/// recovery-code unlock). Files are not re-encrypted (same key).
#[tauri::command]
pub async fn nexa_folder_change_password(
    state: State<'_, AppState>,
    folder_id: String,
    password: String,
    confirm: String,
) -> Result<Option<FolderLockInfo>, String> {
    core::check_password(&password, &confirm)?;
    let key = unlocked_folder_key(&folder_id)?;
    let (rec, msg, status) = {
        let conn = state.db.lock().unwrap();
        load_record(&conn, &folder_id).ok_or("This folder is not locked.")?
    };
    let rec = blocking(move || {
        let mut rec = rec;
        rec.set_password(&key, &password, KdfParams::DEFAULT, telegram::now_unix())?;
        Ok(rec)
    })
    .await?;
    let msg = publish_record(&state, &folder_id, &rec, msg).await?;
    let conn = state.db.lock().unwrap();
    save_record(&conn, &folder_id, &rec, Some(msg), &status)?;
    notify();
    Ok(info_for(&conn, &folder_id))
}

/// New recovery code for an unlocked folder (old code stops working).
#[tauri::command]
pub async fn nexa_folder_new_recovery(state: State<'_, AppState>, folder_id: String) -> Result<String, String> {
    let key = unlocked_folder_key(&folder_id)?;
    let (rec, msg, status) = {
        let conn = state.db.lock().unwrap();
        load_record(&conn, &folder_id).ok_or("This folder is not locked.")?
    };
    let (rec, code) = blocking(move || {
        let mut rec = rec;
        let code = rec.new_recovery(&key, KdfParams::DEFAULT, telegram::now_unix())?;
        Ok((rec, code))
    })
    .await?;
    let msg = publish_record(&state, &folder_id, &rec, msg).await?;
    let conn = state.db.lock().unwrap();
    save_record(&conn, &folder_id, &rec, Some(msg), &status)?;
    notify();
    Ok(code)
}

/// Add the vault as an unlock route for an unlocked folder.
#[tauri::command]
pub async fn nexa_folder_add_vault_route(state: State<'_, AppState>, folder_id: String) -> Result<Option<FolderLockInfo>, String> {
    return Err("Secret folders open with their password or recovery key.".to_string());
    let key = unlocked_folder_key(&folder_id)?;
    let (vk, vid) = crypto::unlocked_key().ok_or("Unlock the encryption vault first.")?;
    let (mut rec, msg, status) = {
        let conn = state.db.lock().unwrap();
        load_record(&conn, &folder_id).ok_or("This folder is not locked.")?
    };
    rec.vault = Some(core::wrap_for_vault(&key, &rec.lock_id, &vk, &crypto::vault::hex(&vid))?);
    let msg = publish_record(&state, &folder_id, &rec, msg).await?;
    let conn = state.db.lock().unwrap();
    save_record(&conn, &folder_id, &rec, Some(msg), &status)?;
    notify();
    Ok(info_for(&conn, &folder_id))
}

/// Quick unlock for this folder on this device (folder must be unlocked).
#[tauri::command]
pub async fn nexa_folder_quick_enable(
    app: AppHandle,
    state: State<'_, AppState>,
    folder_id: String,
    system: bool,
    pin: Option<String>,
) -> Result<Option<FolderLockInfo>, String> {
    if pin.is_some() || !system {
        return Err("Secret folders open with their password or recovery key.".to_string());
    }
    let key = unlocked_folder_key(&folder_id)?;
    if system {
        crate::quick_unlock::confirm_system(&app, "turn on quick unlock for this folder").await?;
    }
    crate::quick_unlock::seal_target(&format!("folder:{folder_id}"), &key, system, pin).await?;
    let conn = state.db.lock().unwrap();
    Ok(info_for(&conn, &folder_id))
}

#[tauri::command]
pub async fn nexa_folder_quick_disable(state: State<'_, AppState>, folder_id: String) -> Result<Option<FolderLockInfo>, String> {
    crate::quick_unlock::remove_target(&format!("folder:{folder_id}"));
    let conn = state.db.lock().unwrap();
    Ok(info_for(&conn, &folder_id))
}

/// Take the lock off: decrypt the files back (same careful steps), then
/// remove the record. The folder must be unlocked.
#[tauri::command]
pub async fn nexa_folder_remove_lock(state: State<'_, AppState>, folder_id: String) -> Result<Option<FolderLockInfo>, String> {
    unlocked_folder_key(&folder_id)?;
    {
        let conn = state.db.lock().unwrap();
        // Unfinished encryption jobs are dropped: their plain originals
        // were never deleted (deletion is the very last step).
        conn.execute(
            "DELETE FROM folder_lock_jobs WHERE folder_id = ?1 AND direction = 'encrypt' AND stage NOT IN ('uploaded')",
            [&folder_id],
        )
        .map_err(|e| e.to_string())?;
        conn.execute("UPDATE folder_locks SET status = 'removing', updated_at = ?2 WHERE folder_id = ?1", rusqlite::params![folder_id, now()])
            .map_err(|e| e.to_string())?;
    }
    let queued = queue_jobs(&state, &folder_id, "decrypt").await?;
    crate::app_log::info(&format!("folder lock removal started; {queued} file(s) to decrypt"));
    wake().notify_one();
    notify();
    let conn = state.db.lock().unwrap();
    Ok(info_for(&conn, &folder_id))
}

/// Failed steps go back to the queue.
#[tauri::command]
pub async fn nexa_folder_lock_retry(state: State<'_, AppState>, folder_id: String) -> Result<Option<FolderLockInfo>, String> {
    {
        let conn = state.db.lock().unwrap();
        conn.execute(
            "UPDATE folder_lock_jobs SET stage = CASE WHEN new_msg_id IS NOT NULL THEN 'uploaded' ELSE 'pending' END,
                 attempts = 0, error = NULL, updated_at = ?2
             WHERE folder_id = ?1 AND stage = 'failed'",
            rusqlite::params![folder_id, now()],
        )
        .map_err(|e| e.to_string())?;
    }
    wake().notify_one();
    notify();
    let conn = state.db.lock().unwrap();
    Ok(info_for(&conn, &folder_id))
}

/* ------------------------------------------------------------- jobs */

/// Every file in the folder that needs work: plain files to encrypt, or
/// this folder's sealed files to decrypt. Reads the whole chat (not only
/// the newest 1000 messages the folder view keeps).
async fn queue_jobs(state: &AppState, folder_id: &str, direction: &str) -> Result<i64, String> {
    let (client, peer) = client_and_peer(state, folder_id).await?;
    let fid = folder_id.to_string();
    let files = telegram::guarded("folder-lock-scan", Duration::from_secs(600), async move {
        let mut it = client.iter_messages(peer);
        let mut out = Vec::new();
        while let Some(m) = it.next().await? {
            if let Some(f) = telegram::file_from_message(&fid, &m) {
                out.push((f, m.text().to_string()));
            }
        }
        Ok::<_, grammers_client::InvocationError>(out)
    })
    .await?
    .map_err(|e| format!("could not read the folder: {e}"))?;
    let lock_hex = locks().lock().unwrap().get(folder_id).map(|b| crypto::vault::hex(b)).unwrap_or_default();
    let conn = state.db.lock().unwrap();
    let mut queued = 0;
    for (f, text) in files {
        // A > 2 GB file in parts: remember its part list so the parts
        // are removed together with the original (split_files.rs).
        crate::split_files::note_caption(&conn, &f.id, &text);
        let Some(msg) = f.remote_id else { continue };
        let sealed = crypto::is_protected_name(&f.name);
        let want = match direction {
            "encrypt" => !sealed,
            _ => {
                // Only files sealed with this folder's key (vault files stay).
                let vid: Option<Option<String>> = conn
                    .query_row("SELECT vault_id FROM crypto_files WHERE file_id = ?1", [&f.id], |r| r.get(0))
                    .ok();
                sealed && vid.flatten().is_none_or(|v| v == lock_hex)
            }
        };
        if !want {
            continue;
        }
        // Keep the row so downloads work, then add the job once.
        let _ = if db::get_file(&conn, &f.id)?.is_none() { db::upsert_file(&conn, &f) } else { Ok(()) };
        let n = conn
            .execute(
                "INSERT INTO folder_lock_jobs (id, folder_id, direction, file_id, src_msg_id, orig_name, stage, created_at, updated_at)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?7
                 WHERE NOT EXISTS (SELECT 1 FROM folder_lock_jobs WHERE file_id = ?4 AND direction = ?3 AND stage <> 'done')",
                rusqlite::params![uuid::Uuid::new_v4().to_string(), folder_id, direction, f.id, msg, f.name, now()],
            )
            .map_err(|e| e.to_string())?;
        queued += n as i64;
    }
    Ok(queued)
}

#[derive(Debug, Clone)]
struct Job {
    id: String,
    folder_id: String,
    direction: String,
    file_id: String,
    src_msg_id: i64,
    stage: String,
    sealed_path: Option<String>,
    sealed_size: Option<i64>,
    upload_transfer_id: Option<String>,
    new_msg_id: Option<i64>,
    attempts: i64,
}

fn next_jobs(conn: &rusqlite::Connection) -> Vec<Job> {
    conn.prepare(
        "SELECT id, folder_id, direction, file_id, src_msg_id, stage, sealed_path, sealed_size, upload_transfer_id, new_msg_id, attempts
         FROM folder_lock_jobs WHERE stage NOT IN ('done', 'failed') ORDER BY created_at LIMIT 50",
    )
    .and_then(|mut st| {
        st.query_map([], |r| {
            Ok(Job {
                id: r.get(0)?,
                folder_id: r.get(1)?,
                direction: r.get(2)?,
                file_id: r.get(3)?,
                src_msg_id: r.get(4)?,
                stage: r.get(5)?,
                sealed_path: r.get(6)?,
                sealed_size: r.get(7)?,
                upload_transfer_id: r.get(8)?,
                new_msg_id: r.get(9)?,
                attempts: r.get(10)?,
            })
        })?
        .collect()
    })
    .unwrap_or_default()
}

fn set_stage(db: &Db, job: &str, stage: &str) {
    let conn = db.lock().unwrap();
    let _ = conn.execute(
        "UPDATE folder_lock_jobs SET stage = ?2, error = NULL, updated_at = ?3 WHERE id = ?1",
        rusqlite::params![job, stage, now()],
    );
}

fn fail(db: &Db, job: &Job, err: &str) {
    let attempts = job.attempts + 1;
    let stage = if attempts >= MAX_ATTEMPTS { "failed" } else { job.stage.as_str() };
    let conn = db.lock().unwrap();
    let _ = conn.execute(
        "UPDATE folder_lock_jobs SET attempts = ?2, error = ?3, stage = ?4, updated_at = ?5 WHERE id = ?1",
        rusqlite::params![job.id, attempts, err, stage, now()],
    );
    crate::app_log::warn(&format!("folder lock job step failed ({}): {err}", job.stage));
}

static RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

async fn run_jobs(app: &AppHandle) {
    if RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let Some(state) = app.try_state::<AppState>() else {
        RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        return;
    };
    let db = Arc::clone(&state.db);
    let jobs = {
        let conn = db.lock().unwrap();
        next_jobs(&conn)
    };
    let mut changed = false;
    for job in jobs {
        // Every step needs the folder key (sealing or reading sealed files).
        if !crypto::folder_key_unlocked(&job.folder_id) {
            continue;
        }
        // Failures wait a little longer each time.
        if job.attempts > 0 {
            let last: i64 = {
                let conn = db.lock().unwrap();
                conn.query_row("SELECT updated_at FROM folder_lock_jobs WHERE id = ?1", [&job.id], |r| r.get(0)).unwrap_or(0)
            };
            if now() - last < (15 * job.attempts).min(300) {
                continue;
            }
        }
        changed = true;
        if let Err(e) = step(app, &state, &job).await {
            fail(&db, &job, &e);
        }
    }
    finish_removals(&state).await;
    if changed {
        notify();
    }
    RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
}

fn work_dir(folder_id: &str, job: &str) -> Result<PathBuf, String> {
    let d = WORK.get().ok_or("Locked folders are still starting.")?.join(safe(folder_id)).join(safe(job));
    std::fs::create_dir_all(&d).map_err(|e| format!("could not create a work folder: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(w) = WORK.get() {
            let _ = std::fs::set_permissions(w, std::fs::Permissions::from_mode(0o700));
        }
    }
    Ok(d)
}

fn new_transfer(name: &str, kind: &str, size: i64, source: Option<String>, file_id: Option<String>) -> Transfer {
    Transfer {
        id: uuid::Uuid::new_v4().to_string(),
        name: name.to_string(),
        kind: kind.to_string(),
        progress: 0.0,
        status: "active".to_string(),
        size,
        speed_bps: 0,
        source_path: source,
        file_id,
        error: None,
    }
}

/// Download the job's source file into its work folder (shown in
/// Transfers as a download row).
async fn fetch_source(app: &AppHandle, state: &AppState, job: &Job, dir: &Path) -> Result<PathBuf, String> {
    let file = {
        let conn = state.db.lock().unwrap();
        db::get_file(&conn, &job.file_id)?.ok_or("The file is no longer in the folder list.")?
    };
    let dest = dir.join(if job.direction == "encrypt" { "plain.bin" } else { "sealed.nxenc" });
    if dest.is_file() {
        return Ok(dest);
    }
    let t = new_transfer(&file.name, "download", file.size, None, Some(file.id.clone()));
    {
        let conn = state.db.lock().unwrap();
        db::insert_transfer_v1(&conn, &t, &TransferExtra { folder_id: Some(job.folder_id.clone()), ..Default::default() }, now())?;
    }
    let res = state.telegram.download_file_chunks(app, &state.db, &t.id, &file, Some(dest.clone())).await;
    let conn = state.db.lock().unwrap();
    // The work copy is not a cache entry of the file.
    let _ = conn.execute("UPDATE files SET local_path = NULL WHERE id = ?1", [&file.id]);
    match res {
        Ok(p) => {
            let _ = db::set_transfer_status(&conn, &t.id, "done", None);
            let _ = db::update_transfer_progress(&conn, &t.id, 100.0, 0);
            Ok(p)
        }
        Err(e) => {
            let _ = db::set_transfer_status(&conn, &t.id, "failed", Some(&e));
            Err(e)
        }
    }
}

fn hash_file(p: &Path) -> Result<(String, u64), String> {
    let mut f = std::fs::File::open(p).map_err(|e| format!("could not read file: {e}"))?;
    let mut h = blake3::Hasher::new();
    let n = std::io::copy(&mut f, &mut h).map_err(|e| format!("could not read file: {e}"))?;
    Ok((h.finalize().to_hex().to_string(), n))
}

struct HashSink(blake3::Hasher, u64);
impl std::io::Write for HashSink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.update(b);
        self.1 += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One step of one job (each step is safe to repeat).
async fn step(app: &AppHandle, state: &AppState, job: &Job) -> Result<(), String> {
    let db = Arc::clone(&state.db);
    match job.stage.as_str() {
        "pending" => {
            set_stage(&db, &job.id, "downloading");
            let dir = work_dir(&job.folder_id, &job.id)?;
            let src = match fetch_source(app, state, job, &dir).await {
                Ok(p) => p,
                Err(e) => {
                    set_stage(&db, &job.id, "pending");
                    return Err(e);
                }
            };
            set_stage(&db, &job.id, "sealing");
            let prepared = if job.direction == "encrypt" {
                seal_job(state, job, &src).await.map(|_| true)
            } else {
                open_job(state, job, &src).await
            };
            match prepared {
                Ok(true) => Ok(()),
                Ok(false) => {
                    // Not sealed with this folder's key (e.g. a vault file):
                    // left exactly as it is.
                    let conn = db.lock().unwrap();
                    let _ = conn.execute(
                        "UPDATE folder_lock_jobs SET stage = 'done', error = 'skipped', updated_at = ?2 WHERE id = ?1",
                        rusqlite::params![job.id, now()],
                    );
                    drop(conn);
                    let _ = std::fs::remove_dir_all(&dir);
                    Ok(())
                }
                Err(e) => {
                    set_stage(&db, &job.id, "pending");
                    Err(e)
                }
            }
        }
        "uploading" => watch_upload(app, state, job).await,
        "uploaded" => {
            // Last step: the verified copy exists, remove the original.
            state.telegram.delete_messages_in(&db, &job.folder_id, &[job.src_msg_id as i32]).await?;
            let conn = db.lock().unwrap();
            let _ = db::delete_file_row(&conn, &job.file_id);
            let _ = conn.execute("DELETE FROM crypto_files WHERE file_id = ?1", [&job.file_id]);
            let _ = conn.execute(
                "UPDATE folder_lock_jobs SET stage = 'done', error = NULL, sealed_path = NULL, work_path = NULL, updated_at = ?2 WHERE id = ?1",
                rusqlite::params![job.id, now()],
            );
            drop(conn);
            if let Some(w) = WORK.get() {
                let _ = std::fs::remove_dir_all(w.join(safe(&job.folder_id)).join(safe(&job.id)));
            }
            crate::live_sync::notify_local(&job.folder_id);
            Ok(())
        }
        // downloading / sealing left over from a cut-off run.
        _ => {
            set_stage(&db, &job.id, "pending");
            Ok(())
        }
    }
}

/// Encrypt: seal the plain copy with the folder key, prove the sealed
/// copy decrypts back to the same bytes, queue its upload.
async fn seal_job(state: &AppState, job: &Job, plain: &Path) -> Result<(), String> {
    let (key, key_id) = crypto::folder_key(&job.folder_id).ok_or(LOCKED_FOLDER_MSG)?;
    let orig_name: String = {
        let conn = state.db.lock().unwrap();
        conn.query_row("SELECT orig_name FROM folder_lock_jobs WHERE id = ?1", [&job.id], |r| r.get(0))
            .map_err(|e| e.to_string())?
    };
    let mime = crate::guess_mime(Path::new(&orig_name));
    let transfer_id = uuid::Uuid::new_v4().to_string();
    let name = random_name();
    let seal_dir = crypto::seal_dir()?.join(&transfer_id);
    let sealed = seal_dir.join(&name);
    let plain_c = plain.to_path_buf();
    let sealed_c = sealed.clone();
    let meta = format::FileMeta { name: orig_name.clone(), mime: mime.clone() };
    let (plain_size, sealed_size) = blocking(move || {
        std::fs::create_dir_all(&seal_dir).map_err(|e| format!("could not create a temp folder: {e}"))?;
        let (want, size) = hash_file(&plain_c)?;
        let part = PathBuf::from(format!("{}.part", sealed_c.display()));
        {
            let mut input = std::io::BufReader::new(std::fs::File::open(&plain_c).map_err(|e| e.to_string())?);
            let mut w = std::io::BufWriter::new(std::fs::File::create(&part).map_err(|e| e.to_string())?);
            format::encrypt_stream(&key, &key_id, &meta, format::FLAG_PROTECTED_NAME, format::DEFAULT_CHUNK, size, &mut input, &mut w)?;
            std::io::Write::flush(&mut w).map_err(|e| e.to_string())?;
        }
        // Check: the sealed copy opens with the folder key to the same bytes.
        let mut sink = HashSink(blake3::Hasher::new(), 0);
        let mut r = std::io::BufReader::new(std::fs::File::open(&part).map_err(|e| e.to_string())?);
        format::decrypt_stream(&key, &mut r, &mut sink)?;
        if sink.0.finalize().to_hex().to_string() != want || sink.1 != size {
            let _ = std::fs::remove_file(&part);
            return Err("The encrypted copy did not check out; it will be made again.".to_string());
        }
        std::fs::rename(&part, &sealed_c).map_err(|e| e.to_string())?;
        let sealed_size = std::fs::metadata(&sealed_c).map_err(|e| e.to_string())?.len();
        Ok((size, sealed_size))
    })
    .await?;
    // The plain work copy is no longer needed.
    let _ = std::fs::remove_file(plain);
    let mut t = new_transfer(&name, "upload", plain_size as i64, Some(sealed.to_string_lossy().into_owned()), None);
    t.id = transfer_id.clone();
    t.status = "queued".to_string();
    {
        let conn = state.db.lock().unwrap();
        db::insert_transfer_v1(&conn, &t, &TransferExtra { folder_id: Some(job.folder_id.clone()), ..Default::default() }, now())?;
        conn.execute(
            "INSERT OR REPLACE INTO crypto_transfers (transfer_id, orig_name, orig_mime, protect_name, created_at, key_ref)
             VALUES (?1, ?2, ?3, 1, ?4, ?5)",
            rusqlite::params![transfer_id, orig_name, mime, now(), format!("folder:{}", job.folder_id)],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE folder_lock_jobs SET stage = 'uploading', sealed_path = ?2, sealed_size = ?3, upload_transfer_id = ?4,
                 new_name = ?5, updated_at = ?6 WHERE id = ?1",
            rusqlite::params![job.id, sealed.to_string_lossy(), sealed_size as i64, transfer_id, name, now()],
        )
        .map_err(|e| e.to_string())?;
    }
    if let Some(app) = APP.get() {
        crate::engine::spawn_transfer(app.clone(), transfer_id).await;
    }
    Ok(())
}

/// Decrypt (lock removal): open the sealed copy with the folder key
/// (authenticated — a damaged copy fails here), queue the plain upload.
async fn open_job(state: &AppState, job: &Job, sealed: &Path) -> Result<bool, String> {
    let (key, key_id) = crypto::folder_key(&job.folder_id).ok_or(LOCKED_FOLDER_MSG)?;
    {
        let mut f = std::fs::File::open(sealed).map_err(|e| e.to_string())?;
        match format::read_header(&mut f) {
            Ok(h) if h.vault_id == key_id => {}
            _ => return Ok(false),
        }
    }
    let dir = sealed.parent().map(Path::to_path_buf).ok_or("bad work folder")?;
    let sealed_c = sealed.to_path_buf();
    let (name, size, plain) = blocking(move || {
        let mut f = std::fs::File::open(&sealed_c).map_err(|e| e.to_string())?;
        let header = format::read_header(&mut f)?;
        let fk = header.file_key(&key)?;
        let meta = header.meta(&fk)?;
        drop(f);
        let plain = dir.join(telegram::sanitize_filename(&meta.name));
        let part = PathBuf::from(format!("{}.part", plain.display()));
        {
            let mut r = std::io::BufReader::new(std::fs::File::open(&sealed_c).map_err(|e| e.to_string())?);
            let mut w = std::io::BufWriter::new(std::fs::File::create(&part).map_err(|e| e.to_string())?);
            format::decrypt_stream(&key, &mut r, &mut w)?;
            std::io::Write::flush(&mut w).map_err(|e| e.to_string())?;
        }
        std::fs::rename(&part, &plain).map_err(|e| e.to_string())?;
        let size = std::fs::metadata(&plain).map_err(|e| e.to_string())?.len();
        if size != header.plain_size {
            return Err("The decrypted copy has the wrong size; it will be made again.".to_string());
        }
        let _ = std::fs::remove_file(&sealed_c);
        Ok((meta.name, size, plain))
    })
    .await?;
    let mut t = new_transfer(&name, "upload", size as i64, Some(plain.to_string_lossy().into_owned()), None);
    t.status = "queued".to_string();
    {
        let conn = state.db.lock().unwrap();
        db::insert_transfer_v1(&conn, &t, &TransferExtra { folder_id: Some(job.folder_id.clone()), ..Default::default() }, now())?;
        conn.execute(
            "UPDATE folder_lock_jobs SET stage = 'uploading', sealed_path = ?2, sealed_size = ?3, upload_transfer_id = ?4,
                 new_name = ?5, updated_at = ?6 WHERE id = ?1",
            rusqlite::params![job.id, plain.to_string_lossy(), size as i64, t.id, name, now()],
        )
        .map_err(|e| e.to_string())?;
    }
    if let Some(app) = APP.get() {
        crate::engine::spawn_transfer(app.clone(), t.id.clone()).await;
    }
    Ok(true)
}

/// Wait for the upload row; when done, check the uploaded size on
/// Telegram before the original may be deleted.
async fn watch_upload(app: &AppHandle, state: &AppState, job: &Job) -> Result<(), String> {
    let Some(tid) = job.upload_transfer_id.clone() else {
        set_stage(&state.db, &job.id, "pending");
        return Ok(());
    };
    let (status, new_name): (Option<String>, Option<String>) = {
        let conn = state.db.lock().unwrap();
        let st = db::get_transfer(&conn, &tid).ok().flatten().map(|t| t.status);
        let nn = conn
            .query_row("SELECT new_name FROM folder_lock_jobs WHERE id = ?1", [&job.id], |r| r.get(0))
            .ok()
            .flatten();
        (st, nn)
    };
    match status.as_deref() {
        Some("done") => {}
        Some("failed") | Some("cancelled") | None => {
            // Start the step again from the original (still in Telegram).
            let conn = state.db.lock().unwrap();
            let _ = conn.execute(
                "UPDATE folder_lock_jobs SET stage = 'pending', upload_transfer_id = NULL, sealed_path = NULL, updated_at = ?2 WHERE id = ?1",
                rusqlite::params![job.id, now()],
            );
            return Err("The upload did not finish; it will be tried again.".to_string());
        }
        Some("paused") => {
            // After a restart the engine leaves it paused: resume it.
            crate::engine::spawn_transfer(app.clone(), tid).await;
            return Ok(());
        }
        _ => return Ok(()), // still queued / running
    }
    let new_name = new_name.unwrap_or_default();
    let new_row: Option<(String, i64)> = {
        let conn = state.db.lock().unwrap();
        conn.query_row(
            "SELECT id, remote_id FROM files WHERE folder_id = ?1 AND name = ?2 AND remote_id IS NOT NULL ORDER BY date DESC LIMIT 1",
            rusqlite::params![job.folder_id, new_name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()
    };
    let (_, new_msg) = match new_row {
        Some(r) => r,
        None => {
            // The engine always writes the row; if it is missing, look on
            // Telegram on the next pass via a folder refresh.
            let _ = state.telegram.refresh_files(&state.db, &job.folder_id).await;
            return Err("The uploaded copy was not found yet.".to_string());
        }
    };
    // Verify on Telegram: the message exists with the exact size.
    let (client, peer) = client_and_peer(state, &job.folder_id).await?;
    let found = telegram::guarded("folder-lock-verify", OP_TIMEOUT, async move {
        client.get_messages_by_id(peer, &[new_msg as i32]).await
    })
    .await?
    .map_err(|e| format!("could not check the uploaded copy: {e}"))?;
    let size = found
        .into_iter()
        .next()
        .flatten()
        .and_then(|m| m.media())
        .map(|m| telegram::media_size(&m))
        .unwrap_or(0);
    let want = job.sealed_size.unwrap_or(-1);
    // A > 2 GB upload went up in parts: check the joined size instead.
    let split_total = {
        let conn = state.db.lock().unwrap();
        crate::split_files::cached_parts(&conn, &telegram::file_row_id(&job.folder_id, new_msg as i32)).map(|(_, t, _)| t)
    };
    let size = split_total.unwrap_or(size);
    if size == 0 || size as i64 != want {
        return Err(format!("The uploaded copy has the wrong size ({size} of {want} bytes); it stays until this is fixed."));
    }
    {
        let conn = state.db.lock().unwrap();
        let _ = conn.execute(
            "UPDATE folder_lock_jobs SET stage = 'uploaded', new_msg_id = ?2, error = NULL, updated_at = ?3 WHERE id = ?1",
            rusqlite::params![job.id, new_msg, now()],
        );
    }
    let _ = &job.sealed_path;
    let _ = job.new_msg_id;
    // Continue with the delete right away.
    let mut next = job.clone();
    next.stage = "uploaded".to_string();
    Box::pin(step(app, state, &next)).await
}

/// A removal whose files are all decrypted: edit the record into a
/// tombstone (so the removal syncs to every device, fresh logins
/// included), then drop the local lock and quick-unlock seals. The
/// sealed name captions are cleared back to plain sub-folder lines
/// by the decrypt jobs' uploads; any caption left on a sealed copy
/// that was skipped stays sealed and unreadable, which is safe.
async fn finish_removals(state: &AppState) {
    let done: Vec<String> = {
        let conn = state.db.lock().unwrap();
        conn.prepare(
            "SELECT l.folder_id FROM folder_locks l WHERE l.status = 'removing'
             AND NOT EXISTS (SELECT 1 FROM folder_lock_jobs j WHERE j.folder_id = l.folder_id AND j.stage <> 'done')",
        )
        .and_then(|mut st| st.query_map([], |r| r.get(0))?.collect())
        .unwrap_or_default()
    };
    for folder_id in done {
        if !crypto::folder_key_unlocked(&folder_id) {
            continue;
        }
        let local = {
            let conn = state.db.lock().unwrap();
            load_record(&conn, &folder_id)
        };
        if let Some((rec, msg, _)) = local {
            let tomb = Tombstone {
                v: 2,
                lock_id: rec.lock_id.clone(),
                rev: rec.rev.max(1) + 1,
                removed_at: now(),
            };
            if let Err(e) = publish_tombstone(state, &folder_id, &tomb, msg).await {
                crate::app_log::warn(&format!("could not publish the folder unlock: {e}"));
                continue;
            }
        }
        {
            let conn = state.db.lock().unwrap();
            delete_local_lock(&conn, &folder_id);
        }
        orphans().lock().unwrap().remove(&folder_id);
        mark_checked(&folder_id);
        crypto::remove_folder_key(&folder_id);
        crate::quick_unlock::remove_target(&format!("folder:{folder_id}"));
        crate::app_log::info("folder lock removed");
        notify();
    }
}
