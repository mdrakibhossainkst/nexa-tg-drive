//! Encryption (v1.0, spec §2.11 / plan H5) — our own design.
//!
//! * [`format`]: the NXENC1 container (XChaCha20-Poly1305, 1 MiB chunks,
//!   ranged decrypt for streaming).
//! * [`vault`]: Argon2id passphrase vault + recovery bundle.
//! * This file: the unlocked-key runtime (auto-lock, lock on sleep),
//!   settings, Tauri commands and the hooks the transfer engine calls
//!   (`before_upload` / `after_upload` / `before_download` /
//!   `after_download` / `forget_transfer`).
//!
//! Keys never leave this module except as short-lived clones that are
//! wiped on drop; nothing here logs a key, passphrase, code or content.

pub mod file_lock;
pub mod format;
pub mod vault;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::db::{self, DriveFile, Transfer, TransferExtra};
use crate::{engine, telegram, AppState, UploadResult};
use format::{FileMeta, Key32};
use vault::{KdfParams, VaultFile};

type Db = Arc<std::sync::Mutex<rusqlite::Connection>>;

pub const LOCKED_MSG: &str = "Locked — unlock the encryption vault (Settings → Encryption), then retry.";
pub const EVENT: &str = "nexa-crypto-changed";
const TICK: Duration = Duration::from_secs(15);
/// A gap this much longer than a tick between two ticks means the
/// computer was suspended (the process did not run).
const SLEEP_GAP: Duration = Duration::from_secs(75);
const MAX_UPLOAD_FILES: usize = 10_000;

/* ------------------------------------------------------------ runtime */

struct Dirs {
    data: PathBuf,
    seal: PathBuf,
    plain: PathBuf,
}

struct Runtime {
    master: Option<Key32>,
    vault_id: Option<[u8; 16]>,
    last_used: Instant,
    last_tick: SystemTime,
}

static DIRS: OnceLock<Dirs> = OnceLock::new();
static APP: OnceLock<AppHandle> = OnceLock::new();

fn rt() -> &'static Mutex<Runtime> {
    static RT: OnceLock<Mutex<Runtime>> = OnceLock::new();
    RT.get_or_init(|| {
        Mutex::new(Runtime {
            master: None,
            vault_id: None,
            last_used: Instant::now(),
            last_tick: SystemTime::now(),
        })
    })
}

fn dirs() -> Result<&'static Dirs, String> {
    DIRS.get().ok_or_else(|| "Encryption is still starting.".to_string())
}

/// The unlocked master key (a wiped-on-drop clone) and vault id; marks
/// the vault as in use for auto-lock.
fn current_key() -> Result<(Key32, [u8; 16]), String> {
    let mut r = rt().lock().unwrap();
    match (&r.master, r.vault_id) {
        (Some(k), Some(id)) => {
            let k = k.clone();
            r.last_used = Instant::now();
            Ok((k, id))
        }
        _ => Err(LOCKED_MSG.to_string()),
    }
}

pub fn is_unlocked() -> bool {
    rt().lock().unwrap().master.is_some()
}

fn set_unlocked(master: Key32, vault_id: [u8; 16]) {
    let mut r = rt().lock().unwrap();
    r.master = Some(master);
    r.vault_id = Some(vault_id);
    r.last_used = Instant::now();
}

/* ------------------------------------------- v1.0.14 folder key ring */

/// Unlocked locked-folder keys (folder_lock.rs), by key id (the 16-byte
/// id written into every NXENC1 header in place of the vault id).
struct FolderKey {
    folder_id: String,
    key: Key32,
    last_used: Instant,
}

fn folder_keys() -> &'static Mutex<HashMap<[u8; 16], FolderKey>> {
    static K: OnceLock<Mutex<HashMap<[u8; 16], FolderKey>>> = OnceLock::new();
    K.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The vault master key + id while the vault is unlocked (a wiped-on-drop
/// clone); does not count as vault activity.
pub fn unlocked_key() -> Option<(Key32, [u8; 16])> {
    let r = rt().lock().unwrap();
    match (&r.master, r.vault_id) {
        (Some(k), Some(id)) => Some((k.clone(), id)),
        _ => None,
    }
}

/// v1.0.14: unlock the vault with a master key from quick unlock
/// (quick_unlock.rs); the key must match this device's vault.
pub fn unlock_with_master(master: Key32) -> Result<CryptoStatus, String> {
    let v = load_vault()?.ok_or("Create a vault first.")?;
    if vault::check_value(&master) != v.check {
        return Err("Quick unlock no longer matches this vault. Unlock with the passphrase and turn it on again.".to_string());
    }
    set_unlocked(master, v.id_bytes()?);
    notify();
    Ok(status_now())
}

pub fn add_folder_key(folder_id: &str, key_id: [u8; 16], key: Key32) {
    folder_keys()
        .lock()
        .unwrap()
        .insert(key_id, FolderKey { folder_id: folder_id.to_string(), key, last_used: Instant::now() });
}

/// Keep an unlocked folder open while it is in use.
pub fn touch_folder_key(folder_id: &str) {
    for v in folder_keys().lock().unwrap().values_mut() {
        if v.folder_id == folder_id {
            v.last_used = Instant::now();
        }
    }
}

/// Folders whose key was not used for `limit` (for the auto-relock).
pub fn idle_folder_keys(limit: Duration) -> Vec<String> {
    folder_keys()
        .lock()
        .unwrap()
        .values()
        .filter(|v| v.last_used.elapsed() > limit)
        .map(|v| v.folder_id.clone())
        .collect()
}

/// v1.0.14: the vault's auto-lock time also relocks idle folders.
pub fn auto_lock_minutes() -> u32 {
    load_settings().auto_lock_minutes
}

/// Forget a folder's key and remove the decrypted copies opened from it.
pub fn remove_folder_key(folder_id: &str) {
    let removed = {
        let mut m = folder_keys().lock().unwrap();
        let before = m.len();
        m.retain(|_, v| v.folder_id != folder_id);
        before != m.len()
    };
    wipe_plain_for_folder(folder_id);
    if removed {
        notify();
    }
}

/// v1.0.14: where sealed upload copies live (`nxseal/<transfer id>/`).
pub(crate) fn seal_dir() -> Result<PathBuf, String> {
    Ok(dirs()?.seal.clone())
}

pub fn folder_key(folder_id: &str) -> Option<(Key32, [u8; 16])> {
    folder_keys()
        .lock()
        .unwrap()
        .iter_mut()
        .find(|(_, v)| v.folder_id == folder_id)
        .map(|(id, v)| {
            v.last_used = Instant::now();
            (v.key.clone(), *id)
        })
}

pub fn folder_key_unlocked(folder_id: &str) -> bool {
    folder_key(folder_id).is_some()
}

/* ------------------------------------------- v2.0.1 per-file key ring */

/// Unlocked per-file keys (crypto/file_lock.rs), by key id (the 16-byte
/// id written into every NXENC1 header in place of the vault id). A key
/// is held only while it is needed — a preview, a download, or a
/// lock/unlock job — never across previews.
struct FileKey {
    file_id: String,
    key: Key32,
    last_used: Instant,
}

fn file_keys() -> &'static Mutex<HashMap<[u8; 16], FileKey>> {
    static K: OnceLock<Mutex<HashMap<[u8; 16], FileKey>>> = OnceLock::new();
    K.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn add_file_key(file_id: &str, key_id: [u8; 16], key: Key32) {
    file_keys()
        .lock()
        .unwrap()
        .insert(key_id, FileKey { file_id: file_id.to_string(), key, last_used: Instant::now() });
}

/// Drop a file's key from memory (preview closed / job done / idle).
pub fn remove_file_key(file_id: &str) {
    file_keys().lock().unwrap().retain(|_, v| v.file_id != file_id);
}

/// The file's key moves to its new file row when the encrypted copy
/// replaces the original (the lock id itself does not change).
pub fn retarget_file_key(old_file_id: &str, new_file_id: &str) {
    for v in file_keys().lock().unwrap().values_mut() {
        if v.file_id == old_file_id {
            v.file_id = new_file_id.to_string();
            v.last_used = Instant::now();
        }
    }
}

pub fn file_key(file_id: &str) -> Option<(Key32, [u8; 16])> {
    file_keys()
        .lock()
        .unwrap()
        .iter_mut()
        .find(|(_, v)| v.file_id == file_id)
        .map(|(id, v)| {
            v.last_used = Instant::now();
            (v.key.clone(), *id)
        })
}

pub fn file_key_unlocked(file_id: &str) -> bool {
    file_key(file_id).is_some()
}

/// Keep an unlocked file open while it is in use.
pub fn touch_file_key(file_id: &str) {
    for v in file_keys().lock().unwrap().values_mut() {
        if v.file_id == file_id {
            v.last_used = Instant::now();
        }
    }
}

/// Files whose key was not used for `limit` (for the auto-relock).
pub fn idle_file_keys(limit: Duration) -> Vec<String> {
    file_keys()
        .lock()
        .unwrap()
        .values()
        .filter(|v| v.last_used.elapsed() > limit)
        .map(|v| v.file_id.clone())
        .collect()
}

/// Where decrypted preview copies live (`nxplain/<hash>/`).
pub(crate) fn plain_dir() -> Result<PathBuf, String> {
    Ok(dirs()?.plain.clone())
}

/// Key for an NXENC1 header's key id: the vault or an unlocked folder.
fn key_for_id(id: &[u8; 16]) -> Result<Key32, String> {
    if let Some((k, vid)) = unlocked_key() {
        if &vid == id {
            rt().lock().unwrap().last_used = Instant::now();
            return Ok(k);
        }
    }
    if let Some(f) = folder_keys().lock().unwrap().get_mut(id) {
        f.last_used = Instant::now();
        return Ok(f.key.clone());
    }
    if let Some(f) = file_keys().lock().unwrap().get_mut(id) {
        f.last_used = Instant::now();
        return Ok(f.key.clone());
    }
    if crate::folder_lock::is_known_lock_id(id) {
        return Err(crate::folder_lock::LOCKED_FOLDER_MSG.to_string());
    }
    if file_lock::is_known_file_lock_id(id) {
        return Err("This file is locked with its own password. Open its preview and enter the password.".to_string());
    }
    if is_unlocked() {
        return Err("This file was encrypted with a different vault. Import that vault's recovery bundle to open it.".to_string());
    }
    Err(LOCKED_MSG.to_string())
}

/// Remove decrypted temp copies of one folder's files.
fn wipe_plain_for_folder(folder_id: &str) {
    let Ok(d) = dirs() else { return };
    let Some(app) = APP.get() else { return };
    let Some(state) = app.try_state::<AppState>() else { return };
    let prefix = d.plain.to_string_lossy().into_owned();
    let conn = state.db.lock().unwrap();
    let paths: Vec<(String, String)> = conn
        .prepare("SELECT id, local_path FROM files WHERE folder_id = ?1 AND local_path IS NOT NULL AND substr(local_path, 1, ?2) = ?3")
        .and_then(|mut st| {
            st.query_map(rusqlite::params![folder_id, prefix.chars().count() as i64, prefix], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()
        })
        .unwrap_or_default();
    for (id, path) in paths {
        let p = Path::new(&path);
        let _ = std::fs::remove_file(p);
        if let Some(parent) = p.parent() {
            let _ = std::fs::remove_dir(parent);
        }
        let _ = conn.execute("UPDATE files SET local_path = NULL WHERE id = ?1", rusqlite::params![id]);
    }
}

/// Lock: wipe the key; with the "delete on lock" policy also remove the
/// decrypted copies opened this session.
fn lock_now(reason: &str) {
    let was = {
        let mut r = rt().lock().unwrap();
        let was = r.master.is_some();
        r.master = None; // Key32 zeroizes on drop
        was
    };
    if was {
        crate::app_log::info(&format!("encryption vault locked ({reason})"));
        if load_settings().temp_files == "delete_on_lock" {
            wipe_plain_cache();
        }
        notify();
    }
}

fn notify() {
    if let Some(app) = APP.get() {
        let _ = app.emit(EVENT, status_now());
    }
}

/// Remove decrypted temp copies and forget them in the index.
fn wipe_plain_cache() {
    let Ok(d) = dirs() else { return };
    let _ = std::fs::remove_dir_all(&d.plain);
    let Some(app) = APP.get() else { return };
    let Some(state) = app.try_state::<AppState>() else { return };
    let prefix = d.plain.to_string_lossy().into_owned();
    let conn = state.db.lock().unwrap();
    let _ = conn.execute(
        "UPDATE files SET local_path = NULL WHERE local_path IS NOT NULL AND substr(local_path, 1, ?1) = ?2",
        rusqlite::params![prefix.chars().count() as i64, prefix],
    );
}

pub fn init(app: &AppHandle) {
    let Ok(data_dir) = app.path().app_data_dir() else {
        return;
    };
    let cache = data_dir.join("cache");
    let _ = DIRS.set(Dirs {
        data: data_dir.join("crypto"),
        seal: cache.join("nxseal"),
        plain: cache.join("nxplain"),
    });
    let _ = APP.set(app.clone());
    // Decrypted copies never survive an app restart.
    wipe_plain_cache();
    prune_sealed(app);
    file_lock::init(app);
    tauri::async_runtime::spawn(async {
        loop {
            tokio::time::sleep(TICK).await;
            tick();
        }
    });
}

/// Remove sealed upload copies whose transfer is gone or finished.
fn prune_sealed(app: &AppHandle) {
    let Ok(d) = dirs() else { return };
    let Ok(entries) = std::fs::read_dir(&d.seal) else { return };
    let Some(state) = app.try_state::<AppState>() else { return };
    let live: std::collections::HashSet<String> = {
        let conn = state.db.lock().unwrap();
        let Ok(mut stmt) = conn.prepare("SELECT id FROM transfers WHERE status NOT IN ('done', 'cancelled', 'skipped')") else {
            return;
        };
        let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else { return };
        rows.filter_map(|r| r.ok()).collect()
    };
    for e in entries.filter_map(|e| e.ok()) {
        let name = e.file_name().to_string_lossy().into_owned();
        if !live.contains(&name) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

fn tick() {
    let settings = load_settings();
    let now = SystemTime::now();
    let (unlocked, idle, gap) = {
        let mut r = rt().lock().unwrap();
        let gap = now.duration_since(r.last_tick).unwrap_or_default();
        r.last_tick = now;
        (r.master.is_some(), r.last_used.elapsed(), gap)
    };
    if !unlocked {
        return;
    }
    if settings.lock_on_sleep && gap > TICK + SLEEP_GAP {
        lock_now("system sleep");
    } else if idle > Duration::from_secs(settings.auto_lock_minutes as u64 * 60) {
        lock_now("auto-lock");
    }
}

/* ----------------------------------------------------------- settings */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CryptoSettings {
    /// "ask" | "standard" | "encrypted"
    pub default_upload_mode: String,
    pub protect_metadata: bool,
    pub auto_lock_minutes: u32,
    pub lock_on_sleep: bool,
    /// "delete_on_lock" | "keep_until_restart"
    pub temp_files: String,
}

impl Default for CryptoSettings {
    fn default() -> Self {
        Self {
            default_upload_mode: "ask".into(),
            protect_metadata: true,
            auto_lock_minutes: 15,
            lock_on_sleep: true,
            temp_files: "delete_on_lock".into(),
        }
    }
}

impl CryptoSettings {
    fn normalized(mut self) -> Self {
        if !matches!(self.default_upload_mode.as_str(), "ask" | "standard" | "encrypted") {
            self.default_upload_mode = "ask".into();
        }
        if !matches!(self.temp_files.as_str(), "delete_on_lock" | "keep_until_restart") {
            self.temp_files = "delete_on_lock".into();
        }
        self.auto_lock_minutes = self.auto_lock_minutes.clamp(1, 240);
        self
    }
}

fn settings_path() -> Result<PathBuf, String> {
    Ok(dirs()?.data.join("settings.json"))
}

fn vault_path() -> Result<PathBuf, String> {
    Ok(dirs()?.data.join("vault.json"))
}

fn load_settings() -> CryptoSettings {
    settings_path()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice::<CryptoSettings>(&b).ok())
        .unwrap_or_default()
        .normalized()
}

/// Write a file readable only by this user (0600 on Unix/Android),
/// via a temp name and rename.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("could not create the vault folder: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(|e| format!("could not save vault data: {e}"))?;
    f.write_all(bytes).map_err(|e| format!("could not save vault data: {e}"))?;
    f.sync_all().map_err(|e| format!("could not save vault data: {e}"))?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| format!("could not save vault data: {e}"))?;
    Ok(())
}

fn load_vault() -> Result<Option<VaultFile>, String> {
    let p = vault_path()?;
    match std::fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|_| "The vault file is damaged. Import your recovery bundle to restore access.".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("could not read the vault: {e}")),
    }
}

/// This device's vault id, when a vault exists (locked or not).
/// folder_lock.rs uses it to tell vault files from secret-folder
/// files when a folder's lock record cannot be found.
pub fn known_vault_id() -> Option<String> {
    load_vault().ok().flatten().map(|v| v.vault_id)
}

fn save_vault(v: &VaultFile) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(v).map_err(|e| e.to_string())?;
    write_private(&vault_path()?, &json)
}

/* ------------------------------------------------------------- status */

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoStatus {
    pub exists: bool,
    pub unlocked: bool,
    /// First 8 hex chars of the vault id (safe to show).
    pub vault_tag: Option<String>,
    pub created_at: Option<i64>,
    pub recovery_created_at: Option<i64>,
    pub recovery_verified: bool,
    /// Seconds until auto-lock while unlocked.
    pub auto_lock_in: Option<u64>,
    pub settings: CryptoSettings,
    pub error: Option<String>,
}

fn status_now() -> CryptoStatus {
    let settings = load_settings();
    let (vault, error) = match load_vault() {
        Ok(v) => (v, None),
        Err(e) => (None, Some(e)),
    };
    let (unlocked, idle) = {
        let r = rt().lock().unwrap();
        (r.master.is_some(), r.last_used.elapsed())
    };
    let limit = settings.auto_lock_minutes as u64 * 60;
    CryptoStatus {
        exists: vault.is_some(),
        unlocked: unlocked && vault.is_some(),
        vault_tag: vault.as_ref().map(|v| v.vault_id.chars().take(8).collect()),
        created_at: vault.as_ref().map(|v| v.created_at),
        recovery_created_at: vault.as_ref().and_then(|v| v.recovery_created_at),
        recovery_verified: vault.as_ref().is_some_and(|v| v.recovery_verified),
        auto_lock_in: unlocked.then(|| limit.saturating_sub(idle.as_secs())),
        settings,
        error,
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("background task failed: {e}"))?
}

/* ----------------------------------------------------------- commands */

#[tauri::command]
pub async fn nexa_crypto_status() -> Result<CryptoStatus, String> {
    dirs()?;
    Ok(status_now())
}

#[tauri::command]
pub async fn nexa_crypto_create(passphrase: String, confirm: String, acknowledged: bool) -> Result<CryptoStatus, String> {
    if !acknowledged {
        return Err("Confirm that you understand a lost passphrase means lost files.".to_string());
    }
    vault::check_passphrase(&passphrase, &confirm)?;
    if load_vault()?.is_some() {
        return Err("A vault already exists on this device.".to_string());
    }
    let (v, master) = blocking(move || VaultFile::create(&passphrase, KdfParams::DEFAULT, telegram::now_unix())).await?;
    save_vault(&v)?;
    set_unlocked(master, v.id_bytes()?);
    crate::app_log::info("encryption vault created");
    notify();
    Ok(status_now())
}

#[tauri::command]
pub async fn nexa_crypto_unlock(passphrase: String) -> Result<CryptoStatus, String> {
    let v = load_vault()?.ok_or("Create a vault first.")?;
    let id = v.id_bytes()?;
    let master = blocking(move || v.unlock(&passphrase)).await?;
    set_unlocked(master, id);
    notify();
    Ok(status_now())
}

#[tauri::command]
pub async fn nexa_crypto_lock() -> Result<CryptoStatus, String> {
    lock_now("by user");
    Ok(status_now())
}

/// UI activity while unlocked (keeps auto-lock from firing mid-use).
#[tauri::command]
pub async fn nexa_crypto_touch() -> Result<(), String> {
    let mut r = rt().lock().unwrap();
    if r.master.is_some() {
        r.last_used = Instant::now();
    }
    Ok(())
}

#[tauri::command]
pub async fn nexa_crypto_change_passphrase(current: String, next: String, confirm: String) -> Result<CryptoStatus, String> {
    vault::check_passphrase(&next, &confirm)?;
    let mut v = load_vault()?.ok_or("Create a vault first.")?;
    let v = blocking(move || {
        let master = v.unlock(&current).map_err(|_| "The current passphrase is wrong.".to_string())?;
        v.rewrap(&master, &next, KdfParams::DEFAULT)?;
        Ok(v)
    })
    .await?;
    save_vault(&v)?;
    crate::app_log::info("encryption vault passphrase changed");
    notify();
    Ok(status_now())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryExport {
    pub bundle: String,
    pub code: String,
}

/// New recovery bundle + code (code shown once). Needs the passphrase.
/// Older bundles keep working (the master key does not change); a new
/// bundle resets the recovery check until it is verified again.
#[tauri::command]
pub async fn nexa_crypto_export_recovery(passphrase: String) -> Result<RecoveryExport, String> {
    let v = load_vault()?.ok_or("Create a vault first.")?;
    let (mut v, out) = blocking(move || {
        let master = v.unlock(&passphrase)?;
        let code = vault::new_recovery_code();
        let bundle = vault::make_bundle(&v, &master, &code, KdfParams::DEFAULT)?;
        Ok((v, RecoveryExport { bundle, code }))
    })
    .await?;
    v.recovery_created_at = Some(telegram::now_unix());
    v.recovery_verified = false;
    save_vault(&v)?;
    notify();
    Ok(out)
}

/// The recovery drill's last step: the pasted bundle + code must open
/// this vault's master key.
#[tauri::command]
pub async fn nexa_crypto_verify_recovery(bundle: String, code: String) -> Result<CryptoStatus, String> {
    let mut v = load_vault()?.ok_or("Create a vault first.")?;
    let (id, master) = blocking(move || vault::open_bundle(&bundle, &code)).await?;
    if id != v.vault_id || vault::check_value(&master) != v.check {
        return Err("This bundle belongs to a different vault.".to_string());
    }
    v.recovery_verified = true;
    save_vault(&v)?;
    notify();
    Ok(status_now())
}

/// Restore access with a bundle + code and set a new passphrase: on a
/// new device (creates the vault) or after a forgotten passphrase.
#[tauri::command]
pub async fn nexa_crypto_import_recovery(
    bundle: String,
    code: String,
    passphrase: String,
    confirm: String,
) -> Result<CryptoStatus, String> {
    vault::check_passphrase(&passphrase, &confirm)?;
    let existing = load_vault()?;
    let (v, master) = blocking(move || {
        let (id, master) = vault::open_bundle(&bundle, &code)?;
        let mut v = match existing {
            Some(mut v) => {
                if v.vault_id != id || v.check != vault::check_value(&master) {
                    return Err("This bundle belongs to a different vault than the one on this device.".to_string());
                }
                v.rewrap(&master, &passphrase, KdfParams::DEFAULT)?;
                v
            }
            None => VaultFile::with_master(&master, &id, &passphrase, KdfParams::DEFAULT, telegram::now_unix())?,
        };
        v.recovery_verified = true;
        Ok((v, master))
    })
    .await?;
    save_vault(&v)?;
    set_unlocked(master, v.id_bytes()?);
    crate::app_log::info("encryption vault restored from a recovery bundle");
    notify();
    Ok(status_now())
}

#[tauri::command]
pub async fn nexa_crypto_save_settings(settings: CryptoSettings) -> Result<CryptoStatus, String> {
    let s = settings.normalized();
    write_private(&settings_path()?, &serde_json::to_vec_pretty(&s).map_err(|e| e.to_string())?)?;
    {
        // A shorter auto-lock starts counting from now.
        let mut r = rt().lock().unwrap();
        if r.master.is_some() {
            r.last_used = Instant::now();
        }
    }
    Ok(status_now())
}

/// Original names of protected files this device knows (file id → name).
#[tauri::command]
pub async fn nexa_crypto_file_names(state: State<'_, AppState>) -> Result<HashMap<String, String>, String> {
    let conn = state.db.lock().unwrap();
    let mut stmt = conn
        .prepare("SELECT c.file_id, c.orig_name, f.folder_id FROM crypto_files c LEFT JOIN files f ON f.id = c.file_id")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)))
        .map_err(|e| e.to_string())?;
    let rows = rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    // v1.0.14: names inside a locked folder stay hidden until it is unlocked.
    let hidden = crate::folder_lock::hidden_folders(&conn);
    Ok(rows
        .into_iter()
        .filter(|(_, _, f)| f.as_ref().is_none_or(|f| !hidden.contains(f)))
        .map(|(id, name, _)| (id, name))
        .collect())
}

/// The decrypted identity of one file, for previews (v1.0.15, item 5):
/// the original name/mime/plain size of a `.nxenc` file, and whether
/// its key is available right now. The preview dispatches on this
/// instead of the sealed name (`nx-….nxenc`, kind "other"), which is
/// why every locked-folder file showed "Preview not supported".
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoPreviewInfo {
    pub name: Option<String>,
    pub mime: Option<String>,
    /// Plain (decrypted) size in bytes.
    pub size: Option<i64>,
    /// The key for this file is available right now.
    pub unlocked: bool,
    /// The identity is known (name + mime).
    pub known: bool,
}

/// True when the key for this NXENC1 header id is available (the vault
/// is unlocked with it, or the locked folder / file is unlocked).
fn key_available(id: &[u8; 16]) -> bool {
    if let Some((_, vid)) = unlocked_key() {
        if &vid == id {
            return true;
        }
    }
    folder_keys().lock().unwrap().contains_key(id) || file_keys().lock().unwrap().contains_key(id)
}

#[tauri::command]
pub async fn nexa_crypto_preview_info(state: State<'_, AppState>, file_id: String) -> Result<CryptoPreviewInfo, String> {
    // 0) A sealed file in a folder this device does not know is
    //    secret yet (locked on another device): sync the lock state
    //    first, so the preview asks for the folder password instead
    //    of trying to download a file it cannot decrypt.
    {
        let folder_id = {
            let conn = state.db.lock().unwrap();
            db::get_file(&conn, &file_id)?.map(|f| (f.folder_id, f.name))
        };
        if let Some((folder_id, name)) = folder_id {
            if is_protected_name(&name) && !crate::folder_lock::is_locked_folder(&folder_id) {
                crate::folder_lock::sync_folder_now(&state, &folder_id).await;
            }
        }
    }
    // 1) What this device recorded on upload/download.
    let (row, file) = {
        let conn = state.db.lock().unwrap();
        let row: Option<(String, String, i64, Option<String>)> = conn
            .query_row(
                "SELECT orig_name, orig_mime, plain_size, vault_id FROM crypto_files WHERE file_id = ?1",
                rusqlite::params![file_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .ok();
        let file = db::get_file(&conn, &file_id)?.ok_or("File not found in the local index.")?;
        (row, file)
    };
    if let Some((name, mime, size, vault_id)) = row {
        let unlocked = vault_id
            .as_deref()
            .and_then(|v| vault::unhex16(v).ok())
            .map(|id| key_available(&id))
            .unwrap_or(false);
        return Ok(CryptoPreviewInfo { name: Some(name), mime: Some(mime), size: Some(size), unlocked, known: true });
    }
    if !is_protected_name(&file.name) {
        return Ok(CryptoPreviewInfo {
            name: Some(file.name),
            mime: Some(file.mime),
            size: Some(file.size),
            unlocked: true,
            known: true,
        });
    }
    // 2) The header of a cached sealed copy names the original file
    // (covers files locked on another device that this device never
    // uploaded or downloaded — no crypto_files row yet).
    let sealed = encrypted_cache_path(&state.db, &file_id).or_else(|| {
        file.local_path
            .as_ref()
            .map(PathBuf::from)
            .filter(|p| is_encrypted_file(p))
    });
    let Some(sealed) = sealed else {
        // No recorded identity and no cached copy to read the header
        // from: the key is available exactly when the folder is open
        // (a locked folder's key is not in memory) and the file has no
        // password of its own. The frontend then downloads the file
        // into the private cache and asks again.
        return Ok(CryptoPreviewInfo {
            name: None,
            mime: None,
            size: None,
            unlocked: !crate::folder_lock::is_folder_hidden(&file.folder_id)
                && !file_lock::is_file_locked(&state.db, &file_id),
            known: false,
        });
    };
    match inspect(&sealed) {
        Ok((size, meta)) => Ok(CryptoPreviewInfo {
            name: Some(meta.name),
            mime: Some(meta.mime),
            size: Some(size as i64),
            unlocked: true,
            known: true,
        }),
        Err(_) => {
            let unlocked = std::fs::File::open(&sealed)
                .ok()
                .and_then(|mut f| format::read_header(&mut f).ok())
                .map(|h| key_available(&h.vault_id))
                .unwrap_or(false);
            Ok(CryptoPreviewInfo { name: None, mime: None, size: None, unlocked, known: false })
        }
    }
}

/// Queue encrypted uploads (files, or folders = their files one by one).
#[tauri::command]
pub async fn nexa_crypto_upload_files(
    app: AppHandle,
    state: State<'_, AppState>,
    paths: Vec<String>,
    folder_id: String,
) -> Result<UploadResult, String> {
    current_key()?;
    let _ = crate::ensure_credentials(&app, &state).await;
    if state.telegram.api_id.lock().await.is_none() || !state.telegram.is_authorized().await.unwrap_or(false) {
        return Err("Sign in to Telegram first.".to_string());
    }
    {
        let conn = state.db.lock().unwrap();
        if db::get_folder_v1(&conn, &folder_id)?.is_none() {
            return Err("That folder was not found. Refresh the folder list and try again.".to_string());
        }
    }
    let settings = load_settings();
    let mut files: Vec<(PathBuf, Option<String>)> = Vec::new();
    for p in &paths {
        let path = PathBuf::from(p);
        if path.is_file() {
            files.push((path, None));
        } else if path.is_dir() {
            collect_files(&path, &mut files)?;
        }
    }
    let mut ids = Vec::new();
    for (path, rel) in files {
        let caption = if settings.protect_metadata { None } else { rel };
        ids.push(queue_encrypted(&state.db, &path, &folder_id, caption, settings.protect_metadata)?);
    }
    let queued = ids.len();
    for id in ids {
        engine::spawn_transfer(app.clone(), id).await;
    }
    Ok(UploadResult { queued })
}

fn collect_files(root: &Path, out: &mut Vec<(PathBuf, Option<String>)>) -> Result<(), String> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .map_err(|e| format!("could not read folder: {e}"))?
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if entry.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            let Ok(ft) = entry.file_type() else { continue };
            let path = entry.path();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .ok()
                    .filter(|r| r.components().count() > 1)
                    .map(|r| r.to_string_lossy().replace('\\', "/"));
                out.push((path, rel));
                if out.len() > MAX_UPLOAD_FILES {
                    return Err(format!("More than {MAX_UPLOAD_FILES} files. Upload smaller parts."));
                }
            }
        }
    }
    Ok(())
}

fn random_upload_name() -> String {
    use rand::RngCore;
    let mut b = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut b);
    format!("nx-{}{}", vault::hex(&b), format::SUFFIX)
}

fn queue_encrypted(db: &Db, path: &Path, folder_id: &str, caption: Option<String>, protect: bool) -> Result<String, String> {
    let orig_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let mime = crate::guess_mime(path);
    let size = std::fs::metadata(path).map(|m| m.len() as i64).unwrap_or(0);
    let upload_name = if protect {
        random_upload_name()
    } else {
        format!("{}{}", telegram::sanitize_filename(&orig_name), format::SUFFIX)
    };
    let transfer = Transfer {
        id: uuid::Uuid::new_v4().to_string(),
        name: upload_name,
        kind: "upload".to_string(),
        progress: 0.0,
        status: "queued".to_string(),
        size,
        speed_bps: 0,
        source_path: Some(path.to_string_lossy().into_owned()),
        file_id: None,
        error: None,
    };
    let extra = TransferExtra {
        folder_id: Some(folder_id.to_string()),
        caption,
        temp_source: false,
        ..Default::default()
    };
    let conn = db.lock().unwrap();
    db::insert_transfer_v1(&conn, &transfer, &extra, telegram::now_unix())?;
    conn.execute(
        "INSERT OR REPLACE INTO crypto_transfers (transfer_id, orig_name, orig_mime, protect_name, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![transfer.id, orig_name, mime, protect as i64, telegram::now_unix()],
    )
    .map_err(|e| e.to_string())?;
    Ok(transfer.id)
}

/// v1.0 polish: an upload queued by another module (remote URL upload,
/// Folder Sync) that should be encrypted. Needs the vault unlocked.
/// Returns the Telegram upload name (store it as the transfer's name)
/// and whether names are protected (then send no caption).
pub fn encrypted_upload_name(orig_name: &str) -> Result<(String, bool), String> {
    current_key()?;
    let protect = load_settings().protect_metadata;
    let name = if protect {
        random_upload_name()
    } else {
        format!("{}{}", telegram::sanitize_filename(orig_name), format::SUFFIX)
    };
    Ok((name, protect))
}

/// v1.0 polish: mark an inserted upload row as encrypted, so the engine
/// seals the file in `before_upload` (pairs with `encrypted_upload_name`).
pub fn register_encrypted_upload(
    conn: &rusqlite::Connection,
    transfer_id: &str,
    orig_name: &str,
    plain_path: &Path,
    protect: bool,
) -> Result<(), String> {
    let mime = crate::guess_mime(plain_path);
    conn.execute(
        "INSERT OR REPLACE INTO crypto_transfers (transfer_id, orig_name, orig_mime, protect_name, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![transfer_id, orig_name, mime, protect as i64, telegram::now_unix()],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/* -------------------------------------------------------- engine hooks */

pub fn is_protected_name(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(format::SUFFIX)
}

/// The sealed temp copy an encrypted upload sends instead of the
/// plain file, and the progress the upload should resume from.
pub struct Sealed {
    pub path: PathBuf,
    pub start_progress: f64,
    /// v1.0.14: the Telegram name to record (a locked folder renames a
    /// plain upload to a random `.nxenc` name).
    pub upload_name: Option<String>,
    /// v1.0.14: send no caption (it could carry a file or folder name).
    pub drop_caption: bool,
}

/// Called by the engine before an upload. `None` = a normal upload.
/// The sealed copy is kept until the transfer ends so a resumed upload
/// sends exactly the same bytes; if it is gone, the upload restarts.
pub async fn before_upload(db: &Db, transfer: &Transfer, plain: &Path) -> Result<Option<Sealed>, String> {
    // v1.0.14: uploads into a locked folder are always encrypted with
    // the folder's key (whatever queued them: upload, sync, share sheet…).
    let auto = crate::folder_lock::prepare_upload(db, transfer, plain)?;
    let row: Option<(String, String, i64, Option<String>)> = {
        let conn = db.lock().unwrap();
        conn.query_row(
            "SELECT orig_name, orig_mime, protect_name, key_ref FROM crypto_transfers WHERE transfer_id = ?1",
            rusqlite::params![transfer.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .ok()
    };
    let Some((orig_name, orig_mime, protect, key_ref)) = row else {
        return Ok(None);
    };
    let folder_ref = key_ref.as_deref().and_then(|k| k.strip_prefix("folder:")).map(str::to_string);
    let tg_name = auto.clone().unwrap_or_else(|| transfer.name.clone());
    let dir = dirs()?.seal.join(&transfer.id);
    let file_name = Path::new(&tg_name)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(random_upload_name);
    let path = dir.join(file_name);
    let drop_caption = folder_ref.is_some() || protect != 0;
    if path.is_file() {
        return Ok(Some(Sealed {
            path,
            start_progress: transfer.progress,
            upload_name: Some(tg_name),
            drop_caption,
        }));
    }
    let (master, vault_id) = match &folder_ref {
        Some(fid) => folder_key(fid).ok_or_else(|| crate::folder_lock::LOCKED_FOLDER_MSG.to_string())?,
        None => current_key()?,
    };
    if transfer.progress > 0.0 {
        let conn = db.lock().unwrap();
        let _ = db::update_transfer_progress(&conn, &transfer.id, 0.0, 0);
    }
    let plain = plain.to_path_buf();
    let out = path.clone();
    blocking(move || {
        std::fs::create_dir_all(&dir).map_err(|e| format!("could not create a temp folder: {e}"))?;
        let size = std::fs::metadata(&plain).map_err(|e| format!("could not read file: {e}"))?.len();
        let mut input = std::io::BufReader::new(std::fs::File::open(&plain).map_err(|e| format!("could not read file: {e}"))?);
        let part = PathBuf::from(format!("{}.part", out.display()));
        let mut w = std::io::BufWriter::new(std::fs::File::create(&part).map_err(|e| format!("could not create encrypted file: {e}"))?);
        let meta = FileMeta { name: orig_name, mime: orig_mime };
        let flags = if protect != 0 { format::FLAG_PROTECTED_NAME } else { 0 };
        format::encrypt_stream(&master, &vault_id, &meta, flags, format::DEFAULT_CHUNK, size, &mut input, &mut w)
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&part);
            })?;
        drop(w);
        std::fs::rename(&part, &out).map_err(|e| format!("could not finish encrypted file: {e}"))?;
        Ok(())
    })
    .await?;
    Ok(Some(Sealed {
        path,
        start_progress: 0.0,
        upload_name: Some(tg_name),
        drop_caption,
    }))
}

/// Called by the engine after an upload's file row was written.
pub fn after_upload(conn: &rusqlite::Connection, transfer_id: &str, file_id: &str) {
    let row: Option<(String, String, i64, Option<String>)> = conn
        .query_row(
            "SELECT c.orig_name, c.orig_mime, t.size, c.key_ref FROM crypto_transfers c JOIN transfers t ON t.id = c.transfer_id
             WHERE c.transfer_id = ?1",
            rusqlite::params![transfer_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .ok();
    let Some((name, mime, size, key_ref)) = row else { return };
    let vault_id = match key_ref.as_deref() {
        Some(k) if k.starts_with("folder:") => folder_key(&k["folder:".len()..]).map(|(_, id)| vault::hex(&id)),
        // v2.0.1 (item 13): a per-file lock records its own lock id, so
        // the preview knows the file by its own password, not the vault.
        Some(k) if k.starts_with("file:") => file_lock::lock_id_hex_for_file(conn, &k["file:".len()..]),
        _ => rt().lock().unwrap().vault_id.map(|v| vault::hex(&v)),
    };
    record_file(conn, file_id, &name, &mime, size, vault_id.as_deref(), None);
    // Secret-folder upload into a sub-folder: the caption carrying
    // the path was dropped before sending (it would leak the path in
    // clear text), so keep the path locally from the transfer; the
    // sealed-caption sync then publishes it encrypted, and every
    // other device shows the file in the same sub-folder.
    if key_ref.as_deref().is_some_and(|k| k.starts_with("folder:")) {
        let caption: Option<String> = conn
            .query_row("SELECT caption FROM transfers WHERE id = ?1", rusqlite::params![transfer_id], |r| r.get(0))
            .ok()
            .flatten();
        if let Some(dir) = caption.as_deref().and_then(|c| {
            c.lines()
                .find_map(|l| l.trim_start().strip_prefix("📁 "))
                .map(|d| d.trim().to_string())
                .filter(|d| !d.is_empty())
        }) {
            let _ = conn.execute(
                "INSERT INTO file_dirs (file_id, dir) VALUES (?1, ?2)
                 ON CONFLICT(file_id) DO UPDATE SET dir = excluded.dir",
                rusqlite::params![file_id, dir],
            );
        }
    }
    let _ = conn.execute("DELETE FROM crypto_transfers WHERE transfer_id = ?1", rusqlite::params![transfer_id]);
}

fn record_file(
    conn: &rusqlite::Connection,
    file_id: &str,
    name: &str,
    mime: &str,
    size: i64,
    vault_id: Option<&str>,
    enc_local: Option<&str>,
) {
    // v1.0.15 (item 6): a rename is a display-name override on the row
    // (the sealed Telegram name never changes). The recorded original
    // name must follow it, or the next download would revert the rename
    // to the name sealed in the NXENC header.
    let display: Option<String> = conn
        .query_row("SELECT display_name FROM files WHERE id = ?1", rusqlite::params![file_id], |r| r.get(0))
        .ok()
        .flatten();
    let name_owned;
    let name = match display.filter(|n| !n.trim().is_empty()) {
        Some(d) => {
            name_owned = d;
            name_owned.as_str()
        }
        None => name,
    };
    let _ = conn.execute(
        "INSERT OR REPLACE INTO crypto_files (file_id, orig_name, orig_mime, plain_size, vault_id, enc_local_path)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![file_id, name, mime, size, vault_id, enc_local],
    );
    let kind = telegram::kind_from_name_or_mime(name, mime);
    let _ = conn.execute(
        "UPDATE files SET kind = ?1, mime = ?2 WHERE id = ?3",
        rusqlite::params![kind, mime, file_id],
    );
}

/// Called by the engine when a transfer ends (done, skipped, cancelled):
/// remove its sealed temp copy.
pub fn forget_transfer(transfer_id: &str) {
    if let Ok(d) = dirs() {
        if !transfer_id.is_empty() && !transfer_id.contains(['/', '\\', '.']) {
            let _ = std::fs::remove_dir_all(d.seal.join(transfer_id));
        }
    }
}

/// Called by the engine before a download: protected files need the
/// vault unlocked.
pub fn before_download(file: &DriveFile) -> Result<(), String> {
    // v1.0.14: nothing leaves a locked folder until it is unlocked.
    if crate::folder_lock::is_folder_hidden(&file.folder_id) {
        return Err(crate::folder_lock::LOCKED_FOLDER_MSG.to_string());
    }
    if is_protected_name(&file.name) && !is_unlocked() && !folder_key_unlocked(&file.folder_id) && !file_key_unlocked(&file.id) {
        return Err(LOCKED_MSG.to_string());
    }
    // v2.0.1 (item 13): a download in progress counts as use — the
    // idle relock must not fire while the bytes are still coming.
    touch_folder_key(&file.folder_id);
    touch_file_key(&file.id);
    Ok(())
}

fn has_magic_file(path: &Path) -> bool {
    use std::io::Read;
    let mut b = [0u8; 6];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok()
        && format::has_magic(&b)
}

/// Called by the engine after a download finished (or was copied from
/// the cache) to `saved`. Encrypted files are decrypted to their
/// original name — next to it in a chosen folder (the encrypted copy is
/// then removed), or into the private decrypted cache.
pub async fn after_download(db: &Db, file: &DriveFile, saved: &Path, extra: &TransferExtra) -> Result<(), String> {
    if !is_protected_name(&file.name) {
        return Ok(());
    }
    let dest_dir = extra.dest_dir.clone().map(PathBuf::from);
    let policy = extra.collision.clone().unwrap_or_else(|| "keep_both".to_string());
    let saved = saved.to_path_buf();
    if !has_magic_file(&saved) {
        // Copied from an already-decrypted cache file: just give it its name.
        let known: Option<String> = {
            let conn = db.lock().unwrap();
            conn.query_row(
                "SELECT orig_name FROM crypto_files WHERE file_id = ?1",
                rusqlite::params![file.id],
                |r| r.get(0),
            )
            .ok()
        };
        if let (Some(dir), Some(name)) = (&dest_dir, known) {
            if let Some(target) = engine::resolve_destination(dir, &name, &policy) {
                if target != saved {
                    let _ = std::fs::rename(&saved, &target);
                }
            }
        }
        return Ok(());
    }
    // v1.0.14: the header names the key (vault or a locked folder).
    let key_id = {
        let mut f = std::fs::File::open(&saved).map_err(|e| format!("could not open the download: {e}"))?;
        format::read_header(&mut f)?.vault_id
    };
    let master = key_for_id(&key_id)?;
    let vault_id = key_id;
    let plain_root = dirs()?.plain.clone();
    let file_id = file.id.clone();
    let saved_c = saved.clone();
    let dest_c = dest_dir.clone();
    // v1.0.15 (item 6): a renamed file downloads under its new name,
    // not the name sealed in the NXENC header.
    let preferred_name: Option<String> = {
        let conn = db.lock().unwrap();
        conn.query_row(
            "SELECT display_name FROM files WHERE id = ?1",
            rusqlite::params![file.id],
            |r| r.get(0),
        )
        .ok()
        .flatten()
        .filter(|n: &String| !n.trim().is_empty())
    };
    let result = blocking(move || -> Result<Option<(FileMeta, PathBuf, u64)>, String> {
        use std::io::{Seek, SeekFrom};
        let mut f = std::fs::File::open(&saved_c).map_err(|e| format!("could not open the download: {e}"))?;
        let header = format::read_header(&mut f)?;
        if header.vault_id != vault_id {
            return Err("This file was encrypted with a different vault. Import that vault's recovery bundle to open it.".to_string());
        }
        let fk = header.file_key(&master)?;
        let meta = header.meta(&fk)?;
        drop(fk);
        let name = preferred_name.clone().unwrap_or_else(|| meta.name.clone());
        let target = match &dest_c {
            Some(dir) => match engine::resolve_destination(dir, &name, &policy) {
                Some(t) => t,
                None => return Ok(None),
            },
            None => {
                let digest = <sha2::Sha256 as sha2::Digest>::digest(file_id.as_bytes());
                let tag = vault::hex(&digest[..8]);
                let dir = plain_root.join(tag);
                std::fs::create_dir_all(&dir).map_err(|e| format!("could not create a temp folder: {e}"))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&plain_root, std::fs::Permissions::from_mode(0o700));
                }
                dir.join(telegram::sanitize_filename(&name))
            }
        };
        f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let part = PathBuf::from(format!("{}.part", target.display()));
        let mut input = std::io::BufReader::new(f);
        let mut out = std::io::BufWriter::new(std::fs::File::create(&part).map_err(|e| format!("could not create file: {e}"))?);
        if let Err(e) = format::decrypt_stream(&master, &mut input, &mut out) {
            drop(out);
            let _ = std::fs::remove_file(&part);
            return Err(e);
        }
        drop(out);
        std::fs::rename(&part, &target).map_err(|e| format!("could not finish file: {e}"))?;
        Ok(Some((meta, target, header.plain_size)))
    })
    .await?;
    let Some((meta, target, size)) = result else {
        return Ok(()); // name taken and policy = skip: the encrypted copy stays
    };
    if dest_dir.is_some() {
        let _ = std::fs::remove_file(&saved);
    }
    let conn = db.lock().unwrap();
    let enc_local = if dest_dir.is_none() { Some(saved.to_string_lossy().into_owned()) } else { None };
    record_file(
        &conn,
        &file.id,
        &meta.name,
        &meta.mime,
        size as i64,
        Some(&vault::hex(&vault_id)),
        enc_local.as_deref(),
    );
    db::set_file_local_path(&conn, &file.id, &target.to_string_lossy())?;
    Ok(())
}

/* ------------------------------------------------ streaming / preview */

/// True when `path` is an NXENC1 container.
#[allow(dead_code)] // public API for the streaming server / previews
pub fn is_encrypted_file(path: &Path) -> bool {
    has_magic_file(path)
}

/// The encrypted cache copy of a downloaded protected file, if any.
#[allow(dead_code)] // public API for the streaming server / previews
pub fn encrypted_cache_path(db: &Db, file_id: &str) -> Option<PathBuf> {
    let conn = db.lock().unwrap();
    conn.query_row(
        "SELECT enc_local_path FROM crypto_files WHERE file_id = ?1",
        rusqlite::params![file_id],
        |r| r.get::<_, Option<String>>(0),
    )
    .ok()
    .flatten()
    .map(PathBuf::from)
    .filter(|p| p.is_file())
}

/// Plain size and metadata of an encrypted file (needs the vault unlocked).
#[allow(dead_code)] // public API for the streaming server / previews
pub fn inspect(path: &Path) -> Result<(u64, FileMeta), String> {
    let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let header = format::read_header(&mut f)?;
    let master = key_for_id(&header.vault_id)?;
    let fk = header.file_key(&master)?;
    Ok((header.plain_size, header.meta(&fk)?))
}

/// Plain size + original name/mime from a sealed file's first bytes
/// (the header alone, decrypted with the already-open key). This is
/// how another device learns what a secret-folder file is after the
/// password is entered, without downloading the whole file.
pub fn inspect_bytes(head: &[u8]) -> Result<(u64, FileMeta, [u8; 16]), String> {
    let header = format::read_header(&mut std::io::Cursor::new(head))?;
    let master = key_for_id(&header.vault_id)?;
    let fk = header.file_key(&master)?;
    Ok((header.plain_size, header.meta(&fk)?, header.vault_id))
}

/// Record a protected file's identity learned from its header, so its
/// real name/kind show and refreshes keep them. Only when this device
/// has no record yet (an existing record may hold a local sealed path).
pub fn record_identity(conn: &rusqlite::Connection, file_id: &str, meta: &FileMeta, size: u64, key_id: &[u8; 16]) {
    let known: bool = conn
        .query_row("SELECT COUNT(*) FROM crypto_files WHERE file_id = ?1", [file_id], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        > 0;
    if !known {
        record_file(conn, file_id, &meta.name, &meta.mime, size as i64, Some(&vault::hex(key_id)), None);
    }
}

/// Decrypt a whole sealed file held in memory (thumbnail making for a
/// secret-folder image on a device with no local copy). The key must
/// already be open — vault, unlocked folder, or file lock — exactly
/// like every other decrypt; plaintext never leaves the device.
pub fn decrypt_bytes(sealed: &[u8]) -> Result<Vec<u8>, String> {
    let header = format::read_header(&mut std::io::Cursor::new(sealed))?;
    let master = key_for_id(&header.vault_id)?;
    let mut out = Vec::new();
    format::decrypt_stream(&master, &mut std::io::Cursor::new(sealed), &mut out)?;
    Ok(out)
}

/// Ranged decrypt for streaming/preview (another module calls this,
/// e.g. a local media server answering HTTP Range requests). Reads
/// only the chunks covering `[start, start+len)`; blocking I/O, so call
/// it from `spawn_blocking`.
#[allow(dead_code)] // public API for the streaming server / previews
pub fn decrypt_range(path: &Path, start: u64, len: u64) -> Result<Vec<u8>, String> {
    let id = {
        let mut f = std::fs::File::open(path).map_err(|e| e.to_string())?;
        format::read_header(&mut f)?.vault_id
    };
    let master = key_for_id(&id)?;
    let mut f = std::io::BufReader::new(std::fs::File::open(path).map_err(|e| e.to_string())?);
    format::decrypt_range(&master, &mut f, start, len)
}
