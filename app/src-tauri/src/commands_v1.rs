//! v1.0 Tauri commands — the contract in `src/lib/api-v1.ts`.
//! Command and argument names match that file exactly (Tauri maps the
//! camelCase keys there to the snake_case parameters here).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager, State};

use crate::db::{self, DriveFileV1, FolderV1, Transfer, TransferExtra, TransferV1};
use crate::{engine, ensure_credentials, telegram, AppState, UploadResult};

type Db = Arc<std::sync::Mutex<rusqlite::Connection>>;

/// A folder (or the folder list) is re-read from Telegram at most this
/// often by the list commands; `nexa_sync_now` always re-reads.
const REFRESH_EVERY: Duration = Duration::from_secs(60);
const FOLDERS_KEY: &str = "\u{0}folders";
/// Remote (URL) uploads: Telegram's normal per-file limit.
const URL_UPLOAD_CAP: u64 = 2 * 1024 * 1024 * 1024;
/// v1.0.14: raised from 10 000 (a whole drive of ~250 000 files).
const MAX_FOLDER_FILES: usize = 500_000;

/// Last successful refresh per folder id (and the folder list), plus the
/// folder the UI listed last (what "Sync now" re-reads).
#[derive(Default)]
struct RefreshState {
    last: HashMap<String, Instant>,
    current_folder: Option<String>,
}

fn refresh_state() -> &'static std::sync::Mutex<RefreshState> {
    static S: std::sync::OnceLock<std::sync::Mutex<RefreshState>> = std::sync::OnceLock::new();
    S.get_or_init(|| std::sync::Mutex::new(RefreshState::default()))
}

fn is_fresh(key: &str) -> bool {
    refresh_state()
        .lock()
        .unwrap()
        .last
        .get(key)
        .is_some_and(|t| t.elapsed() < REFRESH_EVERY)
}

fn mark_fresh(key: &str) {
    refresh_state()
        .lock()
        .unwrap()
        .last
        .insert(key.to_string(), Instant::now());
}

/// v1.0.12 (live_sync.rs): a folder was just re-read from Telegram.
pub(crate) fn mark_folder_fresh(folder_id: &str) {
    mark_fresh(folder_id);
}

/// v1.0.12 (live_sync.rs): re-read from Telegram within `within`.
pub(crate) fn folder_refreshed_within(folder_id: &str, within: Duration) -> bool {
    refresh_state()
        .lock()
        .unwrap()
        .last
        .get(folder_id)
        .is_some_and(|t| t.elapsed() < within)
}

/// v1.0.12 (live_sync.rs): the folder the UI listed last.
pub(crate) fn current_folder() -> Option<String> {
    refresh_state().lock().unwrap().current_folder.clone()
}

async fn signed_in(app: &AppHandle, state: &AppState) -> bool {
    let _ = ensure_credentials(app, state).await;
    if state.telegram.api_id.lock().await.is_none() {
        return false;
    }
    state.telegram.is_authorized().await.unwrap_or(false)
}

async fn require_signed_in(app: &AppHandle, state: &AppState) -> Result<(), String> {
    if signed_in(app, state).await {
        Ok(())
    } else {
        Err("Sign in to Telegram first.".to_string())
    }
}


/// True on phones/tablets, where the v3.1.2 all-folder refresh must not
/// change behaviour (owner report was desktop-only; mobile was fine).
fn is_mobile_platform() -> bool {
    matches!(std::env::consts::OS, "android" | "ios")
}

/// v3.1.2: re-read EVERY folder's files from Telegram (stale ones only),
/// not just the folder the UI opened last. Smart views (Photos / Videos /
/// Documents / Favorites) and the folder item counts are computed from the
/// local index, so folders never opened on this device showed 0 items and
/// their files were missing from the smart views (desktop report
/// 2026-12-14; mobile looked right only because its index was populated).
/// Serialised so overlapping list calls share one pass; failures (offline)
/// fall back to the cached rows, folder by folder. Desktop only: on
/// mobile this keeps the old behaviour exactly — the folder list is
/// re-read when `mobile_folder_list_only` (the old list-folders path) and
/// nothing is refreshed for a smart view (the old smart-view path).
async fn refresh_all_folders(app: &AppHandle, state: &AppState, mobile_folder_list_only: bool) {
    if is_mobile_platform() {
        if mobile_folder_list_only && !is_fresh(FOLDERS_KEY) && signed_in(app, state).await {
            match state.telegram.refresh_folders(&state.db).await {
                Ok(_) => mark_fresh(FOLDERS_KEY),
                Err(e) => crate::app_log::warn(&format!("folder refresh failed: {e}")),
            }
        }
        return;
    }
    static GATE: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    let _guard = GATE.get_or_init(|| tokio::sync::Mutex::new(())).lock().await;
    if !signed_in(app, state).await {
        return;
    }
    if !is_fresh(FOLDERS_KEY) {
        match state.telegram.refresh_folders(&state.db).await {
            Ok(_) => mark_fresh(FOLDERS_KEY),
            Err(e) => crate::app_log::warn(&format!("folder refresh failed: {e}")),
        }
    }
    let ids: Vec<String> = {
        let conn = state.db.lock().unwrap();
        match db::list_folders_v1(&conn) {
            Ok(list) => list.into_iter().map(|f| f.base.id).collect(),
            Err(_) => return,
        }
    };
    for id in ids {
        if is_fresh(&id) || crate::folder_lock::is_folder_hidden(&id) {
            continue;
        }
        match state.telegram.refresh_files(&state.db, &id).await {
            Ok(_) => mark_fresh(&id),
            Err(e) => crate::app_log::warn(&format!("refresh of folder {id} failed: {e}")),
        }
    }
}

/// Secret folders: a plain file must never be forwarded into a locked
/// folder — Telegram would keep it unencrypted, with its real name,
/// caption and thumbnail. Uploading into the folder encrypts it, so
/// that is the way in. (Moving/copying within the same locked folder
/// only duplicates the sealed copy and stays allowed.)
fn guard_into_locked_folder(folder_id: &str, files: &[db::DriveFile]) -> Result<(), String> {
    if crate::folder_lock::is_locked_folder(folder_id) && files.iter().any(|f| f.folder_id != folder_id) {
        return Err(
            "Files cannot be moved or copied into a secret folder, because that would keep them unencrypted in Telegram. Open the secret folder and upload the files into it instead — uploads are encrypted automatically."
                .to_string(),
        );
    }
    Ok(())
}

fn check_folder(db: &Db, folder_id: &str) -> Result<(), String> {
    let conn = db.lock().unwrap();
    match db::get_folder_v1(&conn, folder_id)? {
        Some(_) => Ok(()),
        None => Err("That folder was not found. Refresh the folder list and try again.".to_string()),
    }
}

/* ------------------------------------------------------ startup/conn */

#[derive(Debug, Clone, Serialize)]
pub struct HealthStage {
    pub name: String,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StartupHealth {
    /// True when the app can run: database and app data are usable.
    /// Session and network problems are reported but do not block.
    pub ok: bool,
    pub stages: Vec<HealthStage>,
}

#[tauri::command]
pub async fn nexa_get_startup_health(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<StartupHealth, String> {
    let mut stages = Vec::new();
    // Database: a trivial query.
    let db_res = {
        let conn = state.db.lock().unwrap();
        conn.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
            .map(|_| ())
            .map_err(|e| format!("Database error: {e}"))
    };
    stages.push(stage("database", db_res));
    // App data: the directory exists and is writable.
    let data_res = (|| -> Result<(), String> {
        let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&dir).map_err(|e| format!("App data folder is not usable: {e}"))?;
        let probe = dir.join(".write-test");
        std::fs::write(&probe, b"ok").map_err(|e| format!("App data folder is read-only: {e}"))?;
        let _ = std::fs::remove_file(&probe);
        Ok(())
    })();
    stages.push(stage("app_data", data_res));
    // Session: a session file that exists must be readable. No session
    // (never signed in) is fine.
    let session_res = {
        let path = &state.telegram.session_path;
        if path.exists() {
            std::fs::read(path)
                .map(|_| ())
                .map_err(|e| format!("Telegram session file cannot be read: {e}"))
        } else {
            Ok(())
        }
    };
    stages.push(stage("session", session_res));
    // Network: can we reach a Telegram data center at all (no account
    // needed)? 5 s limit.
    let net_res = match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(("149.154.167.50", 443)),
    )
    .await
    {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("Telegram is not reachable: {e}")),
        Err(_) => Err("Telegram is not reachable (timed out).".to_string()),
    };
    stages.push(stage("network", net_res));
    let ok = stages.iter().take(2).all(|s| s.ok);
    for s in stages.iter().filter(|s| !s.ok) {
        crate::app_log::warn(&format!(
            "startup health: {} failed: {}",
            s.name,
            s.error.clone().unwrap_or_default()
        ));
    }
    Ok(StartupHealth { ok, stages })
}

fn stage(name: &str, res: Result<(), String>) -> HealthStage {
    HealthStage {
        name: name.to_string(),
        ok: res.is_ok(),
        error: res.err(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionStatus {
    pub connected: bool,
    pub ping_ms: Option<u64>,
}

#[tauri::command]
pub async fn nexa_get_connection_status(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ConnectionStatus, String> {
    let _ = ensure_credentials(&app, &state).await;
    if state.telegram.api_id.lock().await.is_none() {
        return Ok(ConnectionStatus {
            connected: false,
            ping_ms: None,
        });
    }
    match state.telegram.ping_ms(Duration::from_secs(8)).await {
        Ok(ms) => Ok(ConnectionStatus {
            connected: true,
            ping_ms: Some(ms),
        }),
        Err(_) => Ok(ConnectionStatus {
            connected: false,
            ping_ms: None,
        }),
    }
}

/// Re-read the folder list and the folder the UI showed last.
#[tauri::command]
pub async fn nexa_sync_now(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    require_signed_in(&app, &state).await?;
    if is_mobile_platform() {
        // Mobile: unchanged — folder list plus the folder shown last.
        state.telegram.refresh_folders(&state.db).await?;
        mark_fresh(FOLDERS_KEY);
        let current = refresh_state().lock().unwrap().current_folder.clone();
        if let Some(folder) = current {
            state.telegram.refresh_files(&state.db, &folder).await?;
            mark_fresh(&folder);
        }
        return Ok(());
    }
    // v3.1.2 (desktop): "Sync now" re-reads every folder, not only the open one.
    refresh_state().lock().unwrap().last.clear();
    refresh_all_folders(&app, &state, false).await;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct BandwidthToday {
    pub used_bytes: i64,
}

#[tauri::command]
pub async fn nexa_get_bandwidth_today(state: State<'_, AppState>) -> Result<BandwidthToday, String> {
    let conn = state.db.lock().unwrap();
    let used_bytes = db::bandwidth_for_day(&conn, &crate::transfers::today())?;
    Ok(BandwidthToday { used_bytes })
}

/// Folder holding the app log (for "Open log folder" in diagnostics).
#[tauri::command]
pub async fn nexa_get_log_dir() -> Result<String, String> {
    crate::app_log::log_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .ok_or_else(|| "The log is not available.".to_string())
}

/* -------------------------------------------------------------- files */

#[tauri::command]
pub async fn nexa_list_files_v1(
    app: AppHandle,
    state: State<'_, AppState>,
    folder_id: String,
) -> Result<Vec<DriveFileV1>, String> {
    refresh_state().lock().unwrap().current_folder = Some(folder_id.clone());
    // v1.0.14 (SECURITY): a locked folder lists nothing until unlocked.
    if crate::folder_lock::is_folder_hidden(&folder_id) {
        return Ok(Vec::new());
    }
    let known = check_folder(&state.db, &folder_id).is_ok();
    if known && !is_fresh(&folder_id) && signed_in(&app, &state).await {
        // A failed refresh (offline) falls back to the cached rows.
        match state.telegram.refresh_files(&state.db, &folder_id).await {
            Ok(_) => mark_fresh(&folder_id),
            Err(e) => crate::app_log::warn(&format!("refresh of a folder failed: {e}")),
        }
    }
    let conn = state.db.lock().unwrap();
    db::list_files_v1(&conn, &folder_id)
}

#[tauri::command]
pub async fn nexa_list_folders_v1(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<FolderV1>, String> {
    // v3.1.2 (desktop): refresh every folder's files too, so item counts
    // are right even for folders never opened on this device.
    refresh_all_folders(&app, &state, true).await;
    let conn = state.db.lock().unwrap();
    db::list_folders_v1(&conn)
}

#[tauri::command]
pub async fn nexa_list_smart_view(
    app: AppHandle,
    state: State<'_, AppState>,
    view: String,
) -> Result<Vec<DriveFileV1>, String> {
    // v3.1.2 (desktop): the smart view reads the local index — make sure
    // every folder is indexed first, or Photos/Videos/Documents only show
    // the files of folders opened before on this device.
    refresh_all_folders(&app, &state, false).await;
    let conn = state.db.lock().unwrap();
    // Secret folders: their files never appear in smart views while locked.
    let hidden = crate::folder_lock::hidden_folders(&conn);
    Ok(db::list_smart_view(&conn, &view, telegram::now_unix())?
        .into_iter()
        .filter(|f| !hidden.contains(&f.base.folder_id))
        .collect())
}

#[tauri::command]
pub async fn nexa_search_local(
    state: State<'_, AppState>,
    query: String,
    folder_id: Option<String>,
) -> Result<Vec<DriveFileV1>, String> {
    let conn = state.db.lock().unwrap();
    let hidden = crate::folder_lock::hidden_folders(&conn);
    Ok(db::search_local(&conn, &query, folder_id.as_deref())?
        .into_iter()
        .filter(|f| !hidden.contains(&f.base.folder_id))
        .collect())
}

#[tauri::command]
pub async fn nexa_search_global(
    app: AppHandle,
    state: State<'_, AppState>,
    query: String,
) -> Result<Vec<DriveFileV1>, String> {
    let query = query.trim().to_string();
    if query.is_empty() {
        return Ok(Vec::new());
    }
    require_signed_in(&app, &state).await?;
    let found = state.telegram.search_global(&state.db, &query, 100).await?;
    let conn = state.db.lock().unwrap();
    let mut out = Vec::with_capacity(found.len());
    for f in found {
        if crate::folder_lock::is_folder_hidden(&f.folder_id) {
            continue;
        }
        if let Some(row) = db::get_file_v1(&conn, &f.id)? {
            out.push(row);
        }
    }
    Ok(out)
}

#[tauri::command]
pub async fn nexa_record_file_open(state: State<'_, AppState>, file_id: String) -> Result<(), String> {
    let conn = state.db.lock().unwrap();
    db::record_file_open(&conn, &file_id, telegram::now_unix())
}

#[tauri::command]
pub async fn nexa_toggle_pin(state: State<'_, AppState>, file_id: String) -> Result<bool, String> {
    let conn = state.db.lock().unwrap();
    db::toggle_pin_row(&conn, &file_id)
}

#[tauri::command]
pub async fn nexa_get_telegram_link(
    state: State<'_, AppState>,
    file_id: String,
) -> Result<Option<String>, String> {
    let conn = state.db.lock().unwrap();
    let file = db::get_file(&conn, &file_id)?.ok_or("File not found in the local index.")?;
    let Some(remote_id) = file.remote_id else {
        return Ok(None);
    };
    let folder = db::get_folder_v1(&conn, &file.folder_id)?;
    Ok(folder
        .and_then(|f| f.username)
        .filter(|u| !u.is_empty())
        .map(|u| format!("https://t.me/{u}/{remote_id}")))
}

/// Bulk delete. Telegram messages are deleted first; a row is removed
/// only when its message is gone. Returns the ids that failed.
#[tauri::command]
pub async fn nexa_delete_files(
    app: AppHandle,
    state: State<'_, AppState>,
    file_ids: Vec<String>,
) -> Result<Vec<String>, String> {
    let files: Vec<db::DriveFile> = {
        let conn = state.db.lock().unwrap();
        file_ids
            .iter()
            .filter_map(|id| db::get_file(&conn, id).ok().flatten())
            .collect()
    };
    let mut failed: Vec<String> = file_ids
        .iter()
        .filter(|id| !files.iter().any(|f| &f.id == *id))
        .cloned()
        .collect();
    let mut by_folder: HashMap<String, Vec<&db::DriveFile>> = HashMap::new();
    let mut local_only: Vec<&db::DriveFile> = Vec::new();
    for f in &files {
        if f.remote_id.is_some() {
            by_folder.entry(f.folder_id.clone()).or_default().push(f);
        } else {
            local_only.push(f);
        }
    }
    // Locked secret folders: nothing is deleted while locked (the
    // password opens the folder first, as for viewing). Sync a
    // sealed file's folder first if it is not known secret here.
    {
        let mut folders: Vec<String> = by_folder.keys().cloned().collect();
        folders.sort();
        folders.dedup();
        for folder in folders {
            if !crate::folder_lock::is_locked_folder(&folder) {
                crate::folder_lock::sync_folder_now(&state, &folder).await;
            }
        }
        let locked: Vec<String> = by_folder
            .keys()
            .filter(|f| crate::folder_lock::is_folder_hidden(f))
            .cloned()
            .collect();
        for folder in locked {
            if let Some(group) = by_folder.remove(&folder) {
                failed.extend(group.iter().map(|f| f.id.clone()));
            }
        }
    }
    let online = by_folder.is_empty() || signed_in(&app, &state).await;
    let mut deleted: Vec<String> = local_only.iter().map(|f| f.id.clone()).collect();
    for (folder, group) in by_folder {
        if !online {
            failed.extend(group.iter().map(|f| f.id.clone()));
            continue;
        }
        let ids: Vec<i32> = group.iter().filter_map(|f| f.remote_id.map(|r| r as i32)).collect();
        match state.telegram.delete_messages_in(&state.db, &folder, &ids).await {
            Ok(()) => deleted.extend(group.iter().map(|f| f.id.clone())),
            Err(e) => {
                crate::app_log::warn(&format!("bulk delete failed: {e}"));
                failed.extend(group.iter().map(|f| f.id.clone()));
            }
        }
    }
    let conn = state.db.lock().unwrap();
    for id in deleted {
        let _ = db::delete_file_row(&conn, &id);
    }
    Ok(failed)
}

/// Bulk move between folders on Telegram (forward + delete original),
/// then re-key the rows. Returns the ids that failed.
#[tauri::command]
pub async fn nexa_move_files(
    app: AppHandle,
    state: State<'_, AppState>,
    file_ids: Vec<String>,
    folder_id: String,
) -> Result<Vec<String>, String> {
    check_folder(&state.db, &folder_id)?;
    require_signed_in(&app, &state).await?;
    let files: Vec<db::DriveFile> = {
        let conn = state.db.lock().unwrap();
        file_ids
            .iter()
            .filter_map(|id| db::get_file(&conn, id).ok().flatten())
            .collect()
    };
    guard_into_locked_folder(&folder_id, &files)?;
    let mut failed: Vec<String> = file_ids
        .iter()
        .filter(|id| !files.iter().any(|f| &f.id == *id))
        .cloned()
        .collect();
    let mut by_folder: HashMap<String, Vec<&db::DriveFile>> = HashMap::new();
    for f in &files {
        if f.folder_id == folder_id {
            continue; // already there
        }
        if crate::folder_lock::is_folder_hidden(&f.folder_id) {
            failed.push(f.id.clone()); // secret folder is locked: nothing leaves it
            continue;
        }
        if f.remote_id.is_none() {
            failed.push(f.id.clone());
            continue;
        }
        by_folder.entry(f.folder_id.clone()).or_default().push(f);
    }
    for (from, group) in by_folder {
        let ids: Vec<i32> = group.iter().map(|f| f.remote_id.unwrap_or(0) as i32).collect();
        match state.telegram.move_messages(&state.db, &from, &folder_id, &ids).await {
            Ok(new_ids) => {
                let conn = state.db.lock().unwrap();
                for (f, new_id) in group.iter().zip(new_ids) {
                    match new_id {
                        Some(n) => {
                            let new_row = telegram::file_row_id(&folder_id, n);
                            if db::rekey_file_row(&conn, &f.id, &new_row, &folder_id, Some(n as i64)).is_err() {
                                failed.push(f.id.clone());
                            }
                        }
                        None => failed.push(f.id.clone()),
                    }
                }
            }
            Err(e) => {
                crate::app_log::warn(&format!("move failed: {e}"));
                failed.extend(group.iter().map(|f| f.id.clone()));
            }
        }
    }
    Ok(failed)
}

/// v1.0.15 (LIBRARY, item 12a): bulk copy — forward the files to the
/// target folder WITHOUT deleting the originals (move = forward + delete).
/// Copying into the same folder is allowed: the old file stays and the new
/// one gets the same-name suffix (item 17). Split (> 2 GB) files copy with
/// all of their parts and a copied manifest. Returns the ids that could
/// not be copied.
#[tauri::command]
pub async fn nexa_copy_files(
    app: AppHandle,
    state: State<'_, AppState>,
    file_ids: Vec<String>,
    folder_id: String,
) -> Result<Vec<String>, String> {
    check_folder(&state.db, &folder_id)?;
    require_signed_in(&app, &state).await?;
    let files: Vec<db::DriveFile> = {
        let conn = state.db.lock().unwrap();
        file_ids
            .iter()
            .filter_map(|id| db::get_file(&conn, id).ok().flatten())
            .collect()
    };
    guard_into_locked_folder(&folder_id, &files)?;
    let mut failed: Vec<String> = file_ids
        .iter()
        .filter(|id| !files.iter().any(|f| &f.id == *id))
        .cloned()
        .collect();
    let mut by_folder: HashMap<String, Vec<&db::DriveFile>> = HashMap::new();
    for f in &files {
        if crate::folder_lock::is_folder_hidden(&f.folder_id) {
            failed.push(f.id.clone()); // secret folder is locked: nothing leaves it
            continue;
        }
        if f.remote_id.is_none() {
            failed.push(f.id.clone());
            continue;
        }
        by_folder.entry(f.folder_id.clone()).or_default().push(f);
    }
    for (from, group) in by_folder {
        let ids: Vec<i32> = group.iter().map(|f| f.remote_id.unwrap_or(0) as i32).collect();
        match state.telegram.copy_messages(&state.db, &from, &folder_id, &ids).await {
            Ok((new_ids, moved_map)) => {
                for (f, new_id) in group.iter().zip(new_ids) {
                    let Some(n) = new_id else {
                        failed.push(f.id.clone());
                        continue;
                    };
                    let new_row = telegram::file_row_id(&folder_id, n);
                    // DB work in a short scope: the lock must be released
                    // before the Telegram caption call below (it locks too).
                    let (name, dir, is_split, ok) = {
                        let conn = state.db.lock().unwrap();
                        // Same-name rule (item 17) against the target
                        // place, decided before the row is written.
                        let dir = crate::nexa_paths::dir_of(&conn, &f.id);
                        let (name, _) = db::resolve_upload_name(&conn, &folder_id, &dir, &f.name, f.size)
                            .unwrap_or_else(|_| (f.name.clone(), false));
                        let mut row = (*f).clone();
                        row.id = new_row.clone();
                        row.folder_id = folder_id.clone();
                        row.remote_id = Some(n as i64);
                        row.local_path = None;
                        let ok = db::upsert_file(&conn, &row).is_ok();
                        if ok {
                            if name != f.name {
                                let _ = db::rename_file_row(&conn, &new_row, &name);
                            }
                            if !dir.is_empty() {
                                crate::nexa_paths::store_dir(&conn, &new_row, Some(&dir));
                            }
                        }
                        // Split file: copy the part manifest to the new ids.
                        let is_split = ok
                            && crate::split_files::after_copy(&conn, &f.id, &new_row, &moved_map).is_some();
                        (name, dir, is_split, ok)
                    };
                    if !ok {
                        failed.push(f.id.clone());
                        continue;
                    }
                    // Split file: refresh the manifest caption on the copy.
                    // Inside a secret folder the plain-name caption would
                    // leak the name; the sealed-caption sweep rewrites it.
                    if is_split && !crate::folder_lock::is_locked_folder(&folder_id) {
                        let caption = {
                            let conn = state.db.lock().unwrap();
                            crate::split_files::caption_after(
                                &conn,
                                &new_row,
                                &name,
                                crate::nexa_paths::caption_for_dir(&dir).as_deref(),
                            )
                        };
                        if let Some(caption) = caption {
                            let _ = state.telegram.set_message_caption(&state.db, &folder_id, n, &caption).await;
                        }
                    }
                }
            }
            Err(e) => {
                crate::app_log::warn(&format!("copy failed: {e}"));
                failed.extend(group.iter().map(|f| f.id.clone()));
            }
        }
    }
    Ok(failed)
}

/// Queue downloads into `dir` (None = the system Downloads folder) with
/// a name-collision policy. Returns the ids that could not be queued.
#[tauri::command]
pub async fn nexa_download_files_to(
    app: AppHandle,
    state: State<'_, AppState>,
    file_ids: Vec<String>,
    dir: Option<String>,
    collision: String,
) -> Result<Vec<String>, String> {
    let policy = match collision.as_str() {
        "keep_both" | "skip" | "replace" => collision.clone(),
        _ => return Err("Unknown collision policy.".to_string()),
    };
    let explicit = dir.filter(|d| !d.trim().is_empty());
    // v1.0.4 Android: no folder chosen → per-transfer private staging,
    // published to Download/Nexa TG Drive when complete.
    let android_public = explicit.is_none() && cfg!(target_os = "android");
    let dir: PathBuf = match explicit {
        Some(d) => PathBuf::from(d),
        None => default_download_dir(&app)?,
    };
    if !android_public {
        std::fs::create_dir_all(&dir).map_err(|e| format!("could not use the download folder: {e}"))?;
    }
    let mut failed = Vec::new();
    let mut queued = Vec::new();
    {
        let conn = state.db.lock().unwrap();
        for id in &file_ids {
            let Some(file) = db::get_file(&conn, id)? else {
                failed.push(id.clone());
                continue;
            };
            if file.remote_id.is_none() && file.local_path.is_none() {
                failed.push(id.clone());
                continue;
            }
            let transfer = Transfer {
                id: uuid::Uuid::new_v4().to_string(),
                name: file.name.clone(),
                kind: "download".to_string(),
                progress: 0.0,
                status: "queued".to_string(),
                size: file.size,
                speed_bps: 0,
                source_path: None,
                file_id: Some(file.id.clone()),
                error: None,
            };
            let this_dir = if android_public {
                let d = crate::android_native::public_staging_dir(&app, &transfer.id).ok_or("no download folder available")?;
                std::fs::create_dir_all(&d).map_err(|e| format!("could not prepare the download: {e}"))?;
                d
            } else {
                dir.clone()
            };
            let extra = TransferExtra {
                folder_id: Some(file.folder_id.clone()),
                dest_dir: Some(this_dir.to_string_lossy().into_owned()),
                collision: Some(policy.clone()),
                ..Default::default()
            };
            db::insert_transfer_v1(&conn, &transfer, &extra, telegram::now_unix())?;
            queued.push(transfer.id);
        }
    }
    if !queued.is_empty() {
        let _ = ensure_credentials(&app, &state).await;
    }
    for id in queued {
        engine::spawn_transfer(app.clone(), id).await;
    }
    Ok(failed)
}

fn default_download_dir(app: &AppHandle) -> Result<PathBuf, String> {
    // v1.0.7 iOS: the app's Documents folder is what the Files app shows
    // (On My iPhone › Nexa TG Drive, via UIFileSharingEnabled +
    // LSSupportsOpeningDocumentsInPlace in Info.ios.plist).
    #[cfg(target_os = "ios")]
    if let Ok(d) = app.path().document_dir() {
        return Ok(d.join("Nexa TG Drive"));
    }
    if let Ok(d) = app.path().download_dir() {
        return Ok(d.join("Nexa TG Drive"));
    }
    app.path()
        .app_data_dir()
        .map(|d| d.join("downloads"))
        .map_err(|e| format!("no download folder available: {e}"))
}

/* ------------------------------------------------------------ uploads */

fn queue_upload(
    db: &Db,
    path: &Path,
    folder_id: &str,
    caption: Option<String>,
    temp_source: bool,
) -> Result<String, String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let size = std::fs::metadata(path).map(|m| m.len() as i64).unwrap_or(0);
    // v1.0.15 (LIBRARY, item 17): pick the suffixed name now so the queued
    // transfer already shows the name the file will upload as. An exact
    // duplicate is still queued and skipped at run time (item 12e), where
    // the Transfers list can show the reason.
    let dir = caption
        .as_deref()
        .and_then(|c| crate::nexa_paths::dir_from_caption(c, &name))
        .unwrap_or_default();
    let name = {
        let conn = db.lock().unwrap();
        db::resolve_upload_name(&conn, folder_id, &dir, &name, size)
            .map(|(n, _)| n)
            .unwrap_or(name)
    };
    let transfer = Transfer {
        id: uuid::Uuid::new_v4().to_string(),
        name,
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
        temp_source,
        ..Default::default()
    };
    let conn = db.lock().unwrap();
    db::insert_transfer_v1(&conn, &transfer, &extra, telegram::now_unix())?;
    Ok(transfer.id)
}

#[tauri::command]
pub async fn nexa_upload_files_to(
    app: AppHandle,
    state: State<'_, AppState>,
    paths: Vec<String>,
    folder_id: String,
    // v3.0.0: the open sub-folder path inside `folder_id` (None/"" = its
    // root), so an upload started inside a sub-folder lands there.
    subdir: Option<String>,
) -> Result<UploadResult, String> {
    require_signed_in(&app, &state).await?;
    check_folder(&state.db, &folder_id)?;
    let subdir = crate::nexa_paths::clean_dir(subdir.as_deref().unwrap_or_default());
    let mut ids = Vec::new();
    for p in paths {
        let path = PathBuf::from(&p);
        if path.is_file() {
            let temp = crate::android_native::is_intake_copy(&path);
            let caption = crate::nexa_paths::caption_for_dir(&subdir);
            ids.push(queue_upload(&state.db, &path, &folder_id, caption, temp)?);
        } else if path.is_dir() {
            // A dropped folder uploads its files (not zipped), keeping its
            // folder structure as Nexa sub-folders (v1.0.14).
            let walk_root = path.clone();
            let (mut files, _) = tokio::task::spawn_blocking(move || walk_files(&walk_root))
                .await
                .map_err(|e| format!("could not read folder: {e}"))??;
            prefix_dirs(&mut files, &subdir);
            ids.extend(queue_uploads_batch(&state.db, &files, &folder_id)?);
        }
    }
    let queued = ids.len();
    engine::spawn_many(app.clone(), ids).await;
    Ok(UploadResult { queued })
}

/// One file of a folder upload: its path, size and the Nexa sub-folder
/// it goes into (v1.0.14: the picked folder's own name + its sub-folders,
/// written as the `📁 a/b` caption line — see nexa_paths.rs).
struct WalkItem {
    path: PathBuf,
    size: i64,
    dir: String,
    /// File name when `path` is not a file path (Android content:// URI).
    name: Option<String>,
}

/// Files under `root` (recursive, no symlinks, no hidden entries, no
/// system folders of a drive root such as `$RECYCLE.BIN`). Unreadable
/// sub-folders are skipped (counted in the second value).
fn walk_files(root: &Path) -> Result<(Vec<WalkItem>, usize), String> {
    let mut out = Vec::new();
    let mut skipped = 0usize;
    let label = crate::nexa_paths::root_label(root);
    let mut stack = vec![(root.to_path_buf(), label)];
    while let Some((dir, nexa_dir)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if dir == root => return Err(format!("could not read folder: {e}")),
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let mut entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        let top = dir == root;
        let mut subdirs = Vec::new();
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                if crate::nexa_paths::is_system_dir_at(&name, top) {
                    continue;
                }
                let seg = crate::nexa_paths::clean_segment(&name).unwrap_or_else(|| "folder".into());
                subdirs.push((path, format!("{nexa_dir}/{seg}")));
            } else if ft.is_file() && !crate::nexa_paths::is_system_file(&name) {
                let size = entry.metadata().map(|m| m.len() as i64).unwrap_or(0);
                out.push(WalkItem { path, size, dir: nexa_dir.clone(), name: None });
                if out.len() > MAX_FOLDER_FILES {
                    return Err(format!(
                        "This folder has more than {MAX_FOLDER_FILES} files. Zip it or upload smaller parts."
                    ));
                }
            }
        }
        // Depth-first in name order (the stack pops the last first).
        stack.extend(subdirs.into_iter().rev());
    }
    Ok((out, skipped))
}

/// v3.0.0: put a walked folder's files under the open sub-folder path
/// (no-op at the folder root), keeping their own structure below it.
fn prefix_dirs(files: &mut [WalkItem], subdir: &str) {
    if subdir.is_empty() {
        return;
    }
    for f in files.iter_mut() {
        f.dir = if f.dir.is_empty() {
            subdir.to_string()
        } else {
            format!("{subdir}/{}", f.dir)
        };
    }
}

/// Queue many uploads in ONE database transaction (v1.0.14 scale fix:
/// 250 000 single inserts took minutes and held the DB lock between them).
fn queue_uploads_batch(db: &Db, items: &[WalkItem], folder_id: &str) -> Result<Vec<String>, String> {
    let conn = db.lock().unwrap();
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    let now = telegram::now_unix();
    let mut ids = Vec::with_capacity(items.len());
    for it in items {
        let name = it.name.clone().unwrap_or_else(|| {
            it.path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_string())
        });
        // v1.0.15 (LIBRARY, item 17): same-name suffix, as in queue_upload.
        let name = db::resolve_upload_name(&tx, folder_id, &it.dir, &name, it.size)
            .map(|(n, _)| n)
            .unwrap_or(name);
        let transfer = Transfer {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            kind: "upload".to_string(),
            progress: 0.0,
            status: "queued".to_string(),
            size: it.size,
            speed_bps: 0,
            source_path: Some(it.path.to_string_lossy().into_owned()),
            file_id: None,
            error: None,
        };
        let extra = TransferExtra {
            folder_id: Some(folder_id.to_string()),
            caption: crate::nexa_paths::caption_for_dir(&it.dir),
            ..Default::default()
        };
        db::insert_transfer_v1(&tx, &transfer, &extra, now)?;
        ids.push(transfer.id);
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(ids)
}

/// Upload a whole local folder as a real folder (v2.5.0 item 5): never
/// zipped — every file is queued into the same sub-folder structure,
/// on every platform. (The old `zip` flag and the zip branch were removed;
/// the Android SAF branch below never zipped either.)
#[tauri::command]
pub async fn nexa_upload_folder(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    folder_id: String,
    // v3.0.0: the open sub-folder path inside `folder_id` (None/"" = root);
    // the uploaded folder's structure is created under it.
    subdir: Option<String>,
) -> Result<UploadResult, String> {
    require_signed_in(&app, &state).await?;
    check_folder(&state.db, &folder_id)?;
    let subdir = crate::nexa_paths::clean_dir(subdir.as_deref().unwrap_or_default());
    // v1.0.14 (SYNC): Android folder from the system picker (content://):
    // every file is uploaded into the same sub-folder structure (no zip).
    if crate::saf::is_saf(&path) {
        let (a, tree) = (app.clone(), path.clone());
        let label = crate::nexa_paths::clean_segment(&tree_label(&path)).unwrap_or_else(|| "Folder".into());
        let entries = tokio::task::spawn_blocking(move || crate::saf::list_blocking(&a, &tree))
            .await
            .map_err(|e| format!("could not read folder: {e}"))??;
        let mut files: Vec<WalkItem> = entries
            .into_iter()
            .filter(|e| !e.rel.rsplit('/').next().is_some_and(crate::nexa_paths::is_system_file))
            .map(|e| {
                let parent = crate::nexa_paths::parent_of(&e.rel);
                let dir = if parent.is_empty() { label.clone() } else { format!("{label}/{}", crate::nexa_paths::clean_dir(&parent)) };
                WalkItem { name: Some(e.rel.rsplit('/').next().unwrap_or("file").to_string()), path: PathBuf::from(e.uri), size: e.size, dir }
            })
            .collect();
        if files.is_empty() {
            return Err("This folder has no files to upload.".to_string());
        }
        prefix_dirs(&mut files, &subdir);
        let ids = queue_uploads_batch(&state.db, &files, &folder_id)?;
        let queued = ids.len();
        engine::spawn_many(app.clone(), ids).await;
        return Ok(UploadResult { queued });
    }
    let root = PathBuf::from(&path);
    if !root.is_dir() {
        return Err("Choose a folder to upload.".to_string());
    }
    let walk_root = root.clone();
    let (mut files, skipped) = tokio::task::spawn_blocking(move || walk_files(&walk_root))
        .await
        .map_err(|e| format!("could not read folder: {e}"))??;
    if skipped > 0 {
        crate::app_log::warn(&format!("upload folder: {skipped} sub-folder(s) could not be read and were skipped"));
    }
    if files.is_empty() {
        return Err("This folder has no files to upload.".to_string());
    }
    // v2.5.0 (item 5): folders always upload as real folders — never zipped.
    prefix_dirs(&mut files, &subdir);
    let ids = queue_uploads_batch(&state.db, &files, &folder_id)?;
    let queued = ids.len();
    engine::spawn_many(app.clone(), ids).await;
    Ok(UploadResult { queued })
}

/// A fresh private temp directory under the app cache.
fn temp_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("cache")
        .join("tmp")
        .join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&dir).map_err(|e| format!("could not create a temp folder: {e}"))?;
    Ok(dir)
}

/// Remote upload: fetch the URL to a temp file (shown in the transfer
/// list while it downloads), then upload it like a local file.
#[tauri::command]
pub async fn nexa_upload_from_url(
    app: AppHandle,
    state: State<'_, AppState>,
    url: String,
    folder_id: String,
    encrypt: Option<bool>,
) -> Result<UploadResult, String> {
    require_signed_in(&app, &state).await?;
    check_folder(&state.db, &folder_id)?;
    let encrypt = encrypt.unwrap_or(false);
    if encrypt && !crate::crypto::is_unlocked() {
        return Err("Unlock encryption first (Settings → Encryption), then start the upload again.".to_string());
    }
    let url = url.trim().to_string();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("Enter a link that starts with http:// or https://".to_string());
    }
    // v1.0.8: OS certificate store + bundled roots, retries, redirects,
    // friendly errors; the full error chain goes to the app log (and, when
    // error reports are on, to the stats dashboard — host only, no link).
    let resp = match crate::remote_fetch::open(&url).await {
        Ok(r) => r,
        Err(e) => {
            crate::app_log::warn(&format!("remote upload failed: {}", e.detail));
            if !e.detail.contains(": HTTP ") {
                crate::report_login_error(&app, &state, &format!("remote upload: {}", e.detail));
            }
            return Err(e.user);
        }
    };
    let meta = crate::remote_fetch::ResponseMeta::from_response(&resp);
    if crate::remote_fetch::is_web_page(&meta, &url) {
        crate::app_log::info(&format!(
            "remote upload: {} answered with a web page ({})",
            crate::remote_fetch::host_of(&url),
            meta.content_type
        ));
        return Err("That link opens a web page, not a file. Open it in a browser and copy the direct download link (it usually ends in the file name).".to_string());
    }
    let length = resp.content_length();
    if length.is_some_and(|l| l > URL_UPLOAD_CAP) {
        return Err("That file is larger than 2 GB, which Telegram does not accept.".to_string());
    }
    let name = crate::remote_fetch::pick_file_name(&meta, &url);
    crate::app_log::info(&format!(
        "remote upload: {} → \"{}\" ({}, {} bytes, {})",
        crate::remote_fetch::host_of(&url),
        name,
        if meta.content_type.is_empty() { "no type" } else { meta.content_type.as_str() },
        length.map(|l| l.to_string()).unwrap_or_else(|| "unknown".into()),
        crate::remote_fetch::trust_mode()
    ));
    let tmp = temp_dir(&app)?.join(&name);
    // Encrypted (v1.0 polish): the row carries the sealed upload name and a
    // crypto_transfers entry, so the engine seals the fetched file first.
    let sealed_name = if encrypt { Some(crate::crypto::encrypted_upload_name(&name)?) } else { None };
    let transfer = Transfer {
        id: uuid::Uuid::new_v4().to_string(),
        name: sealed_name.as_ref().map(|(n, _)| n.clone()).unwrap_or_else(|| name.clone()),
        kind: "upload".to_string(),
        progress: 0.0,
        status: "active".to_string(),
        size: length.unwrap_or(0) as i64,
        speed_bps: 0,
        source_path: None,
        file_id: None,
        error: None,
    };
    {
        let conn = state.db.lock().unwrap();
        db::insert_transfer_v1(
            &conn,
            &transfer,
            &TransferExtra {
                folder_id: Some(folder_id.clone()),
                temp_source: true,
                ..Default::default()
            },
            telegram::now_unix(),
        )?;
        if let Some((_, protect)) = &sealed_name {
            crate::crypto::register_encrypted_upload(&conn, &transfer.id, &name, &tmp, *protect)?;
        }
    }
    let id = transfer.id.clone();
    let db = Arc::clone(&state.db);
    let store = Arc::clone(&state.transfers);
    let handle = tokio::spawn({
        let app = app.clone();
        let id = id.clone();
        let store = Arc::clone(&store);
        async move {
            let result = fetch_to_file(&app, &db, &id, resp, &tmp, length).await;
            // Hand over to the transfer engine (which registers its own
            // task); this fetch task must not be registered any more.
            store.forget(&id).await;
            match result {
                Ok(size) => {
                    {
                        let conn = db.lock().unwrap();
                        let _ = db::set_transfer_source(&conn, &id, &tmp.to_string_lossy(), size as i64);
                    }
                    engine::spawn_transfer(app.clone(), id.clone()).await;
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp);
                    let conn = db.lock().unwrap();
                    let _ = db::set_transfer_status(&conn, &id, "failed", Some(&e));
                    crate::emit_transfer_progress(
                        &app,
                        &crate::TransferProgressEvent {
                            id: id.clone(),
                            progress: 0.0,
                            speed_bps: 0,
                            status: "failed".to_string(),
                        },
                    );
                }
            }
        }
    });
    store.register(&id, handle.abort_handle()).await;
    Ok(UploadResult { queued: 1 })
}

async fn fetch_to_file(
    app: &AppHandle,
    db: &Db,
    id: &str,
    mut resp: reqwest::Response,
    dest: &Path,
    length: Option<u64>,
) -> Result<u64, String> {
    use tokio::io::AsyncWriteExt;
    let mut out = tokio::fs::File::create(dest)
        .await
        .map_err(|e| format!("could not create a temp file: {e}"))?;
    let mut got: u64 = 0;
    let started = Instant::now();
    let mut last_emit = Instant::now();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| {
            let d = crate::remote_fetch::describe(&e, "");
            crate::app_log::warn(&format!("remote upload: download stopped: {}", d.detail));
            if e.is_timeout() {
                "The link stopped sending data for 60 seconds. Try again.".to_string()
            } else {
                "The download from the link stopped part-way. Try again.".to_string()
            }
        })?
    {
        got += chunk.len() as u64;
        if got > URL_UPLOAD_CAP {
            return Err("That file is larger than 2 GB, which Telegram does not accept.".to_string());
        }
        out.write_all(&chunk)
            .await
            .map_err(|e| format!("could not write the temp file: {e}"))?;
        if last_emit.elapsed() >= Duration::from_millis(250) {
            last_emit = Instant::now();
            let progress = length
                .filter(|l| *l > 0)
                .map(|l| (got as f64 / l as f64 * 100.0).min(99.0))
                .unwrap_or(0.0);
            let speed = (got as f64 / started.elapsed().as_secs_f64().max(0.001)) as i64;
            {
                let conn = db.lock().unwrap();
                let _ = db::update_transfer_progress(&conn, id, progress, speed);
            }
            crate::emit_transfer_progress(
                app,
                &crate::TransferProgressEvent {
                    id: id.to_string(),
                    progress,
                    speed_bps: speed,
                    status: "active".to_string(),
                },
            );
        }
    }
    out.flush()
        .await
        .map_err(|e| format!("could not write the temp file: {e}"))?;
    if got == 0 {
        return Err("The link returned an empty file.".to_string());
    }
    Ok(got)
}


/* ------------------------------------------------------------ folders */

fn valid_title(title: &str) -> Result<String, String> {
    let t = title.trim();
    if t.is_empty() {
        return Err("Enter a folder name.".to_string());
    }
    if t.chars().count() > 128 {
        return Err("Folder names can be at most 128 characters.".to_string());
    }
    Ok(t.to_string())
}

#[tauri::command]
pub async fn nexa_rename_folder(
    app: AppHandle,
    state: State<'_, AppState>,
    folder_id: String,
    title: String,
) -> Result<(), String> {
    let title = valid_title(&title)?;
    require_signed_in(&app, &state).await?;
    state.telegram.rename_folder_channel(&state.db, &folder_id, &title).await
}

#[tauri::command]
pub async fn nexa_delete_folder(
    app: AppHandle,
    state: State<'_, AppState>,
    folder_id: String,
) -> Result<(), String> {
    require_signed_in(&app, &state).await?;
    state.telegram.delete_folder_channel(&state.db, &folder_id).await?;
    // A deleted secret folder leaves no lock, key or quick-unlock
    // seal behind on this device (other devices prune it on their
    // next folder-list refresh).
    crate::folder_lock::forget_folder(&state, &folder_id);
    Ok(())
}

#[tauri::command]
pub async fn nexa_set_folder_public(
    app: AppHandle,
    state: State<'_, AppState>,
    folder_id: String,
    username: Option<String>,
) -> Result<(), String> {
    require_signed_in(&app, &state).await?;
    let username = username.filter(|u| !u.trim().is_empty());
    if username.is_some() {
        // Locked on another device and not discovered here yet: sync
        // before deciding, so a secret folder can never go public.
        crate::folder_lock::sync_folder_now(&state, &folder_id).await;
    }
    if username.is_some() && crate::folder_lock::is_locked_folder(&folder_id) {
        return Err("A secret folder cannot be made public. Remove its password lock first.".to_string());
    }
    state
        .telegram
        .set_folder_username(&state.db, &folder_id, username.as_deref())
        .await
}

#[tauri::command]
pub async fn nexa_export_folder_invite(
    app: AppHandle,
    state: State<'_, AppState>,
    folder_id: String,
) -> Result<String, String> {
    require_signed_in(&app, &state).await?;
    crate::folder_lock::sync_folder_now(&state, &folder_id).await;
    if crate::folder_lock::is_locked_folder(&folder_id) {
        return Err("A secret folder cannot be shared by invite link. Remove its password lock first.".to_string());
    }
    state.telegram.export_folder_invite(&state.db, &folder_id).await
}

/* ---------------------------------------------------------- transfers */

#[tauri::command]
pub async fn nexa_get_transfers_v1(state: State<'_, AppState>) -> Result<Vec<TransferV1>, String> {
    let conn = state.db.lock().unwrap();
    db::list_transfers_v1(&conn)
}

#[tauri::command]
pub async fn nexa_pause_all_transfers(state: State<'_, AppState>) -> Result<(), String> {
    let ids = {
        let conn = state.db.lock().unwrap();
        db::transfer_ids_with_status(&conn, &["queued", "active", "waiting_network", "waiting_flood"])?
    };
    for id in &ids {
        state.transfers.abort(id).await;
    }
    let conn = state.db.lock().unwrap();
    for id in &ids {
        let _ = db::set_transfer_waiting(&conn, id, "paused", "", 0, None);
        let _ = db::set_transfer_status(&conn, id, "paused", None);
    }
    Ok(())
}

#[tauri::command]
pub async fn nexa_resume_all_transfers(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let ids = {
        let conn = state.db.lock().unwrap();
        db::transfer_ids_with_status(&conn, &["paused", "failed", "waiting_network", "waiting_flood"])?
    };
    let _ = ensure_credentials(&app, &state).await;
    {
        let conn = state.db.lock().unwrap();
        // v1.0.14 (scale): one transaction for all rows.
        let tx = conn.unchecked_transaction().ok();
        for id in &ids {
            let _ = db::set_transfer_waiting(&conn, id, "queued", "", 0, None);
            let _ = db::set_transfer_status(&conn, id, "queued", None);
        }
        if let Some(tx) = tx {
            let _ = tx.commit();
        }
    }
    // Oldest first, so the FIFO gates keep the original order.
    engine::spawn_many(app.clone(), ids).await;
    Ok(())
}

#[tauri::command]
pub async fn nexa_clear_finished_transfers(state: State<'_, AppState>) -> Result<(), String> {
    let conn = state.db.lock().unwrap();
    db::clear_finished_transfers(&conn)?;
    Ok(())
}

/// v3.1.1: Cancel all — every queued/active/waiting/paused upload and
/// download is aborted and marked cancelled, with the same temp-file and
/// split-upload cleanup as the per-file cancel. Failed/done rows stay.
#[tauri::command]
pub async fn nexa_cancel_all_transfers(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let ids = {
        let conn = state.db.lock().unwrap();
        db::transfer_ids_with_status(
            &conn,
            &["queued", "active", "waiting_network", "waiting_flood", "paused"],
        )?
    };
    for id in &ids {
        state.transfers.abort(id).await;
    }
    let conn = state.db.lock().unwrap();
    for id in &ids {
        let _ = db::set_transfer_status(&conn, id, "cancelled", None);
        let _ = db::clear_transfer_retry(&conn, id);
        if let (Ok(Some(t)), Ok(extra)) = (db::get_transfer(&conn, id), db::get_transfer_extra(&conn, id)) {
            engine::cleanup_temp(&t, &extra);
            crate::split_files::on_cancel(&app, &conn, id, extra.folder_id.as_deref());
        }
    }
    Ok(())
}

/// v3.1.1: Clear failed — removes failed rows (and their temp sources).
#[tauri::command]
pub async fn nexa_clear_failed_transfers(state: State<'_, AppState>) -> Result<(), String> {
    let conn = state.db.lock().unwrap();
    if let Ok(ids) = db::transfer_ids_with_status(&conn, &["failed"]) {
        for id in &ids {
            if let (Ok(Some(t)), Ok(extra)) = (db::get_transfer(&conn, id), db::get_transfer_extra(&conn, id)) {
                engine::cleanup_temp(&t, &extra);
            }
        }
    }
    db::delete_transfers_with_status(&conn, &["failed"])?;
    Ok(())
}

/// v3.1.1: Clear completed — removes done/skipped rows. Cancelled rows
/// stay until removed per-file (or via Clear finished).
#[tauri::command]
pub async fn nexa_clear_completed_transfers(state: State<'_, AppState>) -> Result<(), String> {
    let conn = state.db.lock().unwrap();
    db::delete_transfers_with_status(&conn, &["done", "skipped"])?;
    Ok(())
}

/// v3.1.1: per-file remove — deletes a done/skipped/cancelled/failed row.
/// Running or paused transfers must be cancelled first.
#[tauri::command]
pub async fn nexa_remove_transfer(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.transfers.abort(&id).await;
    let conn = state.db.lock().unwrap();
    let transfer = db::get_transfer(&conn, &id)?.ok_or("Transfer not found.")?;
    if !matches!(transfer.status.as_str(), "done" | "skipped" | "cancelled" | "failed") {
        return Err("Only finished or failed transfers can be removed. Cancel it first.".to_string());
    }
    if let Ok(extra) = db::get_transfer_extra(&conn, &id) {
        engine::cleanup_temp(&transfer, &extra);
    }
    db::delete_transfer(&conn, &id)?;
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferLimits {
    pub uploads: u32,
    pub downloads: u32,
    #[serde(default)]
    pub upload_kbps: u64,
    #[serde(default)]
    pub download_kbps: u64,
}

#[tauri::command]
pub async fn nexa_set_transfer_limits(
    state: State<'_, AppState>,
    limits: TransferLimits,
) -> Result<(), String> {
    apply_limits(&state, &limits);
    Ok(())
}

pub fn apply_limits(state: &AppState, limits: &TransferLimits) {
    state.transfers.uploads.set_limit(limits.uploads as usize);
    state.transfers.downloads.set_limit(limits.downloads as usize);
    state.transfers.up_pacer.set_kbps(limits.upload_kbps);
    state.transfers.down_pacer.set_kbps(limits.download_kbps);
}

/// Startup: apply the limits saved in the UI prefs (keys from
/// src/lib/prefs.ts) so they hold before the frontend calls in.
pub fn apply_saved_limits(state: &AppState) {
    let prefs = {
        let conn = state.db.lock().unwrap();
        db::get_setting(&conn, "ui_prefs").ok().flatten()
    };
    let Some(v) = prefs.and_then(|p| serde_json::from_str::<serde_json::Value>(&p).ok()) else {
        return;
    };
    let num = |k: &str, d: u64| v.get(k).and_then(|x| x.as_u64()).unwrap_or(d);
    apply_limits(
        state,
        &TransferLimits {
            uploads: num("concurrentUploads", crate::transfers::DEFAULT_UPLOADS as u64) as u32,
            downloads: num("concurrentDownloads", crate::transfers::DEFAULT_DOWNLOADS as u64) as u32,
            upload_kbps: num("uploadLimitKbps", 0),
            download_kbps: num("downloadLimitKbps", 0),
        },
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn content_disposition_names() {
        use crate::remote_fetch::{parse_content_disposition, percent_decode};
        assert_eq!(
            parse_content_disposition("attachment; filename=\"report.pdf\""),
            Some("report.pdf".to_string())
        );
        assert_eq!(
            parse_content_disposition("attachment; filename=x.bin; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf"),
            Some("résumé.pdf".to_string())
        );
        assert_eq!(percent_decode("a%20b"), "a b");
        assert_eq!(percent_decode("bad%2"), "bad%2");
    }
}

/// v1.0.14 (SYNC): last folder name of an Android tree URI
/// (`…/tree/primary%3ADCIM%2FCamera` → "Camera").
fn tree_label(uri: &str) -> String {
    let enc = uri.split("/tree/").nth(1).unwrap_or("").split('/').next().unwrap_or("");
    let bytes = enc.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&enc[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    let dec = String::from_utf8_lossy(&out).into_owned();
    let path = dec.split_once(':').map(|(_, p)| p).unwrap_or(&dec);
    path.rsplit('/').find(|s| !s.is_empty()).unwrap_or("Phone").to_string()
}

/* --------------------------------------- v2.0.1 (item 13): file locks */

/**
 * Per-file password encryption (one already-uploaded file, after
 * upload). Thin wrappers over `crypto::file_lock` — the work itself
 * (seal / upload / verify / delete-original jobs) lives there.
 */
use crate::crypto::file_lock::{FileLockInfo, FileLockResult};

#[tauri::command]
pub async fn nexa_file_locks(state: State<'_, AppState>) -> Result<Vec<FileLockInfo>, String> {
    crate::crypto::file_lock::file_locks(&state)
}

#[tauri::command]
pub async fn nexa_file_lock_info(state: State<'_, AppState>, file_id: String) -> Result<Option<FileLockInfo>, String> {
    crate::crypto::file_lock::file_lock_info(&state, &file_id)
}

#[tauri::command]
pub async fn nexa_file_encrypt(
    state: State<'_, AppState>,
    file_id: String,
    password: String,
    confirm: String,
) -> Result<FileLockResult, String> {
    crate::crypto::file_lock::encrypt_file(&state, file_id, password, confirm).await
}

#[tauri::command]
pub async fn nexa_file_unlock_preview(
    state: State<'_, AppState>,
    file_id: String,
    method: String,
    secret: Option<String>,
) -> Result<Option<FileLockInfo>, String> {
    crate::crypto::file_lock::unlock_file_preview(&state, file_id, method, secret).await
}

#[tauri::command]
pub async fn nexa_file_relock(state: State<'_, AppState>, file_id: String) -> Result<Option<FileLockInfo>, String> {
    crate::crypto::file_lock::relock_file(&state, file_id).await
}

#[tauri::command]
pub async fn nexa_file_remove_lock(
    state: State<'_, AppState>,
    file_id: String,
    method: String,
    secret: Option<String>,
) -> Result<Option<FileLockInfo>, String> {
    crate::crypto::file_lock::remove_file_lock(&state, file_id, method, secret).await
}

#[tauri::command]
pub async fn nexa_file_lock_retry(state: State<'_, AppState>, file_id: String) -> Result<Option<FileLockInfo>, String> {
    crate::crypto::file_lock::retry_file_jobs(&state, file_id).await
}
