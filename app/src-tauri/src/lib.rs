// Learn more about Tauri commands at https://tauri.app/develop/calling-rust/

mod app_log;
mod commands_v1;
mod db;
mod device_stats;
mod engine;
mod features;
mod media;
mod archive;
mod stream_server;
mod crypto;
mod share;
mod folder_sync;
mod net;
mod desktop;
mod settings_ext;
mod rest_api;
mod library;
mod webdav;
mod polish;
mod android_native;
mod android_update;
mod update_notify;
mod thumbs;
mod upload_thumbs;
mod back_nav;
mod startup_fast;
mod android_ui;
mod v106;
mod ios_update;
mod ios_photos;
mod share_relay;
mod remote_fetch;
mod share_qr;
mod login_extra;
mod problem_report;
mod android_widget;
mod send_to_nexa;
mod gallery_backup;
mod live_sync;
mod nexa_drive;
mod nexa_paths;
mod split_files;
mod recycle_bin;
mod folder_look;
mod drive_overview;
mod os_auth;
mod quick_core;
mod folder_lock_core;
mod quick_unlock;
mod folder_lock;
mod music_native;
mod saf;
mod free_space;
mod design_preview;
mod zip_thumb;
// @@FEATURE_MODS@@
mod accounts;
mod file_session;
mod secrets;
mod telegram;
mod tg_ops;
mod transfers;

use db::{DriveFile, Folder, Settings, StorageInfo, Transfer};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_updater::UpdaterExt;

/// Live transfer progress, pushed to the frontend as a `transfer-progress`
/// event so the queue moves without waiting for the 2s poll (v0.1.20).
/// `progress` is 0–100 like the stored transfer rows.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct TransferProgressEvent {
    pub id: String,
    pub progress: f64,
    pub speed_bps: i64,
    pub status: String,
}

pub(crate) fn emit_transfer_progress(app: &AppHandle, event: &TransferProgressEvent) {
    // v1.0.14 (SYNC, scale): an "active" update every 512 KiB part is up to
    // dozens of events a second per transfer; send at most 4 a second per
    // transfer. Every status change (done, failed, paused, waiting…) and the
    // first event of a transfer always go out.
    {
        use std::collections::HashMap;
        use std::sync::{Mutex, OnceLock};
        use std::time::{Duration, Instant};
        static LAST: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
        let mut last = LAST.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap_or_else(|p| p.into_inner());
        if event.status == "active" {
            let now = Instant::now();
            match last.get(&event.id) {
                Some(t) if now.duration_since(*t) < Duration::from_millis(250) && event.progress < 100.0 => return,
                _ => {
                    last.insert(event.id.clone(), now);
                }
            }
        } else {
            last.remove(&event.id);
        }
    }
    let _ = app.emit("transfer-progress", event);
}

pub struct AppState {
    pub db: Arc<std::sync::Mutex<rusqlite::Connection>>,
    pub telegram: Arc<telegram::TelegramState>,
    pub transfers: Arc<transfers::TransferStore>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub authorized: bool,
    pub has_credentials: bool,
    pub version: String,
    pub device_stats_enabled: bool,
    pub device_stats_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SimpleUser {
    pub id: i64,
    pub first_name: String,
}

/// Result of requesting a login code: `status` is "sent" when a code
/// was sent or "already_signed_in" when the account is already
/// connected; `channel` says where Telegram sent the code ("sms" |
/// "app" | "missed_call" | "flash_call" | "other") and is None when
/// already signed in.
#[derive(Debug, Clone, Serialize)]
pub struct LoginCodeResult {
    pub status: String,
    pub channel: Option<String>,
    /// Seconds Telegram says to wait before a new code can be requested
    /// (from the SendCode reply); null when already signed in or the
    /// server gave no wait.
    pub timeout_secs: Option<i32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignInResult {
    pub authorized: bool,
    pub needs_password: bool,
    pub user: Option<SimpleUser>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateInfo {
    pub available: bool,
    pub version: Option<String>,
    pub notes: Option<String>,
    /// Download link when the update is a file (Android APK); None when
    /// the desktop updater installs it in-app.
    pub download_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UploadResult {
    pub queued: usize,
}

/// Result of starting a download (v0.1.22): the transfer id to watch,
/// or the local path when the file is already on disk.
#[derive(Debug, Clone, Serialize)]
pub struct StartDownloadResult {
    pub transfer_id: String,
    pub path: Option<String>,
}

/// Load saved API credentials (api_id from settings, api_hash from the OS
/// keyring) into the Telegram state, if they are not already there.
pub(crate) async fn ensure_credentials(app: &AppHandle, state: &AppState) -> Result<(), String> {
    if state.telegram.api_id.lock().await.is_some() {
        return Ok(());
    }
    // Read the API ID first and release the database lock BEFORE touching
    // the credential store: a macOS Keychain read can block on a system
    // prompt, and it must never hold the database lock (or the status
    // command) hostage — that was the v0.1.7/v0.1.9 startup "Loading..."
    // hang. The store read itself is async with a timeout (see secrets.rs).
    let api_id = {
        let conn = state.db.lock().unwrap();
        db::get_setting(&conn, "api_id")?.and_then(|v| v.parse::<i32>().ok())
    };
    // v3.0.0: the active account's own hash (its base dir is the app
    // data dir; the migrated account may still use the legacy store).
    let root = accounts::app_data_root(app)?;
    let (account_id, migrated) = accounts::active_account(&root);
    let api_hash = secrets::load_api_hash_in(&root, &account_id, migrated).await;
    if let (Some(api_id), Some(api_hash)) = (api_id, api_hash) {
        state.telegram.set_credentials(api_id, api_hash).await;
    }
    Ok(())
}

/// Which Telegram state the login commands operate on: the pending
/// add-account slot while one exists (its own session file — the
/// active account is never disturbed), otherwise the active account.
/// Credentials for the chosen target are loaded first.
pub(crate) async fn login_target(
    app: &AppHandle,
    state: &AppState,
) -> Result<std::sync::Arc<telegram::TelegramState>, String> {
    if let Some((id, tg)) = accounts::pending() {
        let root = accounts::app_data_root(app)?;
        accounts::ensure_pending_credentials(&root, &id, &tg).await;
        return Ok(tg);
    }
    ensure_credentials(app, state).await?;
    Ok(std::sync::Arc::clone(&state.telegram))
}

pub(crate) fn guess_mime(path: &Path) -> String {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" | "heif" => "image/heic",
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "flac" => "audio/flac",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "rar" => "application/vnd.rar",
        "7z" => "application/x-7z-compressed",
        "txt" => "text/plain",
        _ => "application/octet-stream",
    }
    .to_string()
}

#[tauri::command]
async fn nexa_get_status(app: AppHandle, state: State<'_, AppState>) -> Result<Status, String> {
    status_of(&app, &state).await
}

/// Status of the ACTIVE account (also returned by account switch /
/// remove). During an add-account flow this still describes the
/// active account, never the pending one.
pub(crate) async fn status_of(app: &AppHandle, state: &AppState) -> Result<Status, String> {
    let _ = ensure_credentials(app, state).await;
    let api_id_saved = {
        let conn = state.db.lock().unwrap();
        db::get_setting(&conn, "api_id")?.is_some()
    };
    // Credentials count as saved exactly when the API ID is in the database
    // AND the hash made it into memory (set_credentials sets both together).
    // No second credential-store read here: the store was already read once
    // by ensure_credentials, and a second synchronous Keychain read is what
    // hung startup in v0.1.7/v0.1.9.
    let has_credentials = api_id_saved && state.telegram.api_id.lock().await.is_some();
    let settings = {
        let conn = state.db.lock().unwrap();
        db::get_settings(&conn)?
    };
    let authorized = state.telegram.is_authorized().await.unwrap_or(false);
    Ok(Status {
        authorized,
        has_credentials,
        version: env!("CARGO_PKG_VERSION").to_string(),
        device_stats_enabled: settings.device_stats_enabled,
        device_stats_endpoint: if settings.device_stats_endpoint.is_empty() {
            None
        } else {
            Some(settings.device_stats_endpoint)
        },
    })
}

#[tauri::command]
async fn nexa_save_credentials(
    app: AppHandle,
    state: State<'_, AppState>,
    api_id: i32,
    api_hash: String,
) -> Result<bool, String> {
    if api_id <= 0 {
        return Err("API ID must be a positive number.".to_string());
    }
    if api_hash.trim().is_empty() {
        return Err("API hash must not be empty.".to_string());
    }
    let api_hash = api_hash.trim().to_string();
    // v3.0.0: while an add-account flow is pending, the credentials
    // belong to the PENDING account (its own DB + secret store); the
    // active account's credentials are untouched. Each account is
    // added with its own user-entered api_id/api_hash — never built in.
    if let Some((pending_id, tg)) = accounts::pending() {
        let root = accounts::app_data_root(&app)?;
        let dir = root.join("accounts").join(&pending_id);
        {
            let conn = db::open_db_at(&dir.join("nexa.db"))?;
            db::set_setting(&conn, "api_id", &api_id.to_string())?;
        }
        let dir_clone = dir.clone();
        let id_clone = pending_id.clone();
        let api_hash_clone = api_hash.clone();
        tokio::task::spawn_blocking(move || {
            secrets::store_api_hash_in(&dir_clone, &id_clone, &api_hash_clone)
        })
        .await
        .map_err(|e| format!("could not save credentials: {e}"))??;
        accounts::note_pending_credentials(&root, &pending_id);
        tg.set_credentials(api_id, api_hash).await;
        return Ok(true);
    }
    {
        let conn = state.db.lock().unwrap();
        db::set_setting(&conn, "api_id", &api_id.to_string())?;
    }
    // The credential-store write is synchronous (on macOS it can show a
    // Keychain prompt the user answers), so it runs on a blocking thread
    // instead of a tokio worker. No timeout here: this is a user-initiated
    // save and the prompt is expected.
    let root = accounts::app_data_root(&app)?;
    let (account_id, _migrated) = accounts::active_account(&root);
    let api_hash_clone = api_hash.clone();
    tokio::task::spawn_blocking(move || {
        secrets::store_api_hash_in(&root, &account_id, &api_hash_clone)
    })
    .await
    .map_err(|e| format!("could not save credentials: {e}"))??;
    state.telegram.set_credentials(api_id, api_hash).await;
    Ok(true)
}

#[tauri::command]
async fn nexa_request_login_code(
    app: AppHandle,
    state: State<'_, AppState>,
    phone: String,
) -> Result<LoginCodeResult, String> {
    with_error_report(&app, &state, async {
        let phone = phone.trim().to_string();
        if phone.len() < 7 {
            return Err("Enter a valid phone number, including the country code.".to_string());
        }
        let tg = login_target(&app, &state).await?;
        match tg.request_login_code(&phone).await? {
            Some((channel, timeout)) => Ok(LoginCodeResult {
                status: "sent".to_string(),
                channel: Some(channel.to_string()),
                timeout_secs: timeout,
            }),
            None => {
                // Pending account already authorized: finalize + switch.
                accounts::finalize_pending(&app, &state).await;
                Ok(LoginCodeResult {
                    status: "already_signed_in".to_string(),
                    channel: None,
                    timeout_secs: None,
                })
            }
        }
    })
    .await
}

#[tauri::command]
async fn nexa_sign_in_code(
    app: AppHandle,
    state: State<'_, AppState>,
    code: String,
) -> Result<SignInResult, String> {
    with_error_report(&app, &state, async {
        let tg = login_target(&app, &state).await?;
        let (authorized, needs_password, user) = tg.sign_in_code(code.trim()).await?;
        if authorized {
            accounts::finalize_pending(&app, &state).await;
        }
        Ok(SignInResult {
            authorized,
            needs_password,
            user: user.map(|(id, first_name)| SimpleUser { id, first_name }),
        })
    })
    .await
}

#[tauri::command]
async fn nexa_sign_in_password(
    app: AppHandle,
    state: State<'_, AppState>,
    password: String,
) -> Result<SignInResult, String> {
    with_error_report(&app, &state, async {
        let tg = login_target(&app, &state).await?;
        let (authorized, user) = tg.sign_in_password(&password).await?;
        if authorized {
            accounts::finalize_pending(&app, &state).await;
        }
        Ok(SignInResult {
            authorized,
            needs_password: false,
            user: user.map(|(id, first_name)| SimpleUser { id, first_name }),
        })
    })
    .await
}

/// Run a login command, and when it fails, fire off an automatic error
/// report (see `report_login_error`) before returning the error. The
/// report never blocks the caller and never changes the error itself.
async fn with_error_report<F, T>(app: &AppHandle, state: &AppState, fut: F) -> Result<T, String>
where
    F: std::future::Future<Output = Result<T, String>>,
{
    let outcome = fut.await;
    if let Err(e) = &outcome {
        report_login_error(app, state, e);
    }
    outcome
}

/// Fire-and-forget error report for a login failure, so the owner sees
/// the error in the device-stats dashboard without anyone having to
/// screenshot it. Sends only when error reports are enabled in Settings
/// (on by default) and a stats endpoint is configured. The error text
/// is scrubbed of local paths first (see device_stats::scrub_error_text);
/// the request runs in the background with a 5s timeout and all failures
/// are ignored silently — a report must never block login or show the
/// user anything.
pub(crate) fn report_login_error(app: &AppHandle, state: &AppState, error: &str) {
    problem_report::remember_error(error); // v1.0.11: "Report a problem" attaches it
    let (enabled, endpoint, install_id, stats_on) = {
        let conn = state.db.lock().unwrap();
        let settings = match db::get_settings(&conn) {
            Ok(s) => s,
            Err(_) => return,
        };
        let install_id = device_stats::get_or_create_install_id(&conn);
        (
            settings.error_reports_enabled,
            settings.device_stats_endpoint,
            install_id,
            // v1.0.13: device identity is attached only with the ping's consent.
            settings.device_stats_enabled,
        )
    };
    if !enabled || endpoint.trim().is_empty() {
        return;
    }
    let Some(error_url) = device_stats::error_endpoint(endpoint.trim()) else {
        return;
    };
    let home = app
        .path()
        .home_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let app_data = app
        .path()
        .app_data_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let report = device_stats::build_error_report(
        install_id,
        device_stats::scrub_error_text(error, &home, &app_data),
    );
    tauri::async_runtime::spawn(async move {
        // v1.0.13: same device identity as the ping, so the dashboard shows
        // which device the error came from (device facts are cached after
        // the first read; never wait more than 6 s for them).
        let report = if stats_on {
            match tokio::time::timeout(std::time::Duration::from_secs(6), device_stats::device_info()).await {
                Ok(info) => report.with_device(&info),
                Err(_) => report,
            }
        } else {
            report
        };
        let _ = device_stats::send_error_report(&error_url, &report).await;
    });
}

#[tauri::command]
async fn nexa_sign_out(_app: AppHandle, state: State<'_, AppState>) -> Result<bool, String> {
    state.telegram.sign_out().await?;
    Ok(true)
}

#[tauri::command]
async fn nexa_list_folders(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<Folder>, String> {
    let _ = ensure_credentials(&app, &state).await;
    // A failed refresh (offline, not signed in) falls back to the cached
    // folder list instead of failing the whole drive view.
    match state.telegram.refresh_folders(&state.db).await {
        Ok(folders) => Ok(folders),
        Err(_) => {
            let conn = state.db.lock().unwrap();
            db::list_folders(&conn)
        }
    }
}

#[tauri::command]
async fn nexa_list_files(
    app: AppHandle,
    state: State<'_, AppState>,
    folder_id: String,
) -> Result<Vec<DriveFile>, String> {
    let _ = ensure_credentials(&app, &state).await;
    if folder_id == "recent" || folder_id == "favorites" {
        let conn = state.db.lock().unwrap();
        return db::list_files(&conn, &folder_id);
    }
    match state.telegram.refresh_files(&state.db, &folder_id).await {
        Ok(files) => Ok(files),
        Err(_) => {
            let conn = state.db.lock().unwrap();
            db::list_files(&conn, &folder_id)
        }
    }
}

#[tauri::command]
async fn nexa_upload_files(
    app: AppHandle,
    state: State<'_, AppState>,
    paths: Vec<String>,
) -> Result<UploadResult, String> {
    ensure_credentials(&app, &state).await?;
    if !state.telegram.is_authorized().await.unwrap_or(false) {
        return Err("Sign in to Telegram first, then upload.".to_string());
    }
    let mut queued = 0usize;
    for path in paths {
        let p = PathBuf::from(&path);
        if !p.is_file() {
            // Whole-folder uploads are a Phase 2 feature; skip directories
            // instead of failing the whole batch.
            continue;
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_string());
        let size = std::fs::metadata(&p).map(|m| m.len() as i64).unwrap_or(0);
        let transfer = Transfer {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            kind: "upload".to_string(),
            progress: 0.0,
            status: "queued".to_string(),
            size,
            speed_bps: 0,
            source_path: Some(path),
            file_id: None,
            error: None,
        };
        {
            let conn = state.db.lock().unwrap();
            db::insert_transfer_v1(
                &conn,
                &transfer,
                &db::TransferExtra {
                    folder_id: Some("saved".to_string()),
                    ..Default::default()
                },
                telegram::now_unix(),
            )?;
        }
        queued += 1;
        engine::spawn_transfer(app.clone(), transfer.id.clone()).await;
    }
    Ok(UploadResult { queued })
}

/// Start a download and return at once (v0.1.22).
///
/// The old `nexa_download_file` awaited the whole download inside the
/// command, so the frontend only learned about the transfer row after
/// it was done: the `transfer-progress` events had no row to update and
/// the 2s poll never started, so the progress bar sat still until the
/// download finished. Callers now watch the returned transfer id
/// (events + `nexa_get_transfers`) for live progress, and read the
/// local path back with `nexa_get_file` when the row says done.
///
/// A second start for the same file reuses the in-flight (or paused)
/// row instead of a new one: two tasks would write the same .part file.
#[tauri::command]
async fn nexa_start_download(
    app: AppHandle,
    state: State<'_, AppState>,
    file_id: String,
) -> Result<StartDownloadResult, String> {
    ensure_credentials(&app, &state).await?;
    let file = {
        let conn = state.db.lock().unwrap();
        db::get_file(&conn, &file_id)?.ok_or("File not found in the local index.")?
    };
    if let Some(local) = &file.local_path {
        if Path::new(local).exists() {
            return Ok(StartDownloadResult {
                transfer_id: String::new(),
                path: Some(local.clone()),
            });
        }
    }
    if !state.telegram.is_authorized().await.unwrap_or(false) {
        return Err("Sign in to Telegram first, then download.".to_string());
    }
    let existing = {
        let conn = state.db.lock().unwrap();
        db::get_latest_transfer_for_file(&conn, &file_id)?
    };
    if let Some(tr) = existing {
        if tr.status == "active" || tr.status == "queued" {
            return Ok(StartDownloadResult {
                transfer_id: tr.id,
                path: None,
            });
        }
        if tr.status == "paused" {
            {
                let conn = state.db.lock().unwrap();
                let _ = db::set_transfer_status(&conn, &tr.id, "queued", None);
            }
            engine::spawn_transfer(app.clone(), tr.id.clone()).await;
            return Ok(StartDownloadResult {
                transfer_id: tr.id,
                path: None,
            });
        }
        // done / failed / cancelled: fall through and start a fresh row.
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
        file_id: Some(file_id),
        error: None,
    };
    {
        let conn = state.db.lock().unwrap();
        db::insert_transfer_v1(&conn, &transfer, &db::TransferExtra::default(), telegram::now_unix())?;
    }
    engine::spawn_transfer(app.clone(), transfer.id.clone()).await;
    Ok(StartDownloadResult {
        transfer_id: transfer.id,
        path: None,
    })
}

/// One file row by id (v0.1.22): the preview reads the local path back
/// after its download transfer reports done.
#[tauri::command]
fn nexa_get_file(
    state: State<'_, AppState>,
    file_id: String,
) -> Result<Option<DriveFile>, String> {
    let conn = state.db.lock().unwrap();
    db::get_file(&conn, &file_id)
}

/// Small cached thumbnail for a downloaded image (v0.1.22), or null
/// when the file is not a downloaded image. Generated once per source
/// (a thumbnail newer than its source is reused) and stored under the
/// app cache, so the grid shows pictures instead of only icons.
#[tauri::command]
fn nexa_get_thumbnail(
    app: AppHandle,
    state: State<'_, AppState>,
    file_id: String,
) -> Result<Option<String>, String> {
    let file = {
        let conn = state.db.lock().unwrap();
        db::get_file(&conn, &file_id)?.ok_or("File not found in the local index.")?
    };
    if file.kind != "image" {
        return Ok(None);
    }
    let local = match &file.local_path {
        Some(p) if Path::new(p).exists() => p.clone(),
        _ => return Ok(None),
    };
    let thumb_dir = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("cache")
        .join("thumbnails");
    std::fs::create_dir_all(&thumb_dir)
        .map_err(|e| format!("could not create thumbnails dir: {e}"))?;
    let safe_id: String = file_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let thumb_path = thumb_dir.join(format!("{safe_id}.jpg"));
    if let (Ok(thumb_meta), Ok(source_meta)) = (
        std::fs::metadata(&thumb_path),
        std::fs::metadata(&local),
    ) {
        if thumb_meta.modified().ok() >= source_meta.modified().ok() {
            return Ok(Some(thumb_path.to_string_lossy().into_owned()));
        }
    }
    let img = image::open(&local).map_err(|e| format!("could not read image: {e}"))?;
    let thumb = img.thumbnail(320, 320);
    thumb
        .save_with_format(&thumb_path, image::ImageFormat::Jpeg)
        .map_err(|e| format!("could not save thumbnail: {e}"))?;
    Ok(Some(thumb_path.to_string_lossy().into_owned()))
}

#[tauri::command]
async fn nexa_rename_file(
    app: AppHandle,
    state: State<'_, AppState>,
    file_id: String,
    new_name: String,
) -> Result<bool, String> {
    let new_name = new_name.trim().to_string();
    if new_name.is_empty() || new_name.contains('/') || new_name.contains('\\') {
        return Err("Enter a valid file name without path separators.".to_string());
    }
    // Secret folder: the new name syncs as a sealed caption and the
    // plain name never reaches Telegram (folder_lock.rs). The folder
    // must be unlocked, exactly as for viewing its files.
    if crate::folder_lock::rename_secret_file(&state, &file_id, &new_name).await? {
        return Ok(true);
    }
    // Telegram cannot rename a sent document. v1.0: the new name is a
    // display-name override in the index (every list shows it), and the
    // message caption is set to the new name as well (best effort) so
    // it is visible inside Telegram too.
    let file = {
        let conn = state.db.lock().unwrap();
        db::rename_file_row(&conn, &file_id, &new_name)?;
        db::get_file(&conn, &file_id)?
    };
    if let Some(remote_id) = file.as_ref().and_then(|f| f.remote_id) {
        let folder_id = file.map(|f| f.folder_id).unwrap_or_default();
        let _ = ensure_credentials(&app, &state).await;
        // v1.0.14: keep the sub-folder line and the > 2 GB part marker.
        let caption = {
            let conn = state.db.lock().unwrap();
            crate::nexa_paths::caption_after_rename(&conn, &file_id, &new_name)
        };
        if let Err(e) = state
            .telegram
            .set_message_caption(&state.db, &folder_id, remote_id as i32, &caption)
            .await
        {
            app_log::warn(&format!("rename: caption update skipped: {e}"));
        }
    }
    Ok(true)
}

#[tauri::command]
async fn nexa_move_file(
    app: AppHandle,
    state: State<'_, AppState>,
    file_id: String,
    folder_id: String,
) -> Result<bool, String> {
    // v1.0: a real move on Telegram (forward to the target chat, delete
    // the original). Rows with no Telegram message only move locally.
    let file = {
        let conn = state.db.lock().unwrap();
        db::get_file(&conn, &file_id)?.ok_or("File not found in the local index.")?
    };
    if file.folder_id == folder_id {
        return Ok(true);
    }
    // Secret folders: never forward a plain file into a locked folder
    // (it would stay unencrypted in Telegram), and nothing leaves a
    // locked folder while it is locked. Uploads into it are encrypted.
    if crate::folder_lock::is_locked_folder(&folder_id) {
        return Err(
            "Files cannot be moved into a secret folder, because that would keep them unencrypted in Telegram. Open the secret folder and upload the file into it instead."
                .to_string(),
        );
    }
    if crate::folder_lock::is_folder_hidden(&file.folder_id) {
        return Err(crate::folder_lock::LOCKED_FOLDER_MSG.to_string());
    }
    let Some(remote_id) = file.remote_id else {
        let conn = state.db.lock().unwrap();
        db::move_file_row(&conn, &file_id, &folder_id)?;
        return Ok(true);
    };
    ensure_credentials(&app, &state).await?;
    let new_ids = state
        .telegram
        .move_messages(&state.db, &file.folder_id, &folder_id, &[remote_id as i32])
        .await?;
    let new_id = new_ids
        .into_iter()
        .next()
        .flatten()
        .ok_or("Telegram did not confirm the move. Refresh and check both folders.")?;
    let conn = state.db.lock().unwrap();
    db::rekey_file_row(
        &conn,
        &file_id,
        &telegram::file_row_id(&folder_id, new_id),
        &folder_id,
        Some(new_id as i64),
    )?;
    Ok(true)
}

#[tauri::command]
async fn nexa_delete_file(
    app: AppHandle,
    state: State<'_, AppState>,
    file_id: String,
) -> Result<bool, String> {
    let _ = ensure_credentials(&app, &state).await;
    let file = {
        let conn = state.db.lock().unwrap();
        db::get_file(&conn, &file_id)?.ok_or("File not found in the local index.")?
    };
    // A locked secret folder's files cannot be deleted without
    // unlocking it first (same rule as viewing / moving them). Sync
    // first when the sealed file's folder is not known secret here.
    if crate::crypto::is_protected_name(&file.name) && !crate::folder_lock::is_locked_folder(&file.folder_id) {
        crate::folder_lock::sync_folder_now(&state, &file.folder_id).await;
    }
    if crate::folder_lock::is_folder_hidden(&file.folder_id) {
        return Err(crate::folder_lock::LOCKED_FOLDER_MSG.to_string());
    }
    if let Some(remote_id) = file.remote_id {
        if state.telegram.is_authorized().await.unwrap_or(false) {
            // v1.0.14: a > 2 GB file is removed with all of its parts.
            let split = {
                let conn = state.db.lock().unwrap();
                crate::split_files::is_split(&conn, &file_id)
            };
            if split {
                state.telegram.delete_messages_in(&state.db, &file.folder_id, &[remote_id as i32]).await?;
            } else {
                state
                    .telegram
                    .delete_remote_message(&file.folder_id, remote_id as i32)
                    .await?;
            }
        }
    }
    let conn = state.db.lock().unwrap();
    db::delete_file_row(&conn, &file_id)?;
    Ok(true)
}

#[tauri::command]
async fn nexa_create_folder(
    app: AppHandle,
    state: State<'_, AppState>,
    title: String,
) -> Result<Folder, String> {
    let title = title.trim().to_string();
    if title.is_empty() {
        return Err("Enter a folder name.".to_string());
    }
    if title.chars().count() > 128 {
        return Err("Folder names can be at most 128 characters.".to_string());
    }
    // v1.0: a folder is a private Telegram channel created for it.
    ensure_credentials(&app, &state).await?;
    state.telegram.create_folder_channel(&state.db, &title).await
}

#[tauri::command]
async fn nexa_toggle_favorite(
    _app: AppHandle,
    state: State<'_, AppState>,
    file_id: String,
) -> Result<bool, String> {
    let conn = state.db.lock().unwrap();
    db::toggle_favorite_row(&conn, &file_id)
}

#[tauri::command]
async fn nexa_get_settings(
    _app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Settings, String> {
    let conn = state.db.lock().unwrap();
    db::get_settings(&conn)
}

/// UI preferences (v1.0 rebuild): one JSON object owned by the frontend
/// (view mode, card size, theme preset, sidebar state, transfer limits...).
/// Stored as a single row in the settings table; "{}" when never saved.
#[tauri::command]
async fn nexa_get_ui_prefs(state: State<'_, AppState>) -> Result<String, String> {
    let conn = state.db.lock().unwrap();
    Ok(db::get_setting(&conn, "ui_prefs")?.unwrap_or_else(|| "{}".to_string()))
}

#[tauri::command]
async fn nexa_set_ui_prefs(state: State<'_, AppState>, prefs: String) -> Result<(), String> {
    // Must be a JSON object; reject anything else so a bad write can't
    // leave the frontend unable to start.
    let parsed: serde_json::Value = serde_json::from_str(&prefs).map_err(|e| e.to_string())?;
    if !parsed.is_object() {
        return Err("ui prefs must be a JSON object".into());
    }
    if prefs.len() > 256 * 1024 {
        return Err("ui prefs too large".into());
    }
    let conn = state.db.lock().unwrap();
    db::set_setting(&conn, "ui_prefs", &prefs)
}

#[tauri::command]
async fn nexa_save_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: Settings,
) -> Result<bool, String> {
    {
        let conn = state.db.lock().unwrap();
        db::save_settings(&conn, &settings)?;
    }
    // If device stats were just enabled with an endpoint, send a ping now.
    if settings.device_stats_enabled && !settings.device_stats_endpoint.is_empty() {
        send_device_ping(&app, &state).await;
    }
    Ok(true)
}

#[tauri::command]
async fn nexa_get_storage_info(
    _app: AppHandle,
    state: State<'_, AppState>,
) -> Result<StorageInfo, String> {
    let conn = state.db.lock().unwrap();
    db::storage_info(&conn)
}

#[tauri::command]
async fn nexa_get_transfers(
    _app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<Transfer>, String> {
    let conn = state.db.lock().unwrap();
    db::list_transfers(&conn)
}

#[tauri::command]
async fn nexa_pause_transfer(
    _app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<bool, String> {
    state.transfers.abort(&id).await;
    let conn = state.db.lock().unwrap();
    db::set_transfer_status(&conn, &id, "paused", None)?;
    let _ = db::clear_transfer_retry(&conn, &id);
    Ok(true)
}

#[tauri::command]
async fn nexa_resume_transfer(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<bool, String> {
    let transfer = {
        let conn = state.db.lock().unwrap();
        db::get_transfer(&conn, &id)?.ok_or("Transfer not found.")?
    };
    if !matches!(
        transfer.status.as_str(),
        "paused" | "failed" | "waiting_network" | "waiting_flood"
    ) {
        return Err("Only paused, failed or waiting transfers can be resumed.".to_string());
    }
    // Both kinds keep their progress and resume where they stopped:
    // downloads from the last downloaded chunk, uploads from the last
    // uploaded part (v0.1.20). The row's progress is the resume position.
    {
        let conn = state.db.lock().unwrap();
        // A manual resume starts a fresh retry budget.
        let _ = db::set_transfer_waiting(&conn, &id, "queued", "", 0, None);
        let _ = db::set_transfer_status(&conn, &id, "queued", None);
    }
    engine::spawn_transfer(app.clone(), transfer.id).await;
    Ok(true)
}

#[tauri::command]
async fn nexa_cancel_transfer(
    _app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<bool, String> {
    state.transfers.abort(&id).await;
    let conn = state.db.lock().unwrap();
    db::set_transfer_status(&conn, &id, "cancelled", None)?;
    if let (Ok(Some(t)), Ok(extra)) = (db::get_transfer(&conn, &id), db::get_transfer_extra(&conn, &id)) {
        engine::cleanup_temp(&t, &extra);
        // v1.0.14: parts of a cancelled > 2 GB upload are removed again.
        crate::split_files::on_cancel(&_app, &conn, &id, extra.folder_id.as_deref());
    }
    Ok(true)
}

#[tauri::command]
async fn nexa_retry_transfer(
    _app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<bool, String> {
    nexa_resume_transfer(_app, state, id).await
}

#[tauri::command]
async fn nexa_check_update(app: AppHandle) -> Result<UpdateInfo, String> {
    #[cfg(target_os = "android")]
    {
        return check_update_android(&app).await;
    }
    #[cfg(not(target_os = "android"))]
    {
        let update = app
            .updater()
            .map_err(|e| format!("updater is not configured: {e}"))?
            .check()
            .await
            .map_err(|e| format!("could not check for updates: {e}"))?;
        match update {
            Some(update) => Ok(UpdateInfo {
                available: true,
                version: Some(update.version),
                notes: update.body,
                download_url: None,
            }),
            None => Ok(UpdateInfo {
                available: false,
                version: None,
                notes: None,
                download_url: None,
            }),
        }
    }
}

/// Android has no in-app updater — the Tauri updater plugin is desktop
/// only, so `app.updater()` fails there and the update popup never
/// appeared on the owner's phone (v0.1.21). Check latest.json directly
/// and point at the APK when a newer version exists; the popup then
/// offers Download instead of an in-app install.
#[cfg(target_os = "android")]
async fn check_update_android(app: &AppHandle) -> Result<UpdateInfo, String> {
    const LATEST_JSON: &str =
        "https://github.com/mdrakibhossainkst/nexa-tg-drive/releases/latest/download/latest.json";
    let current = app.package_info().version.to_string();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("could not build http client: {e}"))?;
    let latest: serde_json::Value = client
        .get(LATEST_JSON)
        .send()
        .await
        .map_err(|e| format!("could not check for updates: {e}"))?
        .error_for_status()
        .map_err(|e| format!("could not check for updates: {e}"))?
        .json()
        .await
        .map_err(|e| format!("could not read update info: {e}"))?;
    let version = latest
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if version.is_empty() || !version_newer(&version, &current) {
        return Ok(UpdateInfo {
            available: false,
            version: None,
            notes: None,
            download_url: None,
        });
    }
    let notes = latest
        .get("notes")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let apk = format!(
        "https://github.com/mdrakibhossainkst/nexa-tg-drive/releases/download/v{version}/Nexa.TG.Drive_{version}_android.apk"
    );
    // Verify the APK link before showing it: if the asset name ever
    // changes, fall back to the release page instead of a dead link.
    let download_url = match client.head(&apk).send().await {
        Ok(resp) if resp.status().is_success() => apk,
        _ => format!(
            "https://github.com/mdrakibhossainkst/nexa-tg-drive/releases/tag/v{version}"
        ),
    };
    Ok(UpdateInfo {
        available: true,
        version: Some(version),
        notes,
        download_url: Some(download_url),
    })
}

/// Numeric dot-separated version compare ("0.1.22" > "0.1.9"); a leading
/// "v" is ignored and missing parts count as 0.
#[cfg(target_os = "android")]
fn version_newer(latest: &str, current: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> {
        v.trim_start_matches('v')
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    };
    let l = parse(latest);
    let c = parse(current);
    for i in 0..l.len().max(c.len()) {
        let a = *l.get(i).unwrap_or(&0);
        let b = *c.get(i).unwrap_or(&0);
        if a != b {
            return a > b;
        }
    }
    false
}

#[tauri::command]
async fn nexa_install_update(app: AppHandle) -> Result<bool, String> {
    // v1.0.13: one install at a time (the top banner and Settings › Updates
    // can both start it), and progress events for Settings' progress bar.
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    static INSTALLING: AtomicBool = AtomicBool::new(false);
    if INSTALLING.swap(true, Ordering::SeqCst) {
        return Err("An update is already being installed.".into());
    }
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            INSTALLING.store(false, Ordering::SeqCst);
        }
    }
    let _reset = Reset;
    let update = app
        .updater()
        .map_err(|e| format!("updater is not configured: {e}"))?
        .check()
        .await
        .map_err(|e| format!("could not check for updates: {e}"))?
        .ok_or("No update is available.")?;
    let version = update.version.clone();
    let downloaded = std::sync::Arc::new(AtomicU64::new(0));
    let (app_p, app_f, ver_p, ver_f, dl) = (app.clone(), app.clone(), version.clone(), version, downloaded.clone());
    let _ = app.emit(
        "nexa-desktop-update-progress",
        serde_json::json!({ "phase": "downloading", "version": ver_p, "downloaded": 0, "total": null }),
    );
    update
        .download_and_install(
            move |chunk, total| {
                let now = dl.fetch_add(chunk as u64, Ordering::Relaxed) + chunk as u64;
                let _ = app_p.emit(
                    "nexa-desktop-update-progress",
                    serde_json::json!({ "phase": "downloading", "version": ver_p, "downloaded": now, "total": total }),
                );
            },
            move || {
                let _ = app_f.emit(
                    "nexa-desktop-update-progress",
                    serde_json::json!({ "phase": "installing", "version": ver_f }),
                );
                // v1.0.13 (tray): the restarted app shows its window even
                // after a `--hidden` boot start; shutdown hooks run before
                // the installer replaces the app (Windows exits right here).
                desktop::before_update_restart(&app_f);
            },
        )
        .await
        .map_err(|e| format!("update failed: {e}"))?;
    // The new version is installed, but this process is still the old one:
    // restart so the user actually runs the update (v0.1.19 — before this
    // the popup just closed and the old version kept running until the
    // user quit by hand). restart() never returns.
    app.restart()
}

/// QR login (v0.1.21): the `tg://login?token=...` URL the frontend
/// renders as a QR code, plus a poll that reports whether the phone has
/// scanned it yet.
#[tauri::command]
async fn nexa_qr_login_start(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<telegram::QrLoginInfo, String> {
    let tg = login_target(&app, &state).await?;
    let r = tg.qr_login_start().await;
    if matches!(&r, Ok(info) if info.already_authorized) {
        accounts::finalize_pending(&app, &state).await;
    }
    if let Err(e) = &r {
        report_login_error(&app, &state, &format!("QR start: {e}"));
    }
    r
}

#[tauri::command]
async fn nexa_qr_login_poll(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<telegram::QrPollResult, String> {
    let tg = login_target(&app, &state).await?;
    let r = tg.qr_login_poll().await;
    if matches!(&r, Ok(telegram::QrPollResult::Authorized { .. })) {
        accounts::finalize_pending(&app, &state).await;
    }
    if let Err(e) = &r {
        report_login_error(&app, &state, &format!("QR poll: {e}"));
    }
    r
}

/// Best-effort anonymous device ping. Never blocks the caller and never
/// logs the payload.
async fn send_device_ping(_app: &AppHandle, state: &AppState) {
    let (enabled, endpoint, install_id) = {
        let conn = state.db.lock().unwrap();
        let settings = match db::get_settings(&conn) {
            Ok(s) => s,
            Err(_) => return,
        };
        let install_id = device_stats::get_or_create_install_id(&conn);
        (
            settings.device_stats_enabled,
            settings.device_stats_endpoint,
            install_id,
        )
    };
    if !enabled || endpoint.trim().is_empty() {
        return;
    }
    let ping = device_stats::build_ping(install_id).await;
    if let Err(e) = device_stats::send_ping(endpoint.trim(), &ping).await {
        eprintln!("Nexa device ping failed: {e}");
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Record panic locations for the login diagnostics (see
    // telegram::install_panic_recorder): without this, a panic inside
    // the Telegram library shows only a generic error.
    telegram::install_panic_recorder();
    let builder = tauri::Builder::default();
    // Desktop: a second launch focuses the running window instead of
    // starting another copy (two copies would share one session file);
    // window size/position are remembered between launches.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let builder = builder
        .plugin(tauri_plugin_single_instance::init(|app, args, cwd| {
            // v1.0.11: Explorer "Send to Nexa" launches hand their files over.
            send_to_nexa::on_second_instance(app, &args, &cwd);
            // v1.0.13: shows the window (macOS: Dock icon back) unless this
            // is a start-at-login launch (`--hidden`) while already running.
            desktop::on_second_instance(app, &args);
        }))
        // v1.0.13: window visibility is not restored — desktop::init decides
        // (hidden at a start-at-login launch, shown otherwise).
        .plugin(
            tauri_plugin_window_state::Builder::default()
                .with_state_flags(
                    tauri_plugin_window_state::StateFlags::all() & !tauri_plugin_window_state::StateFlags::VISIBLE,
                )
                .build(),
        );
    // v3.0.0 mobile: system notification when the background update check
    // finds a new version (update_notify.rs). Desktop registers the same
    // plugin at runtime in desktop::init for transfer notifications.
    #[cfg(mobile)]
    let builder = builder.plugin(tauri_plugin_notification::init());
    builder
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let app_data_dir = app
                .path()
                .app_data_dir()
                .expect("could not resolve app data dir");
            app_log::init(
                &app_data_dir,
                app.path()
                    .home_dir()
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned()),
            );
            // v3.0.0 multi-account: recover an interrupted switch and
            // create the registry (existing install = account 1, data
            // untouched) BEFORE the database is opened.
            accounts::init_at_startup(&app_data_dir);
            app_log::info(&format!(
                "Nexa TG Drive {} starting on {}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS
            ));
            // A corrupt app database (e.g. killed mid-write) must not brick
            // startup: drop the file and start fresh once.
            // Transient errors (e.g. "database is locked" by a second
            // instance) are retried first; a file that still fails is moved
            // aside as a timestamped backup, never deleted.
            let mut opened = db::open_db(app.handle());
            for _ in 0..10 {
                match &opened {
                    Err(e) if e.to_string().to_lowercase().contains("locked")
                        || e.to_string().to_lowercase().contains("busy") =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(300));
                        opened = db::open_db(app.handle());
                    }
                    _ => break,
                }
            }
            let conn = match opened {
                Ok(conn) => conn,
                Err(e) => {
                    app_log::error(&format!("database open failed, backing up and resetting: {e}"));
                    if let Ok(path) = db::db_path(app.handle()) {
                        let stamp = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let backup = path.with_extension(format!("db.corrupt-{stamp}"));
                        if std::fs::rename(&path, &backup).is_err() {
                            let _ = std::fs::remove_file(&path);
                        }
                    }
                    db::open_db(app.handle()).expect("could not open database after reset")
                }
            };
            let state = AppState {
                db: Arc::new(std::sync::Mutex::new(conn)),
                telegram: Arc::new(telegram::TelegramState::new(app_data_dir)),
                transfers: Arc::new(transfers::TransferStore::new()),
            };
            // Recover the durable transfer queue: transfers left active or
            // queued by a crash become paused (resumable), never lost.
            {
                let conn = state.db.lock().unwrap();
                let _ = db::reconcile_transfers_on_startup(&conn);
            }
            commands_v1::apply_saved_limits(&state);
            app.manage(state);
            features::init_all(app.handle());
            // Fire-and-forget anonymous device ping (off by default; see
            // device_stats.rs). It never blocks startup.
            // v1.0.8: again every few hours while the app stays open.
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    {
                        let state = handle.state::<AppState>();
                        send_device_ping(&handle, &state).await;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(
                        device_stats::PING_INTERVAL_SECS,
                    ))
                    .await;
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            // @@FEATURE_COMMANDS@@
            design_preview::nexa_design_preview,
            folder_sync::free::nexa_sync_free_up,
            nexa_paths::nexa_device_roots,
            free_space::nexa_free_space_set_after_upload,
            free_space::nexa_free_space_settings,
            free_space::nexa_gallery_free_up,
            saf::nexa_sync_pick_android_folder,
            music_native::nexa_music_native_stop,
            music_native::nexa_music_native_update,
            folder_lock::nexa_folder_lock_retry,
            folder_lock::nexa_folder_remove_lock,
            folder_lock::nexa_folder_quick_disable,
            folder_lock::nexa_folder_quick_enable,
            folder_lock::nexa_folder_add_vault_route,
            folder_lock::nexa_folder_new_recovery,
            folder_lock::nexa_folder_change_password,
            folder_lock::nexa_folder_touch,
            folder_lock::nexa_folder_relock,
            folder_lock::nexa_folder_unlock,
            folder_lock::nexa_folder_lock,
            folder_lock::nexa_folder_lock_check,
            folder_lock::nexa_folder_locks,
            commands_v1::nexa_file_lock_retry,
            commands_v1::nexa_file_remove_lock,
            commands_v1::nexa_file_relock,
            commands_v1::nexa_file_unlock_preview,
            commands_v1::nexa_file_encrypt,
            commands_v1::nexa_file_lock_info,
            commands_v1::nexa_file_locks,
            quick_unlock::nexa_vault_quick_unlock,
            quick_unlock::nexa_vault_quick_disable,
            quick_unlock::nexa_vault_quick_enable,
            quick_unlock::nexa_applock_reset_signout,
            quick_unlock::nexa_applock_touch,
            quick_unlock::nexa_applock_lock,
            quick_unlock::nexa_applock_unlock,
            quick_unlock::nexa_applock_configure,
            quick_unlock::nexa_security_remove_pin,
            quick_unlock::nexa_security_set_pin,
            quick_unlock::nexa_security_status,
            drive_overview::nexa_drive_overview,
            folder_look::nexa_folder_looks_refresh,
            folder_look::nexa_set_folder_look,
            folder_look::nexa_folder_looks,
            recycle_bin::nexa_bin_empty,
            recycle_bin::nexa_bin_delete_forever,
            recycle_bin::nexa_bin_restore,
            recycle_bin::nexa_bin_refresh,
            recycle_bin::nexa_bin_list,
            recycle_bin::nexa_bin_delete_folder,
            recycle_bin::nexa_bin_delete,
            nexa_paths::nexa_folder_dirs,
            nexa_drive::nexa_drive_status,
            nexa_drive::nexa_drive_set_enabled,
            nexa_drive::nexa_drive_set_letter,
            nexa_drive::nexa_drive_set_cache,
            nexa_drive::nexa_drive_clear_cache,
            nexa_drive::nexa_drive_open,
            nexa_drive::nexa_drive_retry,
            live_sync::nexa_live_resync,
            gallery_backup::nexa_gallery_open_settings,
            gallery_backup::nexa_gallery_retry,
            gallery_backup::nexa_gallery_run_now,
            gallery_backup::nexa_gallery_disable,
            gallery_backup::nexa_gallery_pause,
            gallery_backup::nexa_gallery_set_settings,
            gallery_backup::nexa_gallery_enable,
            gallery_backup::nexa_gallery_albums,
            gallery_backup::nexa_gallery_request_access,
            gallery_backup::nexa_gallery_status,
            ios_photos::nexa_ios_pick_photos,
            send_to_nexa::nexa_take_incoming_files,
            android_widget::nexa_android_widget_take_action,
            android_widget::nexa_android_widget_sync,
            problem_report::nexa_report_send,
            problem_report::nexa_report_preview,
            login_extra::nexa_open_telegram_login,
            login_extra::nexa_resend_login_code,
            share_qr::nexa_save_qr_png,
            v106::nexa_notices_prune_updates,
            ios_update::nexa_ios_open_sidestore,
            ios_update::nexa_ios_check_update,
            v106::nexa_get_my_account,
            v106::nexa_notices_push,
            v106::nexa_notices_clear,
            v106::nexa_notices_mark_read,
            v106::nexa_notices_unread,
            v106::nexa_notices_list,
            v106::nexa_save_pdf_pages,
            v106::nexa_file_extras,
            v106::nexa_storage_by_kind,
            android_ui::nexa_frontend_diag,
            android_ui::nexa_android_bar_theme,
            android_ui::nexa_android_back_ready,
            startup_fast::nexa_auth_check,
            startup_fast::nexa_startup_quick,
            back_nav::nexa_app_to_background,
            upload_thumbs::nexa_save_doc_thumbnail,
            upload_thumbs::nexa_drop_upload_thumb,
            upload_thumbs::nexa_put_upload_thumb,
            upload_thumbs::nexa_upload_thumb_source,
            upload_thumbs::nexa_upload_thumbs_expect,
            thumbs::nexa_thumb_fetch,
            thumbs::nexa_thumbs_meta,
            update_notify::nexa_notify_update,
            android_update::nexa_update_install_status,
            android_update::nexa_update_install_apk,
            android_update::nexa_update_cancel_download,
            android_update::nexa_update_download_apk,
            android_native::nexa_android_import_picked,
            android_native::nexa_android_discard_shared,
            android_native::nexa_android_take_shared,
            android_native::nexa_android_set_settings,
            android_native::nexa_android_status,
            polish::nexa_folder_file_ids,
            polish::nexa_list_playback_positions,
            polish::nexa_release_notes,
            webdav::nexa_webdav_regenerate_link,
            webdav::nexa_webdav_set_config,
            webdav::nexa_webdav_get_config,
            library::nexa_library_activity,
            library::nexa_library_clear,
            library::nexa_library_storage,
            library::nexa_trash_purge,
            library::nexa_trash_restore,
            library::nexa_trash_list,
            library::nexa_trash_files,
            library::nexa_library_set_recovery_days,
            library::nexa_library_settings,
            library::nexa_offline_files,
            library::nexa_offline_delete,
            library::nexa_offline_resume_pack,
            library::nexa_offline_pause_pack,
            library::nexa_offline_create_pack,
            library::nexa_offline_packs,
            library::nexa_library_timeline,
            library::nexa_saved_search_delete,
            library::nexa_saved_search_save,
            library::nexa_saved_searches_list,
            library::nexa_collections_for_files,
            library::nexa_collection_set_cover,
            library::nexa_collection_remove,
            library::nexa_collection_add,
            library::nexa_collection_items,
            library::nexa_collection_delete,
            library::nexa_collection_update,
            library::nexa_collection_create,
            library::nexa_collections_list,
            library::nexa_library_all_tags,
            library::nexa_library_file_tags,
            library::nexa_library_set_tags,
            library::nexa_library_index_search,
            library::nexa_library_search,
            rest_api::nexa_rest_generate_key,
            rest_api::nexa_rest_set_config,
            rest_api::nexa_rest_get_config,
            settings_ext::nexa_settings_sync_restore,
            settings_ext::nexa_settings_sync_upload,
            settings_ext::nexa_settings_sync_enable,
            settings_ext::nexa_settings_sync_status,
            settings_ext::nexa_clear_offline_files,
            settings_ext::nexa_clear_local_cache,
            settings_ext::nexa_storage_usage,
            desktop::nexa_desktop_tray_available,
            desktop::nexa_desktop_set_tray_labels,
            desktop::nexa_desktop_autostart_get,
            desktop::nexa_desktop_autostart_set,
            net::nexa_net_cooldown,
            net::nexa_net_check_latency,
            net::nexa_net_reconnect,
            net::nexa_net_test_proxy,
            net::nexa_net_set_proxy_password,
            net::nexa_net_status,
            net::nexa_net_bandwidth_status,
            net::nexa_net_apply,
            folder_sync::nexa_sync_resolve_conflict,
            folder_sync::nexa_sync_list_conflicts,
            folder_sync::nexa_sync_preview_page,
            folder_sync::nexa_sync_preview,
            folder_sync::nexa_sync_run_now,
            folder_sync::nexa_sync_set_paused,
            folder_sync::nexa_sync_remove_mapping,
            folder_sync::nexa_sync_save_mapping,
            folder_sync::nexa_sync_set_enabled,
            folder_sync::nexa_sync_status,
            folder_sync::nexa_sync_get_overview,
            share::nexa_share_set_config,
            share::nexa_share_get_config,
            share::nexa_share_clear_all,
            share::nexa_share_revoke,
            share::nexa_share_list,
            share::nexa_share_create_links,
            crypto::nexa_crypto_upload_files,
            crypto::nexa_crypto_file_names,
            crypto::nexa_crypto_preview_info,
            crypto::nexa_crypto_save_settings,
            crypto::nexa_crypto_import_recovery,
            crypto::nexa_crypto_verify_recovery,
            crypto::nexa_crypto_export_recovery,
            crypto::nexa_crypto_change_passphrase,
            crypto::nexa_crypto_touch,
            crypto::nexa_crypto_lock,
            crypto::nexa_crypto_unlock,
            crypto::nexa_crypto_create,
            crypto::nexa_crypto_status,
            stream_server::nexa_get_stream_url,
            archive::nexa_archive_cancel,
            archive::nexa_archive_extract,
            archive::nexa_archive_list,
            media::nexa_set_playback_position,
            media::nexa_get_playback_position,
            media::nexa_open_downloaded_external,
            media::nexa_read_local_media,
            media::nexa_save_video_thumbnail,
            media::nexa_has_thumbnail,
            media::nexa_read_thumbnail,
            nexa_get_status,
            accounts::nexa_accounts_list,
            accounts::nexa_account_add_start,
            accounts::nexa_account_switch,
            accounts::nexa_account_remove,
            nexa_save_credentials,
            nexa_request_login_code,
            nexa_sign_in_code,
            nexa_sign_in_password,
            nexa_sign_out,
            nexa_list_folders,
            nexa_list_files,
            nexa_upload_files,
            nexa_start_download,
            nexa_get_file,
            nexa_get_thumbnail,
            nexa_rename_file,
            nexa_move_file,
            nexa_delete_file,
            nexa_create_folder,
            nexa_toggle_favorite,
            nexa_get_settings,
            nexa_save_settings,
            nexa_get_ui_prefs,
            nexa_set_ui_prefs,
            nexa_get_storage_info,
            nexa_get_transfers,
            nexa_pause_transfer,
            nexa_resume_transfer,
            nexa_cancel_transfer,
            nexa_retry_transfer,
            nexa_check_update,
            nexa_install_update,
            nexa_qr_login_start,
            nexa_qr_login_poll,
            // v1.0 contract (src/lib/api-v1.ts)
            commands_v1::nexa_get_startup_health,
            commands_v1::nexa_get_connection_status,
            commands_v1::nexa_sync_now,
            commands_v1::nexa_get_bandwidth_today,
            commands_v1::nexa_list_files_v1,
            commands_v1::nexa_list_folders_v1,
            commands_v1::nexa_list_smart_view,
            commands_v1::nexa_search_local,
            commands_v1::nexa_search_global,
            commands_v1::nexa_record_file_open,
            commands_v1::nexa_toggle_pin,
            commands_v1::nexa_get_telegram_link,
            commands_v1::nexa_delete_files,
            commands_v1::nexa_move_files,
            commands_v1::nexa_copy_files,
            commands_v1::nexa_download_files_to,
            commands_v1::nexa_upload_files_to,
            commands_v1::nexa_upload_folder,
            commands_v1::nexa_upload_from_url,
            commands_v1::nexa_rename_folder,
            commands_v1::nexa_delete_folder,
            commands_v1::nexa_set_folder_public,
            commands_v1::nexa_export_folder_invite,
            commands_v1::nexa_get_transfers_v1,
            commands_v1::nexa_pause_all_transfers,
            commands_v1::nexa_resume_all_transfers,
            commands_v1::nexa_clear_finished_transfers,
            commands_v1::nexa_cancel_all_transfers,
            commands_v1::nexa_clear_failed_transfers,
            commands_v1::nexa_clear_completed_transfers,
            commands_v1::nexa_remove_transfer,
            commands_v1::nexa_set_transfer_limits,
            commands_v1::nexa_get_log_dir
        ])
        .build(tauri::generate_context!())
        .expect("error while running tauri application")
        // v1.0 polish: macOS Dock reopen after close-to-tray + deep links.
        .run(polish::on_run_event);
}
