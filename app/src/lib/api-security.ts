/**
 * v1.0.14 (SECURITY): app lock, Nexa PIN, vault quick unlock and locked
 * folders. Wraps the `nexa_security_*`, `nexa_applock_*`,
 * `nexa_vault_quick_*` (src-tauri/src/quick_unlock.rs) and
 * `nexa_folder_*lock*` (src-tauri/src/folder_lock.rs) commands and keeps
 * one shared store for the UI.
 */
import { useSyncExternalStore } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { t } from "./i18n";
import type { CryptoStatus } from "./api-crypto";
import { setCryptoStatus } from "./api-crypto";

export type OsAuthKind = "windows_hello" | "touch_id" | "face_id" | "optic_id" | "device_password" | "fingerprint" | "none";

export interface SecurityStatus {
  os: { available: boolean; kind: OsAuthKind; reason: string | null };
  platform: "windows" | "macos" | "linux" | "android" | "ios";
  appLock: { enabled: boolean; method: "system" | "pin"; idleMinutes: number };
  locked: boolean;
  nativeAppLock: boolean;
  pinSet: boolean;
  pinWait: number;
  pinFails: number;
  vaultQuick: { system: boolean; pin: boolean };
}

export interface FolderLockInfo {
  folderId: string;
  locked: boolean;
  status: "locked" | "removing";
  hasVaultRoute: boolean;
  quickSystem: boolean;
  quickPin: boolean;
  jobsPending: number;
  jobsFailed: number;
  jobsDone: number;
  jobsWaitingUnlock: boolean;
  lastError: string | null;
  /** v1.0.15 (item 16): wrong passwords so far (0–2). */
  failedAttempts: number;
  /** v1.0.15 (item 16): lockout seconds left (0 = not locked out). */
  lockoutSeconds: number;
  /** Sealed files in the folder (synced count; right before the
   *  first unlock on a fresh device, not 0). */
  sealedCount: number;
  /** All files known in the folder (sealed + plain). */
  fileCount: number;
  /** Sealed files exist but no lock record could be found anywhere:
   *  the password prompt shows with an explanation. */
  orphan: boolean;
  /** Sync revision of the lock record (password/recovery changes). */
  rev: number;
}

export interface LockResult {
  recoveryCode: string;
  queued: number;
  info: FolderLockInfo | null;
}

export type FolderUnlockMethod = "password" | "recovery" | "system"; // owner 2026-12-19: password/recovery always; fingerprint optional only

/**
 * v2.0.1 (item 13): one already-uploaded file locked with its own
 * password (crypto/file_lock.rs). The key is held only while a preview
 * (or a lock/unlock job) needs it — every preview asks again.
 */
export interface FileLockInfo {
  fileId: string;
  /** The password is in memory right now (preview / job running). */
  unlocked: boolean;
  status: "locked" | "removing";
  hasVaultRoute: boolean;
  jobsPending: number;
  jobsFailed: number;
  jobsDone: number;
  lastError: string | null;
  /** Wrong passwords so far (0–2). */
  failedAttempts: number;
  /** Lockout seconds left (0 = not locked out). */
  lockoutSeconds: number;
}

export interface FileLockResult {
  recoveryCode: string;
  queued: number;
  info: FileLockInfo | null;
}

export type FileUnlockMethod = "password" | "recovery";

/** Wrong file passwords allowed before the 2-minute lockout (must match
 * `folder_lock_core::MAX_FOLDER_PASSWORD_TRIES` in the backend). */
export const MAX_FILE_PASSWORD_TRIES = 3;
export const MIN_FILE_PASSWORD = 6;

/** Wrong folder passwords allowed before the 2-minute lockout (must match
 * `folder_lock_core::MAX_FOLDER_PASSWORD_TRIES` in the backend). */
export const MAX_FOLDER_PASSWORD_TRIES = 3;
export const MIN_FOLDER_PASSWORD = 6;
export const PIN_MIN = 4;
export const PIN_MAX = 12;

export const securityApi = {
  status: () => invoke<SecurityStatus>("nexa_security_status"),
  setPin: (current: string | null, pin: string, confirm: string) =>
    invoke<SecurityStatus>("nexa_security_set_pin", { current, pin, confirm }),
  removePin: (current: string | null) => invoke<SecurityStatus>("nexa_security_remove_pin", { current }),
  configureAppLock: (enabled: boolean, method: "system" | "pin", idleMinutes: number, pin?: string) =>
    invoke<SecurityStatus>("nexa_applock_configure", { enabled, method, idleMinutes, pin: pin ?? null }),
  unlockApp: (method: "system" | "pin", pin?: string) => invoke<SecurityStatus>("nexa_applock_unlock", { method, pin: pin ?? null }),
  lockApp: () => invoke<SecurityStatus>("nexa_applock_lock"),
  touch: () => invoke<void>("nexa_applock_touch"),
  resetBySignOut: () => invoke<SecurityStatus>("nexa_applock_reset_signout"),
  vaultQuickEnable: (system: boolean, pin?: string) => invoke<SecurityStatus>("nexa_vault_quick_enable", { system, pin: pin ?? null }),
  vaultQuickDisable: () => invoke<SecurityStatus>("nexa_vault_quick_disable"),
  vaultQuickUnlock: (method: "system" | "pin", pin?: string) =>
    invoke<CryptoStatus>("nexa_vault_quick_unlock", { method, pin: pin ?? null }),

  folderLocks: () => invoke<FolderLockInfo[]>("nexa_folder_locks"),
  folderLockCheck: (folderId: string) => invoke<FolderLockInfo | null>("nexa_folder_lock_check", { folderId }),
  lockFolder: (folderId: string, password: string, confirm: string) =>
    invoke<LockResult>("nexa_folder_lock", { folderId, password, confirm }),
  unlockFolder: (folderId: string, method: FolderUnlockMethod, secret?: string) =>
    invoke<FolderLockInfo | null>("nexa_folder_unlock", { folderId, method, secret: secret ?? null }),
  relockFolder: (folderId: string) => invoke<FolderLockInfo | null>("nexa_folder_relock", { folderId }),
  touchFolder: (folderId: string) => invoke<void>("nexa_folder_touch", { folderId }),
  changeFolderPassword: (folderId: string, password: string, confirm: string) =>
    invoke<FolderLockInfo | null>("nexa_folder_change_password", { folderId, password, confirm }),
  newFolderRecovery: (folderId: string) => invoke<string>("nexa_folder_new_recovery", { folderId }),
  addFolderVaultRoute: (folderId: string) => invoke<FolderLockInfo | null>("nexa_folder_add_vault_route", { folderId }),
  folderQuickEnable: (folderId: string, system: boolean, pin?: string) =>
    invoke<FolderLockInfo | null>("nexa_folder_quick_enable", { folderId, system, pin: pin ?? null }),
  folderQuickDisable: (folderId: string) => invoke<FolderLockInfo | null>("nexa_folder_quick_disable", { folderId }),
  removeFolderLock: (folderId: string) => invoke<FolderLockInfo | null>("nexa_folder_remove_lock", { folderId }),
  retryFolderJobs: (folderId: string) => invoke<FolderLockInfo | null>("nexa_folder_lock_retry", { folderId }),

  fileLocks: () => invoke<FileLockInfo[]>("nexa_file_locks"),
  fileLockInfo: (fileId: string) => invoke<FileLockInfo | null>("nexa_file_lock_info", { fileId }),
  lockFile: (fileId: string, password: string, confirm: string) =>
    invoke<FileLockResult>("nexa_file_encrypt", { fileId, password, confirm }),
  unlockFilePreview: (fileId: string, method: FileUnlockMethod, secret?: string) =>
    invoke<FileLockInfo | null>("nexa_file_unlock_preview", { fileId, method, secret: secret ?? null }),
  relockFile: (fileId: string) => invoke<FileLockInfo | null>("nexa_file_relock", { fileId }),
  removeFileLock: (fileId: string, method: FileUnlockMethod, secret?: string) =>
    invoke<FileLockInfo | null>("nexa_file_remove_lock", { fileId, method, secret: secret ?? null }),
  retryFileJobs: (fileId: string) => invoke<FileLockInfo | null>("nexa_file_lock_retry", { fileId }),
};

/** Name of the system unlock on this device, for buttons and labels. */
export function systemUnlockName(s: SecurityStatus | null): string {
  switch (s?.os.kind) {
    case "windows_hello":
      return t("security.os.windowsHello");
    case "touch_id":
      return t("security.os.touchId");
    case "face_id":
      return t("security.os.faceId");
    case "optic_id":
      return t("security.os.opticId");
    case "fingerprint":
      return t("security.os.fingerprint");
    case "device_password":
      return s.platform === "macos" ? t("security.os.macPassword") : t("security.os.devicePasscode");
    default:
      return t("security.os.systemUnlock");
  }
}

/** Backend error codes from quick_unlock.rs → readable text. */
export function securityError(e: unknown): string {
  const raw = typeof e === "string" ? e : e instanceof Error ? e.message : String(e);
  if (raw === "CANCELLED") return t("security.err.cancelled");
  if (raw === "WRONG_PIN") return t("security.err.wrongPin");
  let m = /^WRONG_PIN_WAIT:(\d+)$/.exec(raw);
  if (m) return t("security.err.wrongPinWait", { seconds: Number(m[1]) });
  m = /^WAIT:(\d+)$/.exec(raw);
  if (m) return t("security.err.wait", { seconds: Number(m[1]) });
  // v1.0.15 (item 16): 3 wrong folder passwords → locked for 2 minutes.
  m = /^FOLDER_LOCKOUT:(\d+)$/.exec(raw);
  if (m) return t("security.folder.lockoutWait", { seconds: Number(m[1]) });
  // v2.0.1 (item 13): same rule for one file's own password.
  m = /^FILE_LOCKOUT:(\d+)$/.exec(raw);
  if (m) return t("security.file.lockoutWait", { seconds: Number(m[1]) });
  return raw;
}

export function isCancelled(e: unknown): boolean {
  return (typeof e === "string" ? e : e instanceof Error ? e.message : "") === "CANCELLED";
}

/* --------------------------------------------------------------- store */

interface SecState {
  status: SecurityStatus | null;
  folders: Record<string, FolderLockInfo>;
  /** v2.0.1 (item 13): files locked with their own password. */
  fileLocks: Record<string, FileLockInfo>;
}

let state: SecState = { status: null, folders: {}, fileLocks: {} };
const subs = new Set<() => void>();
let started = false;

function emit(next: Partial<SecState>) {
  state = { ...state, ...next };
  subs.forEach((f) => f());
}

export async function refreshSecurity(): Promise<SecurityStatus | null> {
  try {
    const s = await securityApi.status();
    emit({ status: s });
    return s;
  } catch {
    return null;
  }
}

export async function refreshFolderLocks(): Promise<void> {
  try {
    const list = await securityApi.folderLocks();
    const folders: Record<string, FolderLockInfo> = {};
    for (const f of list) folders[f.folderId] = f;
    emit({ folders });
  } catch {
    /* older backend: no locked folders */
  }
}

export async function refreshFileLocks(): Promise<void> {
  try {
    const list = await securityApi.fileLocks();
    const fileLocks: Record<string, FileLockInfo> = {};
    for (const f of list) fileLocks[f.fileId] = f;
    emit({ fileLocks });
  } catch {
    /* older backend: no per-file locks */
  }
}

export function setSecurityStatus(s: SecurityStatus) {
  emit({ status: s });
}

export function setFolderLock(id: string, info: FolderLockInfo | null) {
  const folders = { ...state.folders };
  if (info) folders[id] = info;
  else delete folders[id];
  emit({ folders });
}

export function setFileLock(id: string, info: FileLockInfo | null) {
  const fileLocks = { ...state.fileLocks };
  if (info) fileLocks[id] = info;
  else delete fileLocks[id];
  emit({ fileLocks });
}

/**
 * Ask whether another device locked this folder (or changed its
 * password / recovery, or removed the lock). Same account, same
 * truth on every device: this must not be once-per-session — a
 * secret folder created, re-passworded or unlocked on the other
 * device while this app stays open has to show up here (lock badge,
 * password prompt, menu) without an app restart. Re-asked at most
 * once a minute per folder, or immediately with `force` (tapping /
 * entering the folder). Note the backend command has its own
 * once-per-session discovery guard today; this side no longer adds
 * a second one on top, so a backend re-check is picked up at once.
 */
const askedAt = new Map<string, number>();
const LOCK_CHECK_GAP_MS = 60_000;
export function checkFolderLock(folderId: string, force = false) {
  if (folderId === "recent" || folderId === "favorites") return;
  const last = askedAt.get(folderId) ?? 0;
  if (!force && Date.now() - last < LOCK_CHECK_GAP_MS) return;
  askedAt.set(folderId, Date.now());
  securityApi
    .folderLockCheck(folderId)
    .then((info) => {
      if (info || state.folders[folderId]) setFolderLock(folderId, info);
    })
    .catch(() => askedAt.delete(folderId));
}

/** Lock info of one folder (outside React, e.g. menu builders). */
export function getFolderLock(folderId: string): FolderLockInfo | undefined {
  return state.folders[folderId];
}

/** Lock info of one file (outside React, e.g. menu builders). */
export function getFileLock(fileId: string): FileLockInfo | undefined {
  return state.fileLocks[fileId];
}

/** True when the file carries its own password lock. */
export function isFileLocked(fileId: string): boolean {
  return !!state.fileLocks[fileId];
}

/** Locked folders whose contents are hidden right now. */
export function hiddenFolderIds(): Set<string> {
  return new Set(Object.values(state.folders).filter((f) => f.locked).map((f) => f.folderId));
}

/**
 * Secret folders: leaving a folder locks it again at once, so the
 * password is asked on every entry. The store is marked locked first
 * (contents hide immediately, even before the backend drops the key),
 * then the backend relock runs; its answer replaces the optimistic
 * state, and a failure re-reads the real state instead of pretending.
 */
const relocking = new Set<string>();
export function relockFolderNow(folderId: string): void {
  const info = state.folders[folderId];
  if (!info || info.locked || relocking.has(folderId)) return;
  relocking.add(folderId);
  setFolderLock(folderId, { ...info, locked: true });
  securityApi
    .relockFolder(folderId)
    .then((v) => setFolderLock(folderId, v))
    .catch(() => void refreshFolderLocks())
    .finally(() => relocking.delete(folderId));
}

/** Lock every folder that is open right now (navigation away from the
 *  drive: Library, Settings, another phone tab, sign-out). */
export function relockAllUnlockedFolders(): void {
  for (const f of Object.values(state.folders)) {
    if (!f.locked) relockFolderNow(f.folderId);
  }
}

let lastTouch = 0;
let hiddenAt = 0;
/** Phones lock once the app has been in the background this long. */
const BACKGROUND_LOCK_MS = 30 * 1000;

function start() {
  if (started || typeof window === "undefined") return;
  started = true;
  void refreshSecurity();
  void refreshFolderLocks();
  void refreshFileLocks();
  void listen("nexa-security-changed", () => {
    void refreshSecurity();
    void refreshFolderLocks();
  });
  void listen("nexa-folder-locks-changed", () => void refreshFolderLocks());
  void listen("nexa-file-locks-changed", () => void refreshFileLocks());
  const activity = () => {
    const now = Date.now();
    if (now - lastTouch < 20_000) return;
    lastTouch = now;
    void securityApi.touch().catch(() => {});
    for (const f of Object.values(state.folders)) {
      if (!f.locked) void securityApi.touchFolder(f.folderId).catch(() => {});
    }
  };
  for (const ev of ["pointerdown", "keydown", "wheel", "touchstart"]) {
    window.addEventListener(ev, activity, { passive: true });
  }
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      hiddenAt = Date.now();
      return;
    }
    const away = hiddenAt ? Date.now() - hiddenAt : 0;
    hiddenAt = 0;
    // Back in front: re-read the lock state, so a secret folder made /
    // changed / removed on another device while this app was away is
    // reflected (badge + prompt) instead of the stale session state.
    void refreshFolderLocks();
    void refreshFileLocks();
    const s = state.status;
    const phone = s?.platform === "android" || s?.platform === "ios";
    if (!phone || away < BACKGROUND_LOCK_MS) return;
    // Secret folders: coming back from the background is a new entry,
    // so open locked folders lock again even when no app lock is on
    // (the 30 s grace keeps the file picker / biometric prompt, which
    // hide the app only briefly, from relocking mid-task).
    relockAllUnlockedFolders();
    // v1.0.15 (item 5): backgrounding locks the app itself only when an
    // app lock is actually on. On Android the app lock is the native
    // biometric lock.
    void (async () => {
      let on = !!s?.appLock.enabled;
      if (!on && s?.platform === "android") {
        try {
          const { getAndroidStatus } = await import("./api-android");
          on = (await getAndroidStatus()).settings.biometricLock;
        } catch {
          on = false;
        }
      }
      if (on) void securityApi.lockApp().then(setSecurityStatus).catch(() => {});
    })();
  });
}

const snapshot = () => state;
function subscribe(cb: () => void) {
  start();
  subs.add(cb);
  return () => subs.delete(cb);
}

export function useSecurity(): SecState {
  return useSyncExternalStore(subscribe, snapshot, snapshot);
}

/** Apply a vault status coming back from a quick unlock. */
export function applyVaultStatus(s: CryptoStatus) {
  setCryptoStatus(s);
}
