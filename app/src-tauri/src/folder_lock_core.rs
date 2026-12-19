//! v1.0.14 (SECURITY): pure logic of password-protected folders (no
//! Tauri, no network) — the lock record and its Telegram text form.
//!
//! Every locked folder has a random 32-byte *folder key*. Files are
//! sealed with it in the existing NXENC1 container (crypto/format.rs);
//! the header's key id is the folder's `lock_id` instead of a vault id.
//!
//! The lock record keeps only wrapped copies of the folder key:
//! * `pass` — Argon2id(folder password)
//! * `recovery` — Argon2id(per-folder recovery code, shown once)
//! * `vault` — sealed under the encryption vault's master key, when a
//!   vault was unlocked at lock time (so the vault recovery bundle also
//!   recovers the folder).
//!
//! The record lives in the local DB and as one text message in the
//! folder's own chat (`NXLOCK1:` + base64url JSON), so the folder opens
//! on the person's other devices too. It never holds the key itself.
//!
//! Cross-device sync (v3.3.4): the same account on ANY device — a fresh
//! login included, no device enrolment, no device-count limit — must
//! recognise the secret folder and ask for its password. Discovery must
//! not depend on Telegram's text search alone (the old
//! `NXLOCK1:<base64>` token is one giant word and search did not
//! reliably return it, so another device showed no lock at all), so the
//! record is found through several independent routes, in order:
//! 1. a pointer line in the channel About text
//!    (`[nexa-lock:<lock_id>;<record message id>;<rev>]`, like the
//!    folder-look line) → fetch that message directly by id;
//! 2. the pinned message of the channel (the record is pinned);
//! 3. search for the standalone `#nexalock` hashtag (new records) and
//!    for `NXLOCK1` (records written by older versions);
//! 4. a bounded history scan, when the folder looks secret (sealed
//!    files or a local record) but nothing above answered.
//! Every record carries a monotonic `rev` (bumped on password /
//! recovery change) so a device can tell a newer wrap set from a stale
//! copy, and removing the lock edits the record message into a
//! tombstone (`v: 2`, no key material) instead of deleting it, so the
//! removal itself syncs. Older apps ignore the tombstone and drop
//! their local lock once no sealed files remain, as before.
//!
//! File names / sub-folder paths inside a secret folder sync as a
//! sealed caption (`#nexalockfile …`, encrypted with the folder key):
//! a rename on one device shows on every device after unlock, and the
//! plain name never reaches Telegram.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::format::{open, random_nonce, seal, Key32};
use crate::crypto::vault::{self, hex, KdfParams, Wrapped};

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::STANDARD_NO_PAD;
const B64URL: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
pub const MARKER: &str = "NXLOCK1:";
/// Standalone hashtag on its own line of the record message: unlike
/// `NXLOCK1:<base64>` it is a searchable Telegram token.
pub const SEARCH_TAG: &str = "#nexalock";
/// Caption tag of a sealed file-name / sub-folder caption.
pub const CAPTION_TAG: &str = "#nexalockfile";
/// About-text pointer line prefix: `[nexa-lock:<lock_id>;<msg>;<rev>]`.
pub const ABOUT_TAG: &str = "[nexa-lock:";
pub const MESSAGE_HEAD: &str = "Nexa TG Drive — locked folder. Files here are encrypted; open them in Nexa TG Drive.";
pub const TOMBSTONE_HEAD: &str = "Nexa TG Drive — this folder is no longer locked.";
const PASS_LABEL: &[u8] = b"nx-folder-pass-v1";
const RECOVERY_LABEL: &[u8] = b"nx-folder-recovery-v1";
const VAULT_LABEL: &[u8] = b"nx-folder-vault-v1";
pub const MIN_PASSWORD: usize = 6;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultWrap {
    pub vault_id: String,
    pub nonce: String,
    pub sealed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockRecord {
    pub v: u32,
    /// 32 hex chars; also the key id in every file header.
    pub lock_id: String,
    pub check: String,
    pub pass: Wrapped,
    pub recovery: Wrapped,
    #[serde(default)]
    pub vault: Option<VaultWrap>,
    pub created_at: i64,
    /// Sync revision: 1 at creation, +1 on every password / recovery
    /// change. Records written before v3.3.4 have no field (0); they
    /// still open everywhere and are upgraded on the next publish.
    #[serde(default)]
    pub rev: u64,
    /// When the wraps last changed (unix seconds; 0 = legacy record).
    #[serde(default)]
    pub updated_at: i64,
    /// Sealed files in the folder when the record was last published.
    /// Lets a fresh device show the real count on the locked card
    /// before it has listed (or unlocked) anything. Refreshed by
    /// whichever device notices it drift; never trusted for security.
    #[serde(default)]
    pub file_count: i64,
}

/// The lock was removed: the record message is edited into this
/// tombstone (no key material) so every device drops its local lock.
/// `v: 2` on purpose — older apps parse only `v: 1` records and treat
/// the tombstone as "no record", which is their removal path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    pub v: u32,
    pub lock_id: String,
    pub rev: u64,
    pub removed_at: i64,
}

/// What one record message in the folder chat says.
#[derive(Debug, Clone)]
pub enum RemoteLock {
    Record { rec: LockRecord, msg_id: i64 },
    Tombstone { tomb: Tombstone, msg_id: i64 },
}

impl RemoteLock {
    pub fn lock_id(&self) -> &str {
        match self {
            RemoteLock::Record { rec, .. } => &rec.lock_id,
            RemoteLock::Tombstone { tomb, .. } => &tomb.lock_id,
        }
    }
    pub fn rev(&self) -> u64 {
        match self {
            RemoteLock::Record { rec, .. } => rec.rev,
            RemoteLock::Tombstone { tomb, .. } => tomb.rev,
        }
    }
    pub fn msg_id(&self) -> i64 {
        match self {
            RemoteLock::Record { msg_id, .. } | RemoteLock::Tombstone { msg_id, .. } => *msg_id,
        }
    }
    /// Newer wins: higher rev, then the later message. A tombstone is
    /// written with rev = record rev + 1, so it beats the record it
    /// replaced even though it edits the same message.
    pub fn is_newer_than(&self, other: &RemoteLock) -> bool {
        if self.lock_id() == other.lock_id() {
            (self.rev(), self.msg_id()) > (other.rev(), other.msg_id())
        } else {
            // Different locks (removed, then re-created): revs are
            // not comparable across keys; the later message wins, so
            // a tombstone never beats the newer lock that replaced it.
            self.msg_id() > other.msg_id()
        }
    }
}

pub fn check_password(pass: &str, confirm: &str) -> Result<(), String> {
    if pass.chars().count() < MIN_PASSWORD {
        return Err(format!("Use a folder password of at least {MIN_PASSWORD} characters."));
    }
    if pass != confirm {
        return Err("The two passwords do not match.".to_string());
    }
    Ok(())
}

pub fn folder_check(key: &Key32) -> String {
    let mut h = Sha256::new();
    h.update(b"nx-folder-check-v1");
    h.update(key.0);
    hex(&h.finalize())
}

fn vault_aad(lock_id: &str, vault_id: &str) -> Vec<u8> {
    let mut a = VAULT_LABEL.to_vec();
    a.extend_from_slice(lock_id.as_bytes());
    a.extend_from_slice(vault_id.as_bytes());
    a
}

impl LockRecord {
    /// New folder key + record. Returns (record, key, recovery code).
    pub fn create(
        password: &str,
        vault_key: Option<(&Key32, &str)>,
        kdf: KdfParams,
        now: i64,
    ) -> Result<(Self, Key32, String), String> {
        let key = Key32::random();
        let mut id = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut id);
        let lock_id = hex(&id);
        let code = vault::new_recovery_code();
        let norm = vault::normalize_code(&code)?;
        let rec = LockRecord {
            v: 1,
            lock_id: lock_id.clone(),
            check: folder_check(&key),
            pass: Wrapped::create(&key, password.as_bytes(), kdf, PASS_LABEL, &lock_id)?,
            recovery: Wrapped::create(&key, norm.as_bytes(), kdf, RECOVERY_LABEL, &lock_id)?,
            vault: match vault_key {
                Some((vk, vid)) => Some(wrap_for_vault(&key, &lock_id, vk, vid)?),
                None => None,
            },
            created_at: now,
            rev: 1,
            updated_at: now,
            file_count: 0,
        };
        Ok((rec, key, code))
    }

    pub fn id_bytes(&self) -> Result<[u8; 16], String> {
        vault::unhex16(&self.lock_id)
    }

    fn verify(&self, key: Key32, wrong: &str) -> Result<Key32, String> {
        if folder_check(&key) != self.check {
            return Err(wrong.to_string());
        }
        Ok(key)
    }

    pub fn open_password(&self, password: &str) -> Result<Key32, String> {
        let k = self
            .pass
            .open(password.as_bytes(), PASS_LABEL, &self.lock_id)
            .map_err(|e| if e == "WRONG" { "Wrong folder password.".to_string() } else { e })?;
        self.verify(k, "Wrong folder password.")
    }

    pub fn open_recovery(&self, code: &str) -> Result<Key32, String> {
        let norm = vault::normalize_code(code)?;
        let k = self
            .recovery
            .open(norm.as_bytes(), RECOVERY_LABEL, &self.lock_id)
            .map_err(|e| if e == "WRONG" { "This recovery code does not belong to this folder.".to_string() } else { e })?;
        self.verify(k, "This recovery code does not belong to this folder.")
    }

    pub fn open_vault(&self, vault_key: &Key32, vault_id: &str) -> Result<Key32, String> {
        let w = self.vault.as_ref().ok_or("This folder was locked without the vault.")?;
        if w.vault_id != vault_id {
            return Err("This folder was locked with a different vault.".to_string());
        }
        let bad = || "Damaged folder lock data.".to_string();
        let nonce: [u8; 24] = B64.decode(&w.nonce).map_err(|_| bad())?.try_into().map_err(|_| bad())?;
        let ct = B64.decode(&w.sealed).map_err(|_| bad())?;
        let raw = open(vault_key, &nonce, &vault_aad(&self.lock_id, vault_id), &ct).map_err(|_| bad())?;
        if raw.len() != 32 {
            return Err(bad());
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&raw);
        self.verify(Key32(k), "Damaged folder lock data.")
    }

    /// New password (key unchanged: every encrypted file stays readable).
    pub fn set_password(&mut self, key: &Key32, password: &str, kdf: KdfParams, now: i64) -> Result<(), String> {
        self.pass = Wrapped::create(key, password.as_bytes(), kdf, PASS_LABEL, &self.lock_id)?;
        self.rev = self.rev.max(1) + 1;
        self.updated_at = now;
        Ok(())
    }

    /// New recovery code (the old one stops working). Returns the code.
    pub fn new_recovery(&mut self, key: &Key32, kdf: KdfParams, now: i64) -> Result<String, String> {
        let code = vault::new_recovery_code();
        let norm = vault::normalize_code(&code)?;
        self.recovery = Wrapped::create(key, norm.as_bytes(), kdf, RECOVERY_LABEL, &self.lock_id)?;
        self.rev = self.rev.max(1) + 1;
        self.updated_at = now;
        Ok(code)
    }

    /// Structural sanity of a record read from Telegram. A damaged or
    /// forged record must never replace a working local one, and absurd
    /// KDF settings must never reach Argon2 (a forged record could
    /// otherwise make every unlock attempt burn minutes of CPU/RAM).
    pub fn validate(&self) -> bool {
        fn hex_of(s: &str, len: usize) -> bool {
            s.len() == len && s.chars().all(|c| c.is_ascii_hexdigit())
        }
        fn wrap_ok(w: &Wrapped) -> bool {
            (64..=1024 * 1024).contains(&w.kdf.m_kib)
                && (1..=10).contains(&w.kdf.t)
                && (1..=4).contains(&w.kdf.p)
                && B64.decode(&w.salt).is_ok_and(|b| b.len() == 16)
                && B64.decode(&w.nonce).is_ok_and(|b| b.len() == 24)
                && B64.decode(&w.sealed).is_ok_and(|b| b.len() == 48)
        }
        self.v == 1
            && hex_of(&self.lock_id, 32)
            && hex_of(&self.check, 64)
            && wrap_ok(&self.pass)
            && wrap_ok(&self.recovery)
            && self.vault.as_ref().is_none_or(|w| {
                hex_of(&w.vault_id, 32)
                    && B64.decode(&w.nonce).is_ok_and(|b| b.len() == 24)
                    && B64.decode(&w.sealed).is_ok_and(|b| b.len() == 48)
            })
    }

    pub fn to_message(&self) -> Result<String, String> {
        let json = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        Ok(format!("{MESSAGE_HEAD}\n{SEARCH_TAG}\n{MARKER}{}", B64URL.encode(json)))
    }

    pub fn from_message(text: &str) -> Option<Self> {
        match parse_message(text, 0) {
            Some(RemoteLock::Record { rec, .. }) => Some(rec),
            _ => None,
        }
    }
}

impl Tombstone {
    pub fn to_message(&self) -> Result<String, String> {
        let json = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        Ok(format!("{TOMBSTONE_HEAD}\n{SEARCH_TAG}\n{MARKER}{}", B64URL.encode(json)))
    }
    fn validate(&self) -> bool {
        self.v == 2 && self.lock_id.len() == 32 && self.lock_id.chars().all(|c| c.is_ascii_hexdigit())
    }
}

/// Parse one chat message as a lock record or a removal tombstone.
/// Anything else (ordinary text, a damaged record) is `None`.
pub fn parse_message(text: &str, msg_id: i64) -> Option<RemoteLock> {
    let at = text.find(MARKER)?;
    // The payload is the rest of that line only: a record message may
    // gain trailing text in Telegram, and whitespace-filtering the
    // whole tail would glue it onto the base64 and corrupt the JSON.
    let tail = &text[at + MARKER.len()..];
    let body: String = tail.lines().next().unwrap_or("").chars().filter(|c| !c.is_whitespace()).collect();
    let json = B64URL.decode(body).ok()?;
    if let Ok(rec) = serde_json::from_slice::<LockRecord>(&json) {
        return rec.validate().then_some(RemoteLock::Record { rec, msg_id });
    }
    let tomb: Tombstone = serde_json::from_slice(&json).ok()?;
    tomb.validate().then_some(RemoteLock::Tombstone { tomb, msg_id })
}

/* ------------------------------------- channel About pointer line */

/// Where the lock record message lives, kept in the channel About text
/// so a fresh login finds it by direct fetch, with no search involved.
/// Holds no key material: the lock id is already in every sealed
/// file's header, and the record message itself is in the same chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AboutLock {
    pub lock_id: String,
    pub msg_id: i64,
    pub rev: u64,
    /// Sealed-file count at publish time (locked-card count on a
    /// fresh device). 0 = unknown / older pointer.
    pub file_count: i64,
}

pub fn parse_about_lock(about: &str) -> Option<AboutLock> {
    let start = about.find(ABOUT_TAG)?;
    let rest = &about[start + ABOUT_TAG.len()..];
    let end = rest.find(']')?;
    let mut parts = rest[..end].split(';');
    let lock_id = parts.next()?.trim().to_string();
    let msg_id: i64 = parts.next()?.trim().parse().ok()?;
    let rev: u64 = parts.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let file_count: i64 = parts.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    (lock_id.len() == 32 && lock_id.chars().all(|c| c.is_ascii_hexdigit()) && msg_id > 0)
        .then_some(AboutLock { lock_id, msg_id, rev, file_count: file_count.max(0) })
}

/// The About text with the lock pointer replaced (or removed when
/// `lock` is None). Other lines — the folder marker, the folder-look
/// line, the person's own text — are kept; free text is trimmed first
/// so the bracket lines always fit Telegram's 255-character limit.
pub fn with_about_lock(about: &str, lock: Option<&AboutLock>) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut free: Vec<&str> = Vec::new();
    for line in about.lines() {
        let t = line.trim_start();
        if t.starts_with(ABOUT_TAG) {
            continue; // replaced below
        }
        if t.starts_with('[') && t.contains(']') {
            kept.push(line);
        } else if !line.trim().is_empty() {
            free.push(line);
        }
    }
    let mut tail: Vec<String> = kept.iter().map(|s| s.to_string()).collect();
    if let Some(l) = lock {
        tail.push(format!("{ABOUT_TAG}{};{};{};{}]", l.lock_id, l.msg_id, l.rev, l.file_count.max(0)));
    }
    let tail_text = tail.join("\n");
    let room = 255usize.saturating_sub(tail_text.chars().count() + usize::from(!tail_text.is_empty()));
    let mut head = free.join("\n");
    if head.chars().count() > room {
        head = head.chars().take(room).collect::<String>().trim_end().to_string();
    }
    match (head.is_empty(), tail_text.is_empty()) {
        (true, _) => tail_text,
        (false, true) => head,
        (false, false) => format!("{head}\n{tail_text}"),
    }
}

/* -------------------------------- sealed name / sub-folder caption */

/// A secret-folder file's display name and sub-folder path, sealed
/// with the folder key into its Telegram caption. This is how a rename
/// (or a sub-folder move) reaches every other device: the caption is
/// part of the message, so refresh / live updates carry it, while the
/// plain name never reaches Telegram. Bound to the message id, so a
/// caption copied onto another file does not decrypt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretCaption {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
}

fn caption_aad(lock_id: &str, msg_id: i64) -> Vec<u8> {
    let mut a = b"nx-secret-caption-v1".to_vec();
    a.extend_from_slice(lock_id.as_bytes());
    a.extend_from_slice(&msg_id.to_le_bytes());
    a
}

impl SecretCaption {
    pub fn is_empty(&self) -> bool {
        self.name.as_deref().is_none_or(|n| n.is_empty()) && self.dir.as_deref().is_none_or(|d| d.is_empty())
    }

    /// The caption line to store on the message.
    pub fn seal_line(&self, key: &Key32, lock_id: &str, msg_id: i64) -> Result<String, String> {
        let json = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        let nonce = random_nonce();
        let ct = seal(key, &nonce, &caption_aad(lock_id, msg_id), &json)?;
        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&ct);
        Ok(format!("{CAPTION_TAG} {}", B64URL.encode(blob)))
    }

    /// Read a sealed caption line out of a message caption. `None`
    /// when there is no such line or it does not open with this key
    /// for this message (wrong folder, copied caption, damaged).
    pub fn open_caption(caption: &str, key: &Key32, lock_id: &str, msg_id: i64) -> Option<Self> {
        let line = caption.lines().find(|l| l.trim_start().starts_with(CAPTION_TAG))?;
        let body = line.trim_start()[CAPTION_TAG.len()..].trim();
        let blob = B64URL.decode(body).ok()?;
        if blob.len() <= 24 + 16 {
            return None;
        }
        let nonce: [u8; 24] = blob[..24].try_into().ok()?;
        let pt = open(key, &nonce, &caption_aad(lock_id, msg_id), &blob[24..]).ok()?;
        serde_json::from_slice(&pt).ok()
    }

    /// True when a caption already carries a sealed line (readable or
    /// not — e.g. written before a re-lock with a new key).
    pub fn caption_has_sealed_line(caption: &str) -> bool {
        caption.lines().any(|l| l.trim_start().starts_with(CAPTION_TAG))
    }
}

/* --------------------------------------------------- sync decision */

/// What this device knows locally about one folder's lock.
#[derive(Debug, Clone)]
pub struct LocalLock {
    pub lock_id: String,
    pub rev: u64,
    pub updated_at: i64,
    pub remote_msg_id: Option<i64>,
    /// A lock removal is running on this device; it owns the record.
    pub removing: bool,
    /// The local record serialises exactly like the remote one.
    pub same_as_remote: bool,
}

/// What one sync pass should do. Pure logic — folder_lock.rs only
/// fetches, applies and reports; every branch is unit-tested here by
/// simulating two devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncAction {
    /// Nothing to change.
    None,
    /// Save the remote record locally (new lock, password/recovery
    /// change, or a re-lock made on another device).
    AdoptRemote,
    /// The lock was removed on another device: drop the local lock.
    RemoveLocal,
    /// This device has the only / newest record and Telegram does not
    /// show it (legacy folder, record message lost, stale duplicate):
    /// publish it (again) so every device finds it.
    RepublishLocal,
    /// Sealed files exist but no lock record can be found anywhere:
    /// show the lock + password prompt and explain, instead of a dead
    /// `.nxenc` file that does nothing when tapped.
    Orphan,
}

pub fn decide(
    local: Option<&LocalLock>,
    remote: Option<&RemoteLock>,
    sealed_files: bool,
    plain_files: bool,
) -> SyncAction {
    if local.is_some_and(|l| l.removing) {
        return SyncAction::None;
    }
    match (local, remote) {
        (None, Some(RemoteLock::Record { .. })) => SyncAction::AdoptRemote,
        (None, Some(RemoteLock::Tombstone { .. })) => SyncAction::None,
        (None, None) => {
            if sealed_files {
                SyncAction::Orphan
            } else {
                SyncAction::None
            }
        }
        (Some(_), Some(RemoteLock::Tombstone { tomb, .. })) => {
            let l = local.unwrap();
            if tomb.lock_id == l.lock_id && tomb.rev >= l.rev {
                SyncAction::RemoveLocal
            } else {
                // A newer lock (re-created after the removal) lives
                // here; make Telegram point at it again.
                SyncAction::RepublishLocal
            }
        }
        (Some(l), Some(RemoteLock::Record { rec, msg_id })) => {
            if rec.lock_id != l.lock_id {
                // Re-locked on another device (new key): the later
                // record message wins; an older duplicate must not
                // resurrect a replaced lock.
                if *msg_id > l.remote_msg_id.unwrap_or(0) {
                    SyncAction::AdoptRemote
                } else {
                    SyncAction::RepublishLocal
                }
            } else if rec.rev > l.rev || (rec.rev == l.rev && rec.updated_at > l.updated_at) {
                SyncAction::AdoptRemote
            } else if l.rev > rec.rev || (l.rev == rec.rev && l.updated_at > rec.updated_at) {
                SyncAction::RepublishLocal
            } else if l.same_as_remote {
                SyncAction::None
            } else if *msg_id >= l.remote_msg_id.unwrap_or(0) {
                // Same rev, different wraps (e.g. an older app changed
                // the password without bumping rev): Telegram's copy
                // is the shared truth.
                SyncAction::AdoptRemote
            } else {
                SyncAction::RepublishLocal
            }
        }
        (Some(_), None) => {
            if sealed_files || !plain_files {
                // Sealed files remain (or the folder is still empty):
                // the record is missing from Telegram — a legacy
                // folder or a lost record message. This device has
                // it; publish it so the others can open the folder.
                SyncAction::RepublishLocal
            } else {
                // Only plain files and no record anywhere: an older
                // app removed the lock (decrypted first, then deleted
                // the record message).
                SyncAction::RemoveLocal
            }
        }
    }
}

pub fn wrap_for_vault(key: &Key32, lock_id: &str, vault_key: &Key32, vault_id: &str) -> Result<VaultWrap, String> {
    let nonce = random_nonce();
    let ct = seal(vault_key, &nonce, &vault_aad(lock_id, vault_id), &key.0)?;
    Ok(VaultWrap { vault_id: vault_id.to_string(), nonce: B64.encode(nonce), sealed: B64.encode(ct) })
}

/* ------------------------------------------- v1.0.15 item 16: lockout */

/// Wrong passwords allowed before the folder locks out.
pub const MAX_FOLDER_PASSWORD_TRIES: u32 = 3;
/// How long a locked-out folder stays locked (seconds).
pub const FOLDER_LOCKOUT_SECS: i64 = 120;

/// Wrong-password state of one locked folder (persisted in
/// `folder_lock_attempts`, so a lockout survives an app restart).
/// Pure logic — no I/O — so it is unit-tested here; folder_lock.rs only
/// loads/saves it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FolderLockout {
    pub fails: u32,
    pub locked_until: i64,
}

impl FolderLockout {
    /// Seconds of lockout left at `now` (0 = not locked out).
    pub fn remaining(&self, now: i64) -> i64 {
        (self.locked_until - now).max(0)
    }

    pub fn is_locked_out(&self, now: i64) -> bool {
        self.remaining(now) > 0
    }

    /// Record a wrong password at `now`. Returns the lockout seconds
    /// when this try triggered the lockout, 0 otherwise. While locked
    /// out, further tries change nothing (the wait is not extended).
    pub fn record_failure(&mut self, now: i64) -> i64 {
        if self.is_locked_out(now) {
            return self.remaining(now);
        }
        self.fails += 1;
        if self.fails >= MAX_FOLDER_PASSWORD_TRIES {
            self.fails = 0;
            self.locked_until = now + FOLDER_LOCKOUT_SECS;
            FOLDER_LOCKOUT_SECS
        } else {
            0
        }
    }

    /// A correct password clears the counter (and any expired lockout).
    pub fn clear(&mut self) {
        self.fails = 0;
        self.locked_until = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FAST: KdfParams = KdfParams { m_kib: 64, t: 1, p: 1 };

    #[test]
    fn create_open_all_routes() {
        let vk = Key32::random();
        let (rec, key, code) = LockRecord::create("folder-pass", Some((&vk, "abcd")), FAST, 7).unwrap();
        assert_eq!(rec.open_password("folder-pass").unwrap().0, key.0);
        assert!(rec.open_password("nope-nope").is_err());
        assert_eq!(rec.open_recovery(&code.to_lowercase()).unwrap().0, key.0);
        assert!(rec.open_recovery(&vault::new_recovery_code()).is_err());
        assert_eq!(rec.open_vault(&vk, "abcd").unwrap().0, key.0);
        assert!(rec.open_vault(&Key32::random(), "abcd").is_err());
        assert!(rec.open_vault(&vk, "other").is_err());
    }

    #[test]
    fn message_round_trip_and_password_change() {
        let (mut rec, key, _) = LockRecord::create("first-pass", None, FAST, 1).unwrap();
        let text = rec.to_message().unwrap();
        assert!(text.starts_with(MESSAGE_HEAD));
        let back = LockRecord::from_message(&text).unwrap();
        assert_eq!(back.lock_id, rec.lock_id);
        assert_eq!(back.open_password("first-pass").unwrap().0, key.0);
        rec.set_password(&key, "second-pass", FAST, 2).unwrap();
        assert!(rec.open_password("first-pass").is_err());
        assert_eq!(rec.open_password("second-pass").unwrap().0, key.0);
        let code = rec.new_recovery(&key, FAST, 3).unwrap();
        assert_eq!(rec.open_recovery(&code).unwrap().0, key.0);
        assert!(LockRecord::from_message("hello").is_none());
        assert!(LockRecord::from_message("NXLOCK1:!!!").is_none());
        assert!(check_password("12345", "12345").is_err());
        assert!(check_password("123456", "123457").is_err());
        assert!(check_password("123456", "123456").is_ok());
    }

    /// Same account, second device: it has only what Telegram holds —
    /// the lock-record message and the sealed .nxenc file — plus the
    /// password the person types. That must open the same folder key
    /// and decrypt the file, name included.
    #[test]
    fn second_device_opens_from_telegram_record_only() {
        use crate::crypto::format::{decrypt_stream, encrypt_stream, FileMeta, DEFAULT_CHUNK, FLAG_PROTECTED_NAME};
        use std::io::Cursor;
        // Device A: create the secret folder and seal a photo into it.
        let (rec, key, _code) = LockRecord::create("same-pass-everywhere", None, FAST, 1).unwrap();
        let plain = b"fake-jpeg-bytes".to_vec();
        let meta = FileMeta { name: "photo.jpg".into(), mime: "image/jpeg".into() };
        let mut sealed = Vec::new();
        encrypt_stream(&key, &rec.id_bytes().unwrap(), &meta, FLAG_PROTECTED_NAME, DEFAULT_CHUNK, plain.len() as u64, &mut Cursor::new(&plain), &mut sealed).unwrap();
        // What Telegram shows: random name, no readable name inside.
        assert!(!sealed.windows(9).any(|w| w == b"photo.jpg"));
        // Device B: only the record message from the folder chat.
        let back = LockRecord::from_message(&rec.to_message().unwrap()).unwrap();
        assert!(back.open_password("wrong-pass").is_err());
        let key_b = back.open_password("same-pass-everywhere").unwrap();
        assert_eq!(key_b.0, key.0);
        let mut out = Vec::new();
        let (meta_b, _) = decrypt_stream(&key_b, &mut Cursor::new(&sealed), &mut out).unwrap();
        assert_eq!(out, plain);
        assert_eq!(meta_b.name, "photo.jpg");
        assert_eq!(meta_b.mime, "image/jpeg");
    }

    #[test]
    fn lockout_three_wrong_then_two_minutes() {
        let mut s = FolderLockout::default();
        assert_eq!(s.record_failure(1000), 0);
        assert_eq!(s.fails, 1);
        assert!(!s.is_locked_out(1001));
        assert_eq!(s.record_failure(1001), 0);
        assert_eq!(s.fails, 2);
        // Third wrong try: locked for exactly 120 s.
        assert_eq!(s.record_failure(1002), FOLDER_LOCKOUT_SECS);
        assert_eq!(s.fails, 0);
        assert_eq!(s.remaining(1002), 120);
        assert_eq!(s.remaining(1121), 1);
        assert_eq!(s.remaining(1122), 0);
        assert!(!s.is_locked_out(1122));
        // Tries during the lockout do not extend it.
        let mut during = s;
        assert_eq!(during.record_failure(1050), 72);
        assert_eq!(during.locked_until, 1122);
        // After the wait, three fresh tries; a correct password clears.
        assert_eq!(s.record_failure(1200), 0);
        assert_eq!(s.fails, 1);
        s.clear();
        assert_eq!(s, FolderLockout::default());
    }

    fn local_of(rec: &LockRecord, msg: i64, same: bool) -> LocalLock {
        LocalLock {
            lock_id: rec.lock_id.clone(),
            rev: rec.rev,
            updated_at: rec.updated_at,
            remote_msg_id: Some(msg),
            removing: false,
            same_as_remote: same,
        }
    }

    /// Two devices, one account, the whole life of a secret folder:
    /// create on A → B (fresh login, nothing local) adopts and opens
    /// with password and recovery → password change on B → A adopts,
    /// old password dead → recovery change on A → B adopts → removal
    /// tombstone → the other device drops its lock. The About pointer
    /// is what B follows to the record message each time.
    #[test]
    fn two_devices_full_life_via_about_pointer() {
        // A creates; record message 10, About pointer written.
        let (mut rec_a, key, code) = LockRecord::create("mobile-pass", None, FAST, 100).unwrap();
        let about = with_about_lock(
            "Nexa TG Drive storage folder\n[nexa-tg-drive-folder]\n[nexa-look:c=teal;i=lock]",
            Some(&AboutLock { lock_id: rec_a.lock_id.clone(), msg_id: 10, rev: rec_a.rev, file_count: 3 }),
        );
        assert!(about.contains("[nexa-look:c=teal;i=lock]"), "look line kept: {about}");
        assert!(about.contains("[nexa-tg-drive-folder]"));
        assert!(about.chars().count() <= 255);
        let ptr = parse_about_lock(&about).unwrap();
        assert_eq!((ptr.msg_id, ptr.rev), (10, 1));
        assert_eq!(ptr.lock_id, rec_a.lock_id);
        // B: fresh login, no local lock. Fetches message 10 by id.
        let remote = parse_message(&rec_a.to_message().unwrap(), ptr.msg_id).unwrap();
        assert_eq!(decide(None, Some(&remote), true, false), SyncAction::AdoptRemote);
        let RemoteLock::Record { rec: mut rec_b, .. } = remote else { panic!("record") };
        assert_eq!(rec_b.open_password("mobile-pass").unwrap().0, key.0);
        assert_eq!(rec_b.open_recovery(&code).unwrap().0, key.0);
        // B changes the password; rev bumps, A adopts, old pass dies.
        rec_b.set_password(&key, "desktop-pass", FAST, 200).unwrap();
        assert_eq!(rec_b.rev, 2);
        let remote2 = parse_message(&rec_b.to_message().unwrap(), 10).unwrap();
        assert_eq!(
            decide(Some(&local_of(&rec_a, 10, false)), Some(&remote2), true, false),
            SyncAction::AdoptRemote
        );
        rec_a = rec_b.clone();
        assert!(rec_a.open_password("mobile-pass").is_err());
        assert_eq!(rec_a.open_password("desktop-pass").unwrap().0, key.0);
        // A makes a new recovery code; B adopts, old code dies.
        let code2 = rec_a.new_recovery(&key, FAST, 300).unwrap();
        assert_eq!(rec_a.rev, 3);
        let remote3 = parse_message(&rec_a.to_message().unwrap(), 10).unwrap();
        assert_eq!(
            decide(Some(&local_of(&rec_b, 10, false)), Some(&remote3), true, false),
            SyncAction::AdoptRemote
        );
        rec_b = rec_a.clone();
        assert!(rec_b.open_recovery(&code).is_err());
        assert_eq!(rec_b.open_recovery(&code2).unwrap().0, key.0);
        // In sync: nothing to do. A stale copy must not win.
        assert_eq!(
            decide(Some(&local_of(&rec_b, 10, true)), Some(&remote3), true, false),
            SyncAction::None
        );
        let mut stale = rec_b.clone();
        stale.rev = 1;
        let stale_remote = RemoteLock::Record { rec: stale, msg_id: 10 };
        assert_eq!(
            decide(Some(&local_of(&rec_b, 10, false)), Some(&stale_remote), true, false),
            SyncAction::RepublishLocal
        );
        // Removal on A: tombstone rev 4 in the same message; B drops.
        let tomb = Tombstone { v: 2, lock_id: rec_a.lock_id.clone(), rev: rec_a.rev + 1, removed_at: 400 };
        let remote4 = parse_message(&tomb.to_message().unwrap(), 10).unwrap();
        assert!(matches!(remote4, RemoteLock::Tombstone { .. }));
        // An older app sees no record in a tombstone (its removal path).
        assert!(LockRecord::from_message(&tomb.to_message().unwrap()).is_none());
        assert_eq!(
            decide(Some(&local_of(&rec_b, 10, false)), Some(&remote4), false, true),
            SyncAction::RemoveLocal
        );
        assert_eq!(decide(None, Some(&remote4), false, true), SyncAction::None);
    }

    /// Legacy v3.3.3 folder: record message exists but no About
    /// pointer and no rev; and the harder case where the record
    /// message is gone entirely.
    #[test]
    fn legacy_and_orphan_decisions() {
        let (rec, _key, _code) = LockRecord::create("legacy-pass", None, FAST, 50).unwrap();
        // Legacy message form: head + marker, no hashtag, no rev field.
        let mut legacy = rec.clone();
        legacy.rev = 0;
        legacy.updated_at = 0;
        let json = serde_json::to_vec(&legacy).unwrap();
        let text = format!("{MESSAGE_HEAD}\n{MARKER}{}", B64URL.encode(json));
        let remote = parse_message(&text, 7).unwrap();
        assert_eq!(decide(None, Some(&remote), true, false), SyncAction::AdoptRemote);
        // Record gone, sealed files remain, this device has the record:
        // republish (migration). The other device, with nothing local,
        // gets the orphan prompt instead of a dead file.
        assert_eq!(
            decide(Some(&local_of(&rec, 7, false)), None, true, false),
            SyncAction::RepublishLocal
        );
        assert_eq!(decide(None, None, true, false), SyncAction::Orphan);
        assert_eq!(decide(None, None, false, true), SyncAction::None);
        // Empty secret folder, record lost: republish, never unlock it
        // by forgetting the lock.
        assert_eq!(
            decide(Some(&local_of(&rec, 7, false)), None, false, false),
            SyncAction::RepublishLocal
        );
        // Old-style removal: plain files only, no record: drop local.
        assert_eq!(
            decide(Some(&local_of(&rec, 7, false)), None, false, true),
            SyncAction::RemoveLocal
        );
        // A removal running here owns the record, whatever Telegram says.
        let mut removing = local_of(&rec, 7, false);
        removing.removing = true;
        assert_eq!(decide(Some(&removing), None, true, false), SyncAction::None);
        // Re-locked elsewhere (new key, later message): adopt. An older
        // duplicate of the previous lock must not resurrect it.
        let (rec2, _, _) = LockRecord::create("new-pass-1", None, FAST, 60).unwrap();
        let newer = RemoteLock::Record { rec: rec2.clone(), msg_id: 20 };
        assert_eq!(
            decide(Some(&local_of(&rec, 7, false)), Some(&newer), true, false),
            SyncAction::AdoptRemote
        );
        // A tombstone of the old lock (rev 9) must not beat the
        // re-created lock's later record message (rev 1).
        let tomb = RemoteLock::Tombstone {
            tomb: Tombstone { v: 2, lock_id: rec.lock_id.clone(), rev: 9, removed_at: 1 },
            msg_id: 8,
        };
        assert!(newer.is_newer_than(&tomb));
        assert!(!tomb.is_newer_than(&newer));
        let older = RemoteLock::Record { rec: rec2, msg_id: 3 };
        assert_eq!(
            decide(Some(&local_of(&rec, 7, false)), Some(&older), true, false),
            SyncAction::RepublishLocal
        );
    }

    #[test]
    fn forged_or_damaged_records_are_rejected() {
        let (mut rec, _key, _code) = LockRecord::create("good-pass", None, FAST, 1).unwrap();
        assert!(rec.validate());
        rec.pass.kdf.m_kib = 64 * 1024 * 1024; // absurd Argon2 memory
        assert!(!rec.validate());
        assert!(parse_message(&rec.to_message().unwrap(), 1).is_none());
        let (mut rec, _key, _code) = LockRecord::create("good-pass", None, FAST, 1).unwrap();
        rec.lock_id = "not-hex".into();
        assert!(parse_message(&rec.to_message().unwrap(), 1).is_none());
        // Trailing text after the payload line does not corrupt it.
        let (rec, _key, _code) = LockRecord::create("good-pass", None, FAST, 1).unwrap();
        let text = format!("{}\nEdited by hand in Telegram", rec.to_message().unwrap());
        assert!(parse_message(&text, 1).is_some());
    }

    #[test]
    fn about_pointer_round_trip_and_removal() {
        let lock = AboutLock { lock_id: "a".repeat(32), msg_id: 42, rev: 5, file_count: 7 };
        let about = with_about_lock("My folder\n[nexa-look:c=red]", Some(&lock));
        assert_eq!(parse_about_lock(&about), Some(lock.clone()));
        assert!(about.starts_with("My folder"));
        let replaced = with_about_lock(&about, Some(&AboutLock { rev: 6, ..lock.clone() }));
        assert_eq!(replaced.matches(ABOUT_TAG).count(), 1);
        assert_eq!(parse_about_lock(&replaced).unwrap().rev, 6);
        let cleared = with_about_lock(&replaced, None);
        assert_eq!(parse_about_lock(&cleared), None);
        assert!(cleared.contains("[nexa-look:c=red]"));
        assert!(parse_about_lock("no pointer here").is_none());
        assert!(parse_about_lock("[nexa-lock:xyz;1;1]").is_none());
        // Long free text is trimmed, bracket lines survive.
        let long = "x".repeat(400);
        let about = with_about_lock(&format!("{long}\n[nexa-look:c=red]"), Some(&lock));
        assert!(about.chars().count() <= 255);
        assert_eq!(parse_about_lock(&about), Some(lock));
        assert!(about.contains("[nexa-look:c=red]"));
    }

    /// Rename / sub-folder on one device, read on the other: only the
    /// sealed caption crosses Telegram, never the plain name.
    #[test]
    fn sealed_caption_syncs_name_and_dir() {
        let (rec, key, _code) = LockRecord::create("caption-pass", None, FAST, 1).unwrap();
        let cap = SecretCaption { name: Some("বেতন ২০২৬.pdf".into()), dir: Some("কাগজ/ব্যাংক".into()) };
        let line = cap.seal_line(&key, &rec.lock_id, 99).unwrap();
        assert!(line.starts_with(CAPTION_TAG));
        assert!(!line.contains("বেতন") && !line.contains("কাগজ"));
        // Other device: same key (after password), same message.
        assert_eq!(SecretCaption::open_caption(&line, &key, &rec.lock_id, 99), Some(cap.clone()));
        // Wrong key, wrong message (copied caption), plain caption: none.
        assert_eq!(SecretCaption::open_caption(&line, &Key32::random(), &rec.lock_id, 99), None);
        assert_eq!(SecretCaption::open_caption(&line, &key, &rec.lock_id, 100), None);
        assert_eq!(SecretCaption::open_caption("বেতন ২০২৬.pdf", &key, &rec.lock_id, 99), None);
        assert!(SecretCaption::caption_has_sealed_line(&line));
        assert!(!SecretCaption::caption_has_sealed_line("plain name.pdf"));
        // Alongside a split-file manifest the sealed line still reads.
        let with_manifest = format!("{line}\n#nexasplit nxsabc 1/2 size=10 at=0\nparts=1,2");
        assert_eq!(SecretCaption::open_caption(&with_manifest, &key, &rec.lock_id, 99), Some(cap));
    }
}
