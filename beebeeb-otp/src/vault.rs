//! The vault: one encrypted file that several processes use at once.
//!
//! The file is `BB2FA`, a version byte, 24 random bytes and XChaCha20-Poly1305 over JSON that is padded with spaces.
//! It is never written in place: a new file takes its place in one step, so that a crash leaves the old or the new one.
//! The lock is on a file beside it, because a lock on the vault itself would stay behind on the replaced file.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use chacha20::XChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::item::{OtpCode, OtpKind, OtpSnapshot, StoredItem, VaultData, to_json};
use crate::pass;
use crate::sync::Turns;
use crate::time::now_ms;
use crate::{OtpError, base32, code, uri};

const MAGIC: [u8; 5] = *b"BB2FA";
const FORMAT: u8 = 1;
/// Magic and format: the associated data.
const HEADER: [u8; 6] = *b"BB2FA\x01";
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
/// The JSON is filled up to a multiple of this, so that the size of the file says little.
const PAD_BYTES: usize = 4096;
/// What the JSON of every vault starts with.
const JSON_START: [u8; 11] = *b"{\"version\":";
/// Far more than 5,000 records need.
const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;
/// After the name of a vault that could not be opened and was kept.
const KEPT: &str = ".unreadable";
/// A lock is held for milliseconds; a process that keeps it for longer must not hang the others for ever.
const LOCK_WAIT: Duration = Duration::from_secs(10);
const LOCK_RETRY: Duration = Duration::from_millis(3);

/// Keeps the threads of one process apart, also where the system has no file locks for us (Android, where the app is
/// one process).
static IN_PROCESS: Mutex<()> = Mutex::new(());

/// A setup key to show, only after the person proved who they are.
#[derive(Clone, PartialEq, Eq)]
pub struct OtpSetupKey {
    /// Base32 in groups of four.
    pub key: Zeroizing<String>,
    /// The `otpauth://` link, for the QR code.
    pub link: Zeroizing<String>,
}

impl fmt::Debug for OtpSetupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpSetupKey(..)")
    }
}

/// Whether losing this phone would lock the person out of their Beebeeb account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtpAccountRisk {
    None,
    /// The code of the account is in here and in no backup file.
    NoOtherCopy {
        id: String,
    },
}

/// The open vault.
pub struct OtpVault {
    file: VaultFile,
    state: Mutex<State>,
    /// Which sync run is busy with this vault.
    pub(crate) turns: Mutex<Turns>,
    /// One up whenever the codes from Pass are forgotten or read anew: a run stores only while it is still its own.
    pub(crate) pass_turn: AtomicU64,
}

/// What this process has read last.
struct State {
    data: VaultData,
    /// New with every write, so it tells one content from another.
    nonce: [u8; NONCE_BYTES],
    mark: Mark,
    /// Changed since the last `snapshot` or `refresh`.
    unseen: bool,
}

/// A cheap look at the file: when this is the same, so is the content.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Mark {
    size: u64,
    modified: Option<SystemTime>,
    inode: u64,
}

impl Mark {
    fn of(metadata: &Metadata) -> Self {
        #[cfg(unix)]
        let inode = std::os::unix::fs::MetadataExt::ino(metadata);
        #[cfg(not(unix))]
        let inode = 0;
        Self {
            size: metadata.len(),
            modified: metadata.modified().ok(),
            inode,
        }
    }
}

impl fmt::Debug for OtpVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpVault(..)")
    }
}

impl OtpVault {
    /// Opens the vault, or makes an empty one when there is no file. `key` is 32 bytes. `device_id` is for sync alone and
    /// is not in the file, so an older copy of the file never brings an old id back.
    /// A file that cannot be opened is never touched.
    pub fn open(path: &str, key: &[u8], device_id: &str) -> Result<Self, OtpError> {
        let file = VaultFile::new(path, key, device_id)?;
        let state = file.open()?;
        Ok(Self {
            file,
            state: Mutex::new(state),
            turns: Mutex::default(),
            pass_turn: AtomicU64::default(),
        })
    }

    /// An empty vault in the place of a file that cannot be opened. Only after `open` said `WrongVaultKey` or `Damaged`,
    /// and only when the person asked for it. With `keep_old` the old file stays beside it as `<path>.unreadable`, or
    /// `<path>.unreadable-2` and up when there is one already. Without it those of before go too.
    /// Refuses when the file does open with this key, and when a newer version wrote it.
    pub fn start_over(path: &str, key: &[u8], device_id: &str, keep_old: bool) -> Result<Self, OtpError> {
        let file = VaultFile::new(path, key, device_id)?;
        let state = file.start_over(keep_old)?;
        Ok(Self {
            file,
            state: Mutex::new(state),
            turns: Mutex::default(),
            pass_turn: AtomicU64::default(),
        })
    }

    /// Reads the file again when it is another one than before. True when anything changed since the last `snapshot`
    /// or `refresh`: by another process, by a sync, or by a call on this vault.
    pub fn refresh(&self) -> Result<bool, OtpError> {
        let mut state = self.state();
        match fs::metadata(&self.file.path) {
            Ok(metadata) if Mark::of(&metadata) != state.mark => {
                let _lock = self.file.lock(Access::Read)?;
                self.file.catch_up(&mut state)?;
            }
            Ok(_) => {}
            // Gone from under us: what this process holds may be the last copy. The next change writes it again.
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(std::mem::take(&mut state.unseen))
    }

    pub fn snapshot(&self) -> OtpSnapshot {
        let mut state = self.state();
        state.unseen = false;
        state.data.snapshot(now_ms())
    }

    /// Every time-based code outside the Trash, in the order of the list, and after them those from Pass.
    pub fn codes_at(&self, now_ms: i64) -> Vec<OtpCode> {
        self.look(|data| {
            let own = data
                .listed()
                .into_iter()
                .filter(|item| matches!(item.body.options.kind, OtpKind::Totp { .. }))
                .filter_map(|item| code_of(item, now_ms).ok());
            let from_pass = data.pass.iter().flat_map(|pass| pass.listed());
            own.chain(from_pass.filter_map(|code| code_from_pass(code, now_ms).ok()))
                .collect()
        })
        .unwrap_or_default()
    }

    /// One code. Of a counter code: the one that comes next, without using it; never show, copy or fill that one.
    pub fn code_at(&self, id: &str, now_ms: i64) -> Result<OtpCode, OtpError> {
        self.look(|data| -> Result<OtpCode, OtpError> {
            if !id.starts_with(pass::ID_START) {
                return code_of(live(data, id)?, now_ms);
            }
            let mut from_pass = data.pass.iter().flat_map(|pass| &pass.codes);
            let code = from_pass.find(|code| code.id() == id).ok_or(OtpError::NotFound)?;
            code_from_pass(code, now_ms)
        })?
    }

    /// Uses the next code of a counter code. The new counter is on the disk before the code is given out, so that no
    /// code is ever given out twice.
    pub fn next_counter_code(&self, id: &str) -> Result<OtpCode, OtpError> {
        self.with_data(|data| {
            let now = now_ms();
            let item = live_mut(data, id)?;
            let OtpKind::Hotp { counter } = item.body.options.kind else {
                return Err(OtpError::UnsupportedKind);
            };
            let next = counter.checked_add(1).ok_or(OtpError::UnsupportedOptions)?;
            let code = code_of(item, now)?;
            item.body.options.kind = OtpKind::Hotp { counter: next };
            item.edited(now);
            Ok(code)
        })
    }

    pub fn setup_key(&self, id: &str) -> Result<OtpSetupKey, OtpError> {
        self.look(|data| -> Result<OtpSetupKey, OtpError> {
            let body = &live(data, id)?.body;
            Ok(OtpSetupKey {
                key: base32::encode_in_groups(body.secret.bytes()),
                link: uri::write(&body.service, &body.account, &body.options, body.secret.bytes()),
            })
        })?
    }

    /// Every code outside the Trash as its `otpauth://` link, one on each line in the order of the list, for another
    /// app to read. The keys are in it as they are. `NothingFound` without codes.
    ///
    /// The counter of a counter code is the one of its next code, as in `setup_key`. Our own import reads a list as that
    /// of another app and goes one further, so a code that was used is never given again.
    pub fn export_links(&self) -> Result<Zeroizing<Vec<u8>>, OtpError> {
        self.look(|data| {
            let links: Vec<_> = data
                .listed()
                .into_iter()
                .map(|item| {
                    let body = &item.body;
                    uri::write(&body.service, &body.account, &body.options, body.secret.bytes())
                })
                .collect();
            if links.is_empty() {
                return Err(OtpError::NothingFound);
            }
            // Large enough for all lines, so that the text with the keys never moves.
            let size = links.iter().map(|link| link.len() + 1).sum();
            let mut list = Zeroizing::new(Vec::with_capacity(size));
            for link in &links {
                list.extend_from_slice(link.as_bytes());
                list.push(b'\n');
            }
            Ok(list)
        })?
    }

    /// `account_email` is the account that is signed in here. The address of an account can change and the text of its
    /// code does not, so a Beebeeb code with another address is of somebody else only when another one in here carries
    /// the address that is signed in. One without an address always counts as the person's own.
    pub fn account_risk(&self, account_email: Option<&str>) -> OtpAccountRisk {
        let email = account_email
            .map(|email| email.trim().to_lowercase())
            .filter(|email| !email.is_empty());
        let is_named = |item: &StoredItem| email.as_deref() == Some(item.body.account.trim().to_lowercase().as_str());
        self.look(|data| {
            let mut codes = data.listed();
            codes.retain(|item| item.body.is_beebeeb_account());
            let one_is_named = codes.iter().any(|item| is_named(item));
            codes
                .into_iter()
                .find(|item| {
                    (!one_is_named || is_named(item) || !item.body.account.contains('@'))
                        && !data.backup.holds.contains_key(&item.id)
                })
                .map(|item| item.id.clone())
        })
        .ok()
        .flatten()
        .map_or(OtpAccountRisk::None, |id| OtpAccountRisk::NoOtherCopy { id })
    }

    pub(crate) fn device_id(&self) -> &str {
        &self.file.device_id
    }

    /// Looks at what this process has read last; `refresh` brings it up to date.
    pub(crate) fn look<T>(&self, look: impl FnOnce(&VaultData) -> T) -> Result<T, OtpError> {
        Ok(look(&self.state().data))
    }

    /// Takes the lock, reads what is in the file now, changes it and saves it in one step.
    /// When `change` fails nothing is saved, and when it changes nothing the file stays as it is.
    /// Never call it inside `look` or itself, and do nothing slow in `change`: a phone stops an app that goes to the
    /// background with the lock in its hands.
    pub(crate) fn with_data<T>(
        &self,
        change: impl FnOnce(&mut VaultData) -> Result<T, OtpError>,
    ) -> Result<T, OtpError> {
        let mut state = self.state();
        let _lock = self.file.lock(Access::Change)?;
        let is_there = self.file.catch_up(&mut state)?;
        let mut data = state.data.clone();
        let answer = change(&mut data)?;
        if is_there && data == state.data {
            return Ok(answer);
        }
        data.version = state.data.version.saturating_add(1);
        let (nonce, mark) = self.file.write(&data)?;
        *state = State {
            data,
            nonce,
            mark,
            unseen: true,
        };
        Ok(answer)
    }

    /// Removes the unreadable files that `start_over` kept. Never call it inside `look` or `with_data`.
    pub(crate) fn remove_kept(&self) {
        if let Ok(_lock) = self.file.lock(Access::Change) {
            self.file.remove_kept();
        }
    }

    /// The state is only ever replaced as a whole, so it is also good after a panic elsewhere.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A code outside the Trash.
pub(crate) fn live<'a>(data: &'a VaultData, id: &str) -> Result<&'a StoredItem, OtpError> {
    let item = data.item(id)?;
    if item.in_trash() {
        return Err(OtpError::NotFound);
    }
    Ok(item)
}

pub(crate) fn live_mut<'a>(data: &'a mut VaultData, id: &str) -> Result<&'a mut StoredItem, OtpError> {
    let item = data.item_mut(id)?;
    if item.in_trash() {
        return Err(OtpError::NotFound);
    }
    Ok(item)
}

fn code_of(item: &StoredItem, now_ms: i64) -> Result<OtpCode, OtpError> {
    code::code_at(&item.id, item.body.secret.bytes(), &item.body.options, now_ms)
}

fn code_from_pass(code: &pass::PassCode, now_ms: i64) -> Result<OtpCode, OtpError> {
    code::code_at(&code.id(), code.secret.bytes(), &code.options, now_ms)
}

// ---- The file ----

struct VaultFile {
    path: PathBuf,
    lock_path: PathBuf,
    temp_path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    device_id: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Change,
}

/// Held until it is dropped: closing the file gives the lock back, and so does the end of the process.
struct FileLock {
    _file: File,
    _in_process: MutexGuard<'static, ()>,
}

impl VaultFile {
    fn new(path: &str, key: &[u8], device_id: &str) -> Result<Self, OtpError> {
        if key.len() != 32 {
            return Err(OtpError::internal("vault key length"));
        }
        let mut own_key = Zeroizing::new([0u8; 32]);
        own_key.copy_from_slice(key);
        let path = PathBuf::from(path);
        if path.file_name().is_none() {
            return Err(OtpError::Storage {
                detail: "no file name".to_owned(),
            });
        }
        Ok(Self {
            lock_path: beside(&path, ".lock"),
            temp_path: beside(&path, ".tmp"),
            path,
            key: own_key,
            device_id: device_id.to_owned(),
        })
    }

    fn open(&self) -> Result<State, OtpError> {
        if let Some(folder) = self.folder() {
            fs::create_dir_all(folder)?;
        }
        {
            let _lock = self.lock(Access::Read)?;
            if let Some((bytes, mark)) = self.read()? {
                return self.decode(&bytes, mark);
            }
        }
        // Another process may have made it since.
        let _lock = self.lock(Access::Change)?;
        if let Some((bytes, mark)) = self.read()? {
            return self.decode(&bytes, mark);
        }
        // A `start_over` that ended leaves a file at `path`. This one was cut off: put the old file back, so that the
        // person is asked again and never sees an empty list instead.
        if let Some((_, kept)) = self.kept_files()?.pop() {
            fs::rename(&kept, &self.path)?;
            let (bytes, mark) = self.read()?.ok_or(OtpError::Damaged)?;
            return self.decode(&bytes, mark);
        }
        self.write_empty()
    }

    fn start_over(&self, keep_old: bool) -> Result<State, OtpError> {
        let _lock = self.lock(Access::Change)?;
        let file = match self.read() {
            Ok(file) => file,
            // Too large to be a vault: there is nothing to look at.
            Err(OtpError::Damaged) => Some((Vec::new(), Mark::of(&fs::metadata(&self.path)?))),
            Err(error) => return Err(error),
        };
        let is_there = file.is_some();
        if let Some((bytes, mark)) = file {
            match self.decode(&bytes, mark) {
                Ok(_) => return Err(OtpError::internal("the vault opens with this key")),
                Err(OtpError::WrongVaultKey | OtpError::Damaged) => {}
                Err(error) => return Err(error),
            }
        }
        if !keep_old {
            // The new file takes the place of the old one in one step.
            let state = self.write_empty()?;
            self.remove_kept();
            return Ok(state);
        }
        if !is_there {
            return self.write_empty();
        }
        let kept = self.free_name_for_old()?;
        fs::rename(&self.path, &kept)?;
        self.write_empty().inspect_err(|_| {
            let _ = fs::rename(&kept, &self.path);
        })
    }

    /// An unreadable file of before is never written over, and the last one has the highest number.
    fn free_name_for_old(&self) -> Result<PathBuf, OtpError> {
        let mut last = self.kept_files()?.pop().map_or(0, |(number, _)| number);
        loop {
            last = last
                .checked_add(1)
                .ok_or_else(|| OtpError::internal("no name for the old file"))?;
            let name = if last == 1 {
                beside(&self.path, KEPT)
            } else {
                beside(&self.path, &format!("{KEPT}-{last}"))
            };
            if !name.try_exists()? {
                return Ok(name);
            }
        }
    }

    /// The unreadable files that were kept, with their numbers, the last one at the end. Only names that
    /// `free_name_for_old` gives: other files in the folder can look like it.
    fn kept_files(&self) -> io::Result<Vec<(u32, PathBuf)>> {
        let Some(own_name) = self.path.file_name().and_then(OsStr::to_str) else {
            return Ok(Vec::new());
        };
        let mut kept = Vec::new();
        for entry in fs::read_dir(self.folder().unwrap_or(Path::new(".")))? {
            let entry = entry?;
            let name = entry.file_name();
            let number = name
                .to_str()
                .and_then(|name| name.strip_prefix(own_name)?.strip_prefix(KEPT))
                .and_then(kept_number);
            if let Some(number) = number
                && entry.file_type()?.is_file()
            {
                kept.push((number, entry.path()));
            }
        }
        kept.sort_unstable();
        Ok(kept)
    }

    /// Under the lock for changes. What cannot be removed stays: the vault itself is in order.
    fn remove_kept(&self) {
        for (_, kept) in self.kept_files().unwrap_or_default() {
            let _ = fs::remove_file(kept);
        }
    }

    fn write_empty(&self) -> Result<State, OtpError> {
        let data = VaultData::default();
        let (nonce, mark) = self.write(&data)?;
        Ok(State {
            data,
            nonce,
            mark,
            unseen: false,
        })
    }

    fn folder(&self) -> Option<&Path> {
        self.path.parent().filter(|folder| !folder.as_os_str().is_empty())
    }

    fn lock(&self, access: Access) -> Result<FileLock, OtpError> {
        let in_process = IN_PROCESS.lock().unwrap_or_else(PoisonError::into_inner);
        let file = private_file()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.lock_path)?;
        let until = Instant::now() + LOCK_WAIT;
        loop {
            let tried = match access {
                Access::Read => file.try_lock_shared(),
                Access::Change => file.try_lock(),
            };
            match tried {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if Instant::now() < until => thread::sleep(LOCK_RETRY),
                Err(TryLockError::WouldBlock) => {
                    return Err(OtpError::Storage {
                        detail: "the lock is not given back".to_owned(),
                    });
                }
                Err(TryLockError::Error(error)) => match error.kind() {
                    // `IN_PROCESS` is enough there.
                    ErrorKind::Unsupported => break,
                    ErrorKind::Interrupted => {}
                    _ => return Err(error.into()),
                },
            }
        }
        Ok(FileLock {
            _file: file,
            _in_process: in_process,
        })
    }

    /// Under the lock: brings `state` up to date. False when there is no file.
    fn catch_up(&self, state: &mut State) -> Result<bool, OtpError> {
        let Some((bytes, mark)) = self.read()? else {
            return Ok(false);
        };
        let nonce = bytes.get(HEADER.len()..HEADER.len() + NONCE_BYTES);
        if nonce == Some(state.nonce.as_slice()) {
            state.mark = mark;
        } else {
            *state = self.decode(&bytes, mark)?;
            state.unseen = true;
        }
        Ok(true)
    }

    /// The bytes of the file; `None` only when there is no file.
    fn read(&self) -> Result<Option<(Vec<u8>, Mark)>, OtpError> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mark = Mark::of(&file.metadata()?);
        let size = usize::try_from(mark.size).unwrap_or(usize::MAX);
        if size > MAX_FILE_BYTES {
            return Err(OtpError::Damaged);
        }
        let mut bytes = Vec::with_capacity(size);
        file.take(mark.size).read_to_end(&mut bytes)?;
        Ok(Some((bytes, mark)))
    }

    fn decode(&self, bytes: &[u8], mark: Mark) -> Result<State, OtpError> {
        let (magic, rest) = bytes.split_first_chunk::<5>().ok_or(OtpError::Damaged)?;
        let (format, rest) = rest.split_first().ok_or(OtpError::Damaged)?;
        if *magic != MAGIC || *format == 0 {
            return Err(OtpError::Damaged);
        }
        if *format > FORMAT {
            return Err(OtpError::NewerVersion);
        }
        let (nonce, sealed) = rest.split_first_chunk::<NONCE_BYTES>().ok_or(OtpError::Damaged)?;
        let padded = sealed.len().checked_sub(TAG_BYTES).ok_or(OtpError::Damaged)?;
        if padded == 0 || !padded.is_multiple_of(PAD_BYTES) {
            return Err(OtpError::Damaged);
        }

        let mut plain = Zeroizing::new(sealed.to_vec());
        if self
            .cipher()?
            .decrypt_in_place(&XNonce::from(*nonce), &HEADER, &mut *plain)
            .is_err()
        {
            return Err(if self.key_fits(nonce, sealed) {
                OtpError::Damaged
            } else {
                OtpError::WrongVaultKey
            });
        }
        // These bytes are whole and made with our key: what we cannot read in them was written by a newer version.
        let mut data: VaultData = serde_json::from_slice(&plain).map_err(|_| OtpError::NewerVersion)?;
        data.read_others();
        Ok(State {
            data,
            nonce: *nonce,
            mark,
            unseen: false,
        })
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305, OtpError> {
        XChaCha20Poly1305::new_from_slice(self.key.as_slice()).map_err(|_| OtpError::internal("vault key length"))
    }

    /// Only to name the fault of a file that failed its check: with the right key a damaged vault still starts as one.
    /// Nothing that is read here is used.
    fn key_fits(&self, nonce: &[u8; NONCE_BYTES], sealed: &[u8]) -> bool {
        let Some(start) = sealed.first_chunk::<{ JSON_START.len() }>() else {
            return false;
        };
        let Ok(mut stream) = XChaCha20::new_from_slices(self.key.as_slice(), nonce) else {
            return false;
        };
        let mut start = *start;
        // The first block of 64 bytes is the key of the check, the content starts at the second.
        stream.seek(64u32);
        stream.apply_keystream(&mut start);
        start == JSON_START
    }

    /// Under the lock for changes: seals the data and puts it in the place of the old file.
    fn write(&self, data: &VaultData) -> Result<([u8; NONCE_BYTES], Mark), OtpError> {
        let json = to_json(data)?;
        let padded = json
            .len()
            .checked_next_multiple_of(PAD_BYTES)
            .filter(|padded| *padded <= MAX_FILE_BYTES - HEADER.len() - NONCE_BYTES - TAG_BYTES)
            .ok_or(OtpError::TooMany)?;
        // Room for the tag too: a buffer that grows leaves a copy of the keys behind.
        let mut sealed = Zeroizing::new(Vec::with_capacity(padded + TAG_BYTES));
        sealed.extend_from_slice(&json);
        sealed.resize(padded, b' ');
        let mut nonce = [0u8; NONCE_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        self.cipher()?
            .encrypt_in_place(&XNonce::from(nonce), &HEADER, &mut *sealed)
            .map_err(|_| OtpError::internal("sealing the vault"))?;
        match self.replace(&nonce, &sealed) {
            Ok(mark) => Ok((nonce, mark)),
            Err(error) => {
                let _ = fs::remove_file(&self.temp_path);
                Err(error.into())
            }
        }
    }

    fn replace(&self, nonce: &[u8], sealed: &[u8]) -> io::Result<Mark> {
        // Left behind by a crash. Only the holder of the lock writes this name.
        match fs::remove_file(&self.temp_path) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let mut temp = private_file().write(true).create_new(true).open(&self.temp_path)?;
        temp.write_all(&HEADER)?;
        temp.write_all(nonce)?;
        temp.write_all(sealed)?;
        temp.sync_all()?;
        let mark = Mark::of(&temp.metadata()?);
        drop(temp);
        fs::rename(&self.temp_path, &self.path)?;
        // The new file is in place now, so this is no reason to call the change failed.
        #[cfg(unix)]
        if let Some(folder) = self.folder() {
            let _ = File::open(folder).and_then(|folder| folder.sync_all());
        }
        Ok(mark)
    }
}

/// The same name with something after it, in the same folder.
fn beside(path: &Path, end: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(end);
    PathBuf::from(name)
}

/// The number in what stands after `KEPT`; nothing there is the first one.
fn kept_number(end: &str) -> Option<u32> {
    if end.is_empty() {
        return Some(1);
    }
    let digits = end.strip_prefix('-')?;
    let number = digits.parse::<u32>().ok().filter(|number| *number > 1)?;
    // No sign and no zeros in front.
    (number.to_string() == digits).then_some(number)
}

/// Options for a file that only its owner can read.
fn private_file() -> OpenOptions {
    #[allow(unused_mut)]
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}
