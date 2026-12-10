//! aineb-deploy: signed, atomic, reversible configuration releases (closes FO-02 and the "who changed the policy"
//! gap). A bundle is a flat directory of files plus `manifest.json` (version + SHA-256 of every file) and
//! `manifest.sig` (Ed25519 by the release key). `apply`:
//!
//!  1. verifies the signature and every file hash; refuses extra files, nested paths, symlinks, `..`
//!  2. refuses a version below the highest ever applied (an attacker replaying an old, validly signed bundle that
//!     still allows a revoked agent), and a second, different bundle claiming the same version
//!  3. copies it into `releases/<version>-<hash>/`, fsyncs, optionally runs a validation command against it
//!  4. activates it with ONE rename(2): either the `current` symlink is swapped (all files change together; Envoy
//!     watches the root with `watched_directory`), or, in file mode, each file is renamed over the live path
//!  5. optionally runs a health command; if it fails, the previous release is put back the same way
//!
//! `rollback` re-verifies the previous release before activating it (files on disk may have been altered).
//! A lock file stops two deploys at once. Nothing is ever written in place.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub const BUNDLE_SIG: &[u8] = b"aineb-bundle-v1\0";
pub const MANIFEST: &str = "manifest.json";
pub const SIGFILE: &str = "manifest.sig";
const KEEP_RELEASES: usize = 5;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u64,
    pub created: u64,
    /// file name -> lowercase hex SHA-256
    pub files: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct State {
    pub current: Option<String>,
    pub history: Vec<String>, // older releases, newest last
    pub max_version: u64,
    pub max_version_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// swap the `current` symlink: every file changes in one rename
    Symlink,
    /// rename each file over `<root>/<name>` (one rename per file)
    File,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn sha256_file(p: &Path) -> Result<String, String> {
    Ok(hex(&Sha256::digest(fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?)))
}
fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}
fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 200 && n != "." && n != ".." && n != MANIFEST && n != SIGFILE && !n.starts_with('.') && n.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Write manifest.json + manifest.sig for the files in `dir`.
pub fn sign_bundle(dir: &Path, sk: &SigningKey, version: u64) -> Result<Manifest, String> {
    let mut files = BTreeMap::new();
    for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let e = e.map_err(|e| e.to_string())?;
        let name = e.file_name().to_string_lossy().to_string();
        if name == MANIFEST || name == SIGFILE {
            continue;
        }
        let ft = fs::symlink_metadata(e.path()).map_err(|e| e.to_string())?.file_type();
        if !ft.is_file() || !valid_name(&name) {
            return Err(format!("{name}: bundles hold plain files with simple names only"));
        }
        files.insert(name, sha256_file(&e.path())?);
    }
    if files.is_empty() {
        return Err("empty bundle".into());
    }
    let m = Manifest { version, created: now(), files };
    let bytes = serde_json::to_vec_pretty(&m).unwrap();
    let sig = sk.sign(&[BUNDLE_SIG, &bytes].concat());
    fs::write(dir.join(MANIFEST), &bytes).map_err(|e| e.to_string())?;
    fs::write(dir.join(SIGFILE), hex(&sig.to_bytes())).map_err(|e| e.to_string())?;
    Ok(m)
}

/// Verify a bundle directory exactly: signature, every hash, no extra or odd entries. Returns the manifest and its hash.
pub fn verify_bundle(dir: &Path, vk: &VerifyingKey) -> Result<(Manifest, String), String> {
    let bytes = fs::read(dir.join(MANIFEST)).map_err(|e| format!("manifest: {e}"))?;
    let sig_hex = fs::read_to_string(dir.join(SIGFILE)).map_err(|e| format!("signature: {e}"))?;
    let sig_hex = sig_hex.trim();
    if sig_hex.len() != 128 {
        return Err("signature: bad length".into());
    }
    let mut sig = [0u8; 64];
    for i in 0..64 {
        sig[i] = u8::from_str_radix(&sig_hex[2 * i..2 * i + 2], 16).map_err(|_| "signature: not hex")?;
    }
    vk.verify_strict(&[BUNDLE_SIG, &bytes].concat(), &Signature::from_bytes(&sig)).map_err(|_| "signature: does not verify with the release key")?;
    // only after the signature: parse (unknown fields refused)
    let m: Manifest = serde_json::from_slice(&bytes).map_err(|e| format!("manifest: {e}"))?;
    let mut seen = 0;
    for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let e = e.map_err(|e| e.to_string())?;
        let name = e.file_name().to_string_lossy().to_string();
        if name == MANIFEST || name == SIGFILE {
            continue;
        }
        let ft = fs::symlink_metadata(e.path()).map_err(|e| e.to_string())?.file_type();
        if !ft.is_file() {
            return Err(format!("{name}: not a plain file (symlinks and directories are refused)"));
        }
        let want = m.files.get(&name).ok_or(format!("{name}: not listed in the signed manifest"))?;
        if &sha256_file(&e.path())? != want {
            return Err(format!("{name}: content does not match the signed hash"));
        }
        seen += 1;
    }
    for name in m.files.keys() {
        if !valid_name(name) {
            return Err(format!("{name}: invalid file name in manifest"));
        }
    }
    if seen != m.files.len() {
        return Err("a file listed in the manifest is missing".into());
    }
    Ok((m, hex(&Sha256::digest(&bytes))))
}

pub fn read_state(root: &Path) -> State {
    fs::read(root.join("state.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub struct Deployer {
    pub root: PathBuf,
    pub vk: VerifyingKey,
    pub mode: Mode,
    pub validate: Option<String>,
    pub health: Option<String>,
    pub health_timeout: Duration,
}

/// An flock(2) on `.deploy.lock`: held while the process lives, released by the kernel if it crashes or is killed,
/// so a crashed deploy never blocks the next one (the file itself stays; only the lock matters).
struct Lock(#[allow(dead_code)] fs::File);

fn fsync_dir(p: &Path) {
    if let Ok(f) = fs::File::open(p) {
        let _ = f.sync_all();
    }
}

fn run_hook(cmd: &str, release: &Path, timeout: Duration) -> Result<(), String> {
    let mut ch = Command::new("sh").arg("-c").arg(cmd).env("AINEB_RELEASE_DIR", release).spawn().map_err(|e| format!("{cmd}: {e}"))?;
    let end = Instant::now() + timeout;
    loop {
        if let Some(st) = ch.try_wait().map_err(|e| e.to_string())? {
            return if st.success() { Ok(()) } else { Err(format!("`{cmd}` exited with {st}")) };
        }
        if Instant::now() > end {
            let _ = ch.kill();
            let _ = ch.wait();
            return Err(format!("`{cmd}` timed out"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl Deployer {
    fn lock(&self) -> Result<Lock, String> {
        fs::create_dir_all(self.root.join("releases")).map_err(|e| e.to_string())?;
        let p = self.root.join(".deploy.lock");
        let f = fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        match f.try_lock() {
            Ok(()) => Ok(Lock(f)),
            Err(fs::TryLockError::WouldBlock) => Err("another deploy is running (it holds the lock on .deploy.lock)".into()),
            Err(fs::TryLockError::Error(e)) => Err(format!("lock: {e}")),
        }
    }
    pub fn state(&self) -> State {
        read_state(&self.root)
    }
    fn save_state(&self, st: &State) -> Result<(), String> {
        let tmp = self.root.join(".state.json.tmp");
        let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(&serde_json::to_vec_pretty(st).unwrap()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        fs::rename(&tmp, self.root.join("state.json")).map_err(|e| e.to_string())?;
        fsync_dir(&self.root);
        Ok(())
    }

    /// Delete release directories that are neither live nor kept for rollback (refused, rolled-back-from, pruned).
    fn prune(&self, st: &State) {
        let keep: Vec<&String> = st.current.iter().chain(st.history.iter()).collect();
        if let Ok(rd) = fs::read_dir(self.root.join("releases")) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if !keep.iter().any(|k| **k == n) {
                    let _ = fs::remove_dir_all(e.path());
                }
            }
        }
    }

    /// Make `release` live with a single rename (symlink mode) or one rename per file (file mode).
    fn activate(&self, release: &str) -> Result<(), String> {
        let rel_dir = self.root.join("releases").join(release);
        match self.mode {
            Mode::Symlink => {
                let tmp = self.root.join(format!(".current.tmp-{}", std::process::id()));
                let _ = fs::remove_file(&tmp);
                std::os::unix::fs::symlink(Path::new("releases").join(release), &tmp).map_err(|e| e.to_string())?;
                fs::rename(&tmp, self.root.join("current")).map_err(|e| format!("activate: {e}"))?;
            }
            Mode::File => {
                for e in fs::read_dir(&rel_dir).map_err(|e| e.to_string())? {
                    let name = e.map_err(|e| e.to_string())?.file_name().to_string_lossy().to_string();
                    if name == MANIFEST || name == SIGFILE {
                        continue;
                    }
                    let tmp = self.root.join(format!(".{name}.tmp-{}", std::process::id()));
                    fs::copy(rel_dir.join(&name), &tmp).map_err(|e| e.to_string())?;
                    fs::File::open(&tmp).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
                    fs::rename(&tmp, self.root.join(&name)).map_err(|e| format!("activate {name}: {e}"))?;
                }
            }
        }
        fsync_dir(&self.root);
        Ok(())
    }

    /// Verify and apply a bundle. On a failed health check the previous release is restored and an error returned.
    pub fn apply(&self, bundle: &Path) -> Result<String, String> {
        let _lock = self.lock()?;
        // leftovers of an interrupted deploy are never live: clear them
        if let Ok(rd) = fs::read_dir(self.root.join("releases")) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with(".partial-") {
                    let _ = fs::remove_dir_all(e.path());
                }
            }
        }
        let (m, mhash) = verify_bundle(bundle, &self.vk)?;
        let mut st = self.state();
        if m.version < st.max_version || (m.version == st.max_version && st.max_version > 0 && mhash != st.max_version_hash) {
            return Err(format!("version {} refused: version {} has already been applied (replaying an older or conflicting signed bundle)", m.version, st.max_version));
        }
        let name = format!("v{}-{}", m.version, &mhash[..12]);
        let dest = self.root.join("releases").join(&name);
        if !dest.exists() {
            let part = self.root.join("releases").join(format!(".partial-{name}"));
            let _ = fs::remove_dir_all(&part);
            fs::create_dir_all(&part).map_err(|e| e.to_string())?;
            for f in m.files.keys().map(|s| s.as_str()).chain([MANIFEST, SIGFILE]) {
                fs::copy(bundle.join(f), part.join(f)).map_err(|e| format!("copy {f}: {e}"))?;
                fs::File::open(part.join(f)).and_then(|x| x.sync_all()).map_err(|e| e.to_string())?;
            }
            fsync_dir(&part);
            if std::env::var("AINEB_DEPLOY_CRASH_AT").as_deref() == Ok("after_copy") {
                std::process::exit(3); // test hook: a crash mid-deploy must leave the live release untouched
            }
            fs::rename(&part, &dest).map_err(|e| e.to_string())?;
            fsync_dir(&self.root.join("releases"));
        }
        // the copy on disk is what goes live: verify THAT, not just the source
        verify_bundle(&dest, &self.vk).map_err(|e| format!("copied release failed verification: {e}"))?;
        if let Some(v) = &self.validate {
            run_hook(v, &dest, Duration::from_secs(60)).map_err(|e| format!("validation failed, nothing changed: {e}"))?;
        }
        let previous = st.current.clone();
        self.activate(&name)?;
        if let Some(h) = &self.health {
            if let Err(e) = run_hook(h, &dest, self.health_timeout) {
                return match &previous {
                    Some(p) => {
                        self.activate(p)?;
                        Err(format!("health check failed after activating {name} ({e}); rolled back to {p}"))
                    }
                    None => Err(format!("health check failed after activating {name} ({e}); there was no previous release to restore")),
                };
            }
        }
        if let Some(p) = previous {
            if p != name {
                st.history.retain(|h| h != &p && h != &name);
                st.history.push(p);
            }
        }
        st.current = Some(name.clone());
        if m.version > st.max_version || st.max_version == 0 {
            st.max_version = m.version;
            st.max_version_hash = mhash;
        }
        // keep a few old releases for rollback, drop the rest
        while st.history.len() > KEEP_RELEASES {
            st.history.remove(0);
        }
        self.save_state(&st)?;
        self.prune(&st);
        Ok(name)
    }

    /// Put the previous release back, after verifying it again.
    pub fn rollback(&self) -> Result<String, String> {
        let _lock = self.lock()?;
        let mut st = self.state();
        let prev = st.history.last().cloned().ok_or("no previous release to roll back to")?;
        verify_bundle(&self.root.join("releases").join(&prev), &self.vk).map_err(|e| format!("previous release {prev} no longer verifies, refusing: {e}"))?;
        self.activate(&prev)?;
        // the release we leave is NOT pushed onto the history: a second rollback goes further back, not forward again
        st.history.pop();
        st.current = Some(prev.clone());
        self.save_state(&st)?;
        self.prune(&st);
        Ok(prev)
    }
}
