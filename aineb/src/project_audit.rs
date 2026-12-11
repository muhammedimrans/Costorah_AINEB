//! v2 M3 (docs/design/v2-projects.md section 5.5): one tamper-evident log per project, in its own files.
//!
//! `<audit_dir>/projects/<project>/audit.jsonl` holds one hash-chained record per request of the project's agents,
//! and per administrator action on the project (bundles installed, project blocks, approvals and denials).
//! `checkpoints.jsonl` next to it holds checkpoints signed with the gateway's audit key. The chain continues across
//! restarts, so a project's whole file verifies on its own with `audit::verify_log` and the audit public key,
//! without anyone seeing another project's records. Each project checkpoint is also written into the gateway's own
//! log ("project.checkpoint <project> <size> <head>"), so the company chain vouches for every project's file.
//! A project file whose chain does not verify at start stops the start (fail closed).

use crate::audit::{record_hash, Log, Record, SignedCheckpoint};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;

struct PLog {
    log: Log,
    audit: File,
    cps: File,
    last_cp: usize,
}

pub struct ProjectAudit {
    dir: PathBuf,
    sk: SigningKey,
    mac_key: [u8; 32],
    every: usize,
    logs: Mutex<BTreeMap<String, PLog>>,
}

/// A checkpoint the caller writes into the company log.
pub struct Anchor {
    pub project: String,
    pub size: u64,
    pub head: [u8; 32],
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl ProjectAudit {
    /// Opens every existing project log and verifies its chain (refusing to start on a broken one).
    pub fn open(audit_dir: &str, sk: SigningKey, mac_key: [u8; 32], every: usize) -> Result<ProjectAudit, String> {
        let dir = PathBuf::from(audit_dir).join("projects");
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let pa = ProjectAudit { dir, sk, mac_key, every: every.max(1), logs: Mutex::new(BTreeMap::new()) };
        let mut names: Vec<String> = std::fs::read_dir(&pa.dir).map_err(|e| e.to_string())?.flatten().filter(|e| e.path().is_dir()).filter_map(|e| e.file_name().to_str().map(String::from)).collect();
        names.sort();
        let mut logs = pa.logs.lock().unwrap();
        for n in names {
            if crate::projects::valid_project_id(&n) {
                let l = pa.open_one(&n)?;
                logs.insert(n, l);
            }
        }
        drop(logs);
        Ok(pa)
    }

    fn open_one(&self, project: &str) -> Result<PLog, String> {
        let d = self.dir.join(project);
        std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        let path = d.join("audit.jsonl");
        let (mut len, mut head) = (0usize, [0u8; 32]);
        if path.exists() {
            let f = File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            for (i, line) in BufReader::new(f).lines().enumerate() {
                let line = line.map_err(|e| format!("{}: {e}", path.display()))?;
                if line.trim().is_empty() {
                    continue;
                }
                let r: Record = serde_json::from_str(&line).map_err(|e| format!("{} line {}: {e} (refusing to start)", path.display(), i + 1))?;
                if r.seq != len as u64 + 1 || r.prev != head {
                    return Err(format!("{} line {}: the project's hash chain is broken (refusing to start)", path.display(), i + 1));
                }
                head = record_hash(&r);
                len += 1;
            }
        }
        let open = |n: &str| OpenOptions::new().create(true).append(true).open(d.join(n)).map_err(|e| format!("{}/{n}: {e}", d.display()));
        Ok(PLog { log: Log::resume(self.sk.clone(), self.mac_key, len, head), audit: open("audit.jsonl")?, cps: open("checkpoints.jsonl")?, last_cp: len })
    }

    /// Append one record to a project's log, writing it at once. Returns a checkpoint to anchor in the company log
    /// when one was due (every `checkpoint_every` records, or `force`).
    pub fn append(&self, project: &str, ts: u64, actor: &str, action: &str, decision: &str, detail: &[u8], force: bool) -> Option<Anchor> {
        if !crate::projects::valid_project_id(project) {
            return None;
        }
        let mut logs = self.logs.lock().unwrap();
        if !logs.contains_key(project) {
            let l = self.open_one(project).ok()?;
            logs.insert(project.to_string(), l);
        }
        let p = logs.get_mut(project)?;
        p.log.append(ts, actor, action, decision, detail);
        let n = p.log.len();
        for r in p.log.pending_from(n - 1) {
            let _ = writeln!(p.audit, "{}", serde_json::to_string(r).unwrap());
        }
        p.log.forget_through(n);
        Self::maybe_checkpoint(project, p, self.every, force)
    }

    fn maybe_checkpoint(project: &str, p: &mut PLog, every: usize, force: bool) -> Option<Anchor> {
        let n = p.log.len();
        if n == p.last_cp || (!force && n - p.last_cp < every) {
            return None;
        }
        let cp: SignedCheckpoint = p.log.checkpoint();
        let _ = writeln!(p.cps, "{}", serde_json::to_string(&cp).unwrap());
        let _ = p.audit.sync_data();
        let _ = p.cps.sync_data();
        p.last_cp = n;
        Some(Anchor { project: project.to_string(), size: cp.cp.size, head: cp.cp.head })
    }

    /// Checkpoint a project now (before an export), so its file ends on a signed checkpoint.
    pub fn checkpoint_now(&self, project: &str) -> Option<Anchor> {
        let mut logs = self.logs.lock().unwrap();
        let p = logs.get_mut(project)?;
        Self::maybe_checkpoint(project, p, self.every, true)
    }

    /// A project's whole log and checkpoints, as written (every process's records: the chain spans restarts).
    pub fn export(&self, project: &str) -> Option<(Vec<serde_json::Value>, Vec<serde_json::Value>)> {
        if !crate::projects::valid_project_id(project) {
            return None;
        }
        let _l = self.logs.lock().unwrap();
        let d = self.dir.join(project);
        let read = |n: &str| -> Vec<serde_json::Value> { std::fs::read_to_string(d.join(n)).map(|s| s.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()).unwrap_or_default() };
        if !d.join("audit.jsonl").exists() {
            return None;
        }
        Some((read("audit.jsonl"), read("checkpoints.jsonl")))
    }

    pub fn anchor_text(a: &Anchor) -> String {
        format!("{} {} {}", a.project, a.size, hex(&a.head))
    }
}
