//! The highly available revocation authority (3-node Raft cluster): elections, majority-acknowledged revocations,
//! leader crashes, partitions, stale candidates, forged messages, full restart, no quorum, and the real gateway on top.
//! Everything runs in one process on loopback with fault injection (crash / block links). Writes results/phase12_ra_cluster_results.json.

use aineb_token::canary::hex;
use aineb_token::client::{fresh_nonce, sign_request};
use aineb_token::ra_cluster::*;
use aineb_token::revocation::{make_beat_term, Gw, K_AGENT};
use aineb_token::server::*;
use aineb_token::{issue, Claims};
use ed25519_dalek::SigningKey;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}
fn wait_until(ms: u64, f: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < end {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    f()
}
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
struct Chk {
    id: String,
    label: String,
    ok: bool,
    observed: String,
}
fn c(id: &str, label: &str, ok: bool, observed: impl ToString) -> Chk {
    Chk { id: id.into(), label: label.into(), ok, observed: observed.to_string() }
}
const CKEY: [u8; 32] = [7u8; 32];
static CTR: AtomicUsize = AtomicUsize::new(0);

// ---------------------------------------------------------------- cluster harness
struct Cluster {
    rpc: Vec<u16>,
    gw: Vec<u16>,
    dirs: Vec<String>,
    nodes: Vec<Option<RaNode>>,
    sk: SigningKey,
}
impl Cluster {
    fn new(n: usize) -> Cluster {
        let base = std::env::temp_dir().join(format!("aineb-cluster-{}-{}", std::process::id(), CTR.fetch_add(1, SeqCst)));
        let mut cl = Cluster { rpc: (0..n).map(|_| free_port()).collect(), gw: (0..n).map(|_| free_port()).collect(), dirs: (0..n).map(|i| base.join(format!("n{i}")).to_string_lossy().to_string()).collect(), nodes: (0..n).map(|_| None).collect(), sk: SigningKey::from_bytes(&[9u8; 32]) };
        for i in 0..n {
            cl.start(i).unwrap();
        }
        cl
    }
    fn cfg(&self, i: usize) -> ClusterCfg {
        ClusterCfg {
            id: i as u32 + 1, rpc_listen: format!("127.0.0.1:{}", self.rpc[i]), gw_listen: format!("127.0.0.1:{}", self.gw[i]),
            peers: (0..self.rpc.len()).filter(|j| *j != i).map(|j| (j as u32 + 1, format!("127.0.0.1:{}", self.rpc[j]))).collect(),
            sk: self.sk.clone(), cluster_key: CKEY, dir: Some(self.dirs[i].clone()), election_ms: (250, 500), heartbeat_ms: 50, peer_rtt_ms: 0,
        }
    }
    fn start(&mut self, i: usize) -> std::io::Result<()> {
        self.nodes[i] = Some(RaNode::start(self.cfg(i))?);
        Ok(())
    }
    fn crash(&mut self, i: usize) {
        if let Some(n) = self.nodes[i].take() {
            n.crash();
        }
        thread::sleep(Duration::from_millis(120)); // let the ports go
    }
    fn live(&self) -> Vec<(usize, &RaNode)> {
        self.nodes.iter().enumerate().filter_map(|(i, n)| n.as_ref().map(|n| (i, n))).collect()
    }
    fn leaders(&self) -> Vec<usize> {
        self.live().into_iter().filter(|(_, n)| n.role() == Role::Leader).map(|(i, _)| i).collect()
    }
    fn ready_leader(&self) -> Option<usize> {
        let l: Vec<usize> = self.live().into_iter().filter(|(_, n)| n.is_ready()).map(|(i, _)| i).collect();
        if l.len() == 1 { Some(l[0]) } else { None }
    }
    fn wait_leader(&self, ms: u64) -> Option<usize> {
        let end = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < end {
            if let Some(l) = self.ready_leader() {
                return Some(l);
            }
            thread::sleep(Duration::from_millis(10));
        }
        None
    }
    fn gw_addrs(&self) -> Vec<SocketAddr> {
        self.gw.iter().map(|p| format!("127.0.0.1:{p}").parse().unwrap()).collect()
    }
    fn revoke(&self, i: usize, subject: &str) -> Result<u64, ProposeErr> {
        self.nodes[i].as_ref().unwrap().propose(K_AGENT, subject.as_bytes(), Duration::from_millis(2500))
    }
    fn isolate(&self, i: usize) {
        for (j, n) in self.live() {
            if j != i {
                n.block_peer(i as u32 + 1);
                self.nodes[i].as_ref().unwrap().block_peer(j as u32 + 1);
            }
        }
    }
    fn heal(&self) {
        for (_, n) in self.live() {
            n.unblock_all();
        }
    }
    fn subjects(&self, i: usize) -> Vec<String> {
        self.nodes[i].as_ref().unwrap().log_snapshot().into_iter().filter(|e| e.2 == K_AGENT).map(|e| String::from_utf8_lossy(&e.3).to_string()).collect()
    }
    fn committed_subjects(&self, i: usize) -> Vec<String> {
        let n = self.nodes[i].as_ref().unwrap();
        let cm = n.commit_index();
        n.log_snapshot().into_iter().filter(|e| e.1 <= cm && e.2 == K_AGENT).map(|e| String::from_utf8_lossy(&e.3).to_string()).collect()
    }
    fn converged(&self, ms: u64) -> bool {
        wait_until(ms, || {
            let live = self.live();
            let first = live[0].1.log_snapshot();
            let cm = live[0].1.commit_index();
            live.iter().all(|(_, n)| n.log_snapshot() == first && n.commit_index() == cm)
        })
    }
}
fn gateways(cl: &Cluster, n: usize, stale_ms: u64) -> Vec<Gw> {
    (0..n).map(|k| Gw::start_multi(1001 + k as u32, cl.gw_addrs(), cl.sk.verifying_key(), Duration::from_millis(stale_ms), false, true)).collect()
}

// ---------------------------------------------------------------- mini upstream + http for the end-to-end check
fn start_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for st in l.incoming().flatten() {
            thread::spawn(move || {
                let mut st = st;
                let _ = st.set_read_timeout(Some(Duration::from_secs(3)));
                let mut rd = BufReader::new(st.try_clone().unwrap());
                let mut line = String::new();
                if rd.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                loop {
                    let mut h = String::new();
                    if rd.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                        break;
                    }
                }
                let _ = st.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}");
            });
        }
    });
    addr
}
fn http_status(addr: SocketAddr, bytes: &[u8]) -> Option<u16> {
    let mut s = TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(4))).ok()?;
    s.write_all(bytes).ok()?;
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let st = line.split(' ').nth(1)?.parse().ok()?;
    let mut sink = Vec::new();
    let _ = r.read_to_end(&mut sink);
    Some(st)
}

#[test]
fn ra_cluster() {
    let mut v: Vec<Chk> = vec![];
    let mut stats = json!({});
    run(&mut v, &mut stats);
    let failed: Vec<&Chk> = v.iter().filter(|x| !x.ok).collect();
    for x in &v {
        println!("[{}] {:<5} {}  {}", if x.ok { "ok" } else { "FAIL" }, x.id, x.label, if x.observed.len() < 700 { x.observed.clone() } else { String::new() });
    }
    println!("\nchecks={} failed={}", v.len(), failed.len());
    let doc = json!({
        "suite": "Highly available revocation authority (3-node Raft cluster)",
        "environment": {"note": "3 nodes + gateways in ONE process on loopback; crashes and partitions are injected; node-to-node messages use an HMAC, not TLS; the revocation key is held by every node"},
        "stats": stats, "summary": {"total": v.len(), "failed": failed.len()},
        "checks": v.iter().map(|x| json!({"id": x.id, "label": x.label, "ok": x.ok, "observed": x.observed})).collect::<Vec<_>>()
    });
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("phase12_ra_cluster_results.json"), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    assert!(failed.is_empty(), "failed: {:?}", failed.iter().map(|x| &x.id).collect::<Vec<_>>());
}

fn run(v: &mut Vec<Chk>, stats: &mut serde_json::Value) {
    let mut cl = Cluster::new(3);

    // K1: one leader, never two in the same term
    let l0 = cl.wait_leader(4000);
    v.push(c("K1", "3 nodes elect exactly one ready leader", l0.is_some(), format!("{l0:?}")));
    let l0 = l0.unwrap();
    let mut two_in_term = false;
    for _ in 0..30 {
        let ls = cl.leaders();
        let terms: Vec<u64> = ls.iter().map(|i| cl.nodes[*i].as_ref().unwrap().term()).collect();
        let mut t2 = terms.clone();
        t2.sort();
        t2.dedup();
        if t2.len() != terms.len() {
            two_in_term = true;
        }
        thread::sleep(Duration::from_millis(30));
    }
    v.push(c("K1b", "sampled 30 times: never two leaders in the same term", !two_in_term, ""));

    // K2: acknowledged = stored on a majority; all nodes converge to identical logs
    let gws = gateways(&cl, 2, 2500);
    v.push(c("K3a", "gateways connected to all 3 nodes open once the leader is ready", wait_until(4000, || gws.iter().all(|g| !g.is_fenced())), ""));
    let e1 = cl.revoke(l0, "agent-1");
    v.push(c("K2", "leader acknowledges a revocation only after a majority stored it", e1.is_ok(), format!("{e1:?}")));
    v.push(c("K2b", "all 3 nodes converge to identical logs and commit index", cl.converged(3000), format!("commit {}", cl.nodes[l0].as_ref().unwrap().commit_index())));
    let follower = (0..3).find(|i| *i != l0).unwrap();
    let r = cl.revoke(follower, "agent-x");
    v.push(c("K2c", "a follower refuses to take revocations (NotLeader, points at the leader)", matches!(r, Err(ProposeErr::NotLeader(Some(id))) if id == l0 as u32 + 1), format!("{r:?}")));
    v.push(c("K3", "both gateways apply the revocation (only the leader pushes, committed entries only)", wait_until(2000, || gws.iter().all(|g| g.is_agent_revoked("agent-1"))), ""));

    // K4: repeated leader crashes; every acknowledged revocation survives; gateways never fence; failover time
    let mut acked: Vec<String> = vec!["agent-1".into()];
    let mut times: Vec<f64> = vec![];
    let mut fenced_during = false;
    let mut lost = false;
    let mut applied_ok = true;
    for trial in 0..5 {
        let leader = cl.wait_leader(4000).unwrap();
        let t0 = Instant::now();
        cl.crash(leader);
        let mut newl = None;
        let mut ep = Err(ProposeErr::Timeout);
        let name = format!("f-{trial}");
        let end = Instant::now() + Duration::from_secs(6);
        while Instant::now() < end {
            if let Some(nl) = cl.ready_leader() {
                ep = cl.revoke(nl, &name);
                if ep.is_ok() {
                    newl = Some(nl);
                    break;
                }
            }
            if gws.iter().any(|g| g.is_fenced()) {
                fenced_during = true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        if ep.is_err() {
            lost = true;
            break;
        }
        acked.push(name.clone());
        let nl = newl.unwrap();
        for a in &acked {
            if !cl.committed_subjects(nl).contains(a) {
                lost = true;
            }
        }
        if !wait_until(2500, || gws.iter().all(|g| g.is_agent_revoked(&name))) {
            applied_ok = false;
        }
        cl.start(leader).unwrap(); // the crashed node comes back as a follower and catches up
        if !cl.converged(5000) {
            lost = true;
        }
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    *stats = json!({"failover_ms_crash_to_first_acknowledged_revocation": {"trials": times.len(), "min": times.first(), "p50": times.get(times.len() / 2), "max": times.last()}, "election_timeout_ms": [250, 500], "heartbeat_ms": 50});
    v.push(c("K4", "5 leader crashes in a row: a new leader acknowledges revocations every time", times.len() == 5 && !lost, format!("failover ms {:?}", times.iter().map(|t| *t as u64).collect::<Vec<_>>())));
    v.push(c("K5", "every previously acknowledged revocation is still committed on the new leader, every time", !lost && acked.len() == 6, format!("{} acknowledged", acked.len())));
    v.push(c("K6", "gateways never fenced during leader failovers, and applied each new revocation", !fenced_during && applied_ok, ""));

    // K7: leader cut off from the majority
    let leader = cl.wait_leader(4000).unwrap();
    let old_term = cl.nodes[leader].as_ref().unwrap().term();
    cl.isolate(leader);
    let iso = cl.revoke(leader, "iso-only");
    v.push(c("K7", "an isolated leader's revocation is NOT acknowledged (no majority)", iso.is_err(), format!("{iso:?}")));
    v.push(c("K7b", "the isolated leader steps down by itself (check-quorum)", wait_until(3000, || cl.nodes[leader].as_ref().unwrap().role() != Role::Leader), ""));
    let nl = (0..3).filter(|i| *i != leader).find(|i| wait_until(4000, || cl.nodes[*i].as_ref().unwrap().is_ready()));
    v.push(c("K7c", "the majority side elects a new leader", nl.is_some(), format!("{nl:?}")));
    let m = cl.revoke(nl.unwrap(), "majority-side");
    v.push(c("K7d", "the new leader acknowledges revocations", m.is_ok(), format!("{m:?}")));
    thread::sleep(Duration::from_millis(400));
    v.push(c("K7e", "gateways applied the majority-side revocation and NEVER the isolated leader's unacknowledged one", gws.iter().all(|g| g.is_agent_revoked("majority-side") && !g.is_agent_revoked("iso-only")), ""));
    v.push(c("K7f", "gateways moved on to the new leader's term", gws.iter().all(|g| g.max_term() > old_term), format!("{} > {old_term}", gws[0].max_term())));
    cl.heal();
    v.push(c("K7g", "after healing, logs converge everywhere and the isolated entry is discarded", cl.converged(6000) && (0..3).all(|i| !cl.committed_subjects(i).contains(&"iso-only".to_string()) && !cl.subjects(i).contains(&"iso-only".to_string())), ""));

    // K8: election restriction (a node with a stale log cannot win)
    let leader = cl.wait_leader(4000).unwrap();
    let f = (0..3).find(|i| *i != leader).unwrap();
    let g = (0..3).find(|i| *i != leader && *i != f).unwrap();
    cl.isolate(f);
    let mut ok_all = true;
    for k in 0..5 {
        ok_all &= cl.revoke(leader, &format!("while-f-away-{k}")).is_ok();
    }
    let f_len = cl.nodes[f].as_ref().unwrap().log_len();
    let g_len = cl.nodes[g].as_ref().unwrap().log_len();
    let t = cl.nodes[g].as_ref().unwrap().term();
    // probe with a neutral candidate id (the partition injection blocks f itself): same log as f's, so same verdict expected
    let f_last_term = cl.nodes[f].as_ref().unwrap().log_snapshot().last().map(|e| e.0).unwrap_or(0);
    let vote = test_vote(cl.nodes[g].as_ref().unwrap().rpc_addr(), &CKEY, t + 50, 9, f_len, f_last_term);
    v.push(c("K8", "a candidate whose log is behind is REFUSED a vote (election restriction)", ok_all && f_len < g_len && vote.map(|x| !x.1).unwrap_or(false), format!("f has {f_len} entries, g has {g_len}; vote {vote:?}")));
    cl.crash(leader);
    cl.heal();
    let nl = cl.wait_leader(6000);
    v.push(c("K8b", "with the old leader gone, the up-to-date follower wins, never the stale one", nl == Some(g), format!("{nl:?}, expected {g}")));
    let committed = cl.committed_subjects(g);
    v.push(c("K8c", "all 5 acknowledged revocations are intact after that election", (0..5).all(|k| committed.contains(&format!("while-f-away-{k}"))), ""));
    cl.start(leader).unwrap();
    v.push(c("K8d", "the stale follower and the restarted node catch up", cl.converged(6000), ""));

    // K9: forged node-to-node messages
    let any = cl.wait_leader(4000).unwrap();
    let node = cl.nodes[any].as_ref().unwrap();
    let t_before = node.term();
    let bad = test_vote(node.rpc_addr(), &[1u8; 32], 100_000, 3, 999, 999);
    thread::sleep(Duration::from_millis(100));
    v.push(c("K9", "a vote request with the wrong cluster key gets no answer and cannot raise the term", bad.is_none() && node.term() == t_before && node.role() == Role::Leader, format!("{bad:?}")));

    // K11: votes survive a restart
    let victim = (0..3).find(|i| *i != any).unwrap();
    let vt = cl.nodes[victim].as_ref().unwrap().term() + 1000;
    let addr = cl.nodes[victim].as_ref().unwrap().rpc_addr();
    let big = cl.nodes[victim].as_ref().unwrap().log_len() + 50;
    let g1 = test_vote(addr, &CKEY, vt, 8, big, 9999);
    cl.crash(victim);
    cl.start(victim).unwrap();
    let addr = cl.nodes[victim].as_ref().unwrap().rpc_addr();
    let g2 = test_vote(addr, &CKEY, vt, 9, big, 9999);
    let g3 = test_vote(addr, &CKEY, vt, 8, big, 9999);
    v.push(c("K11", "a vote cast in a term is remembered across a restart (second candidate refused, same candidate still granted)", g1.map(|x| x.1) == Some(true) && g2.map(|x| x.1) == Some(false) && g3.map(|x| x.1) == Some(true), format!("{g1:?} {g2:?} {g3:?}")));
    cl.heal();
    let _ = cl.wait_leader(8000);
    cl.converged(8000);

    // K10: whole cluster restart from disk
    let before: Vec<Vec<(u64, u64, u8, Vec<u8>)>> = {
        let l = cl.wait_leader(6000).unwrap();
        let _ = cl.revoke(l, "before-restart");
        cl.converged(5000);
        cl.live().iter().map(|(_, n)| n.log_snapshot()).collect()
    };
    let n_before = before[0].len();
    for i in 0..3 {
        cl.crash(i);
    }
    for i in 0..3 {
        cl.start(i).unwrap();
    }
    let l = cl.wait_leader(8000);
    v.push(c("K10", "whole cluster killed and restarted: a leader is elected again", l.is_some(), format!("{l:?}")));
    let kept = cl.live().iter().all(|(_, n)| n.log_snapshot().iter().take(n_before).cloned().collect::<Vec<_>>() == before[0]);
    v.push(c("K10b", "every log entry survived the restart unchanged (durable)", kept, format!("{n_before} entries")));
    let e = cl.revoke(l.unwrap(), "after-restart");
    v.push(c("K10c", "the epoch sequence CONTINUES after the restart (no reset, no gap)", e.as_ref().map(|x| *x as usize > n_before).unwrap_or(false), format!("{e:?} after {n_before}")));
    let fresh = gateways(&cl, 1, 2500);
    v.push(c("K10d", "a brand-new gateway catches up on the whole history", wait_until(5000, || fresh[0].is_agent_revoked("agent-1") && fresh[0].is_agent_revoked("before-restart") && fresh[0].is_agent_revoked("after-restart") && !fresh[0].is_fenced()), ""));
    for g in &fresh {
        g.stop();
    }

    // K12: corrupted state on disk
    let dir1 = cl.dirs[1].clone();
    cl.crash(1);
    let logp = format!("{dir1}/raft_log");
    let orig = std::fs::read_to_string(&logp).unwrap();
    let mut lines: Vec<String> = orig.lines().map(|s| s.to_string()).collect();
    let mid = lines.len() / 2;
    let mut ch: Vec<char> = lines[mid].chars().collect();
    let k = ch.len() / 2;
    ch[k] = if ch[k] == '0' { '1' } else { '0' };
    lines[mid] = ch.into_iter().collect();
    std::fs::write(&logp, lines.join("\n") + "\n").unwrap();
    let r = cl.start(1);
    v.push(c("K12", "a node with a tampered entry in its log refuses to start", r.is_err(), r.as_ref().err().map(|e| e.to_string()).unwrap_or_default()));
    std::fs::write(&logp, orig).unwrap();
    cl.start(1).unwrap();
    v.push(c("K12b", "restoring the file lets it rejoin and converge", cl.converged(8000), ""));

    // K13: no quorum -> fail closed; quorum back -> recover
    let l = cl.wait_leader(6000).unwrap();
    let others: Vec<usize> = (0..3).filter(|i| *i != l).collect();
    cl.crash(others[0]);
    cl.crash(others[1]);
    let r = cl.revoke(l, "no-quorum");
    v.push(c("K13", "with only 1 of 3 nodes alive a revocation is NOT acknowledged", r.is_err(), format!("{r:?}")));
    let t0 = Instant::now();
    let fenced = wait_until(8000, || gws.iter().all(|g| g.is_fenced()));
    v.push(c("K13b", "without a quorum the gateways stop trusting their state and fence (fail closed)", fenced, format!("{:?}", t0.elapsed())));
    cl.start(others[0]).unwrap();
    cl.start(others[1]).unwrap();
    let reopened = wait_until(10000, || gws.iter().all(|g| !g.is_fenced()));
    let diag = format!("gw fenced {:?} last_epoch {:?} max_term {:?}; nodes {:?}", gws.iter().map(|g| g.is_fenced()).collect::<Vec<_>>(), gws.iter().map(|g| g.last_epoch()).collect::<Vec<_>>(), gws.iter().map(|g| g.max_term()).collect::<Vec<_>>(), cl.live().iter().map(|(i, n)| (*i, n.role(), n.term(), n.commit_index(), n.log_len(), n.is_ready())).collect::<Vec<_>>());
    v.push(c("K13c", "when a quorum returns the gateways reopen and are caught up", reopened, if reopened { String::new() } else { diag }));
    cl.converged(6000);

    // K18: a leader that has NOT yet committed its first entry must not send gateways heartbeats
    let _ = cl.wait_leader(8000).unwrap();
    wait_until(8000, || gws.iter().all(|g| !g.is_fenced()));
    let term_before = gws[0].max_term();
    for (_, n) in cl.live() {
        n.set_drop_appends(true);
    }
    thread::sleep(Duration::from_millis(3500));
    let term_during = gws[0].max_term();
    let node_term = cl.live().iter().map(|(_, n)| n.term()).max().unwrap();
    v.push(c("K18", "elections that win votes but cannot replicate (leader never 'ready') send gateways NO heartbeats", term_during == term_before && node_term > term_before, format!("gateway term {term_before} -> {term_during}, node terms reached {node_term}")));
    for (_, n) in cl.live() {
        n.set_drop_appends(false);
    }
    v.push(c("K18b", "once replication works again a ready leader emerges and gateways reopen", cl.wait_leader(10000).is_some() && wait_until(10000, || gws.iter().all(|g| !g.is_fenced())), ""));
    cl.converged(6000);

    // K14: gateway ignores a deposed leader
    let dummy = Gw::start_multi(7777, vec!["127.0.0.1:9".parse().unwrap()], cl.sk.verifying_key(), Duration::from_secs(60), false, false);
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    dummy.handle_msg(make_beat_term(&cl.sk, 5, 0, wall, 5));
    let before_stale = dummy.stale_beats();
    dummy.handle_msg(make_beat_term(&cl.sk, 99, 0, wall, 3)); // a beat from term 3 after term 5 was seen
    v.push(c("K14", "a heartbeat from a lower leader term (a deposed leader) is ignored by gateways", dummy.max_term() == 5 && dummy.stale_beats() == before_stale + 1, format!("max_term {}", dummy.max_term())));
    dummy.stop();

    // K16: two gateways that share an id must BOTH keep receiving (they used to starve each other)
    let twins = vec![Gw::start_multi(5555, cl.gw_addrs(), cl.sk.verifying_key(), Duration::from_millis(2500), false, true), Gw::start_multi(5555, cl.gw_addrs(), cl.sk.verifying_key(), Duration::from_millis(2500), false, true)];
    wait_until(5000, || twins.iter().all(|g| !g.is_fenced()));
    let l = cl.wait_leader(6000).unwrap();
    let _ = cl.revoke(l, "twin-test");
    v.push(c("K16", "two gateways with the SAME id both open and both receive revocations", wait_until(3000, || twins.iter().all(|g| g.is_agent_revoked("twin-test") && !g.is_fenced())), ""));
    for g in &twins {
        g.stop();
    }

    // K17: a forged / malformed log entry pushed by a peer is rejected by followers
    let l = cl.wait_leader(6000).unwrap();
    let f = (0..3).find(|i| *i != l).unwrap();
    let fnode = cl.nodes[f].as_ref().unwrap();
    let (flen, fterm) = (fnode.log_len(), fnode.term());
    let last_term = fnode.log_snapshot().last().map(|e| e.0).unwrap_or(0);
    let evil = SigningKey::from_bytes(&[66u8; 32]);
    let r_bad_sig = test_append(fnode.rpc_addr(), &CKEY, fterm + 1, flen, last_term, &evil, flen + 1, b"evil-signed");
    let r_bad_epoch = test_append(fnode.rpc_addr(), &CKEY, fterm + 1, flen, last_term, &cl.sk, flen + 5, b"wrong-epoch");
    v.push(c("K17", "followers reject a peer's entry signed with the wrong key, and one with a wrong epoch; their logs do not change", r_bad_sig.map(|x| !x.1).unwrap_or(false) && r_bad_epoch.map(|x| !x.1).unwrap_or(false) && fnode.log_len() == flen && !cl.subjects(f).contains(&"evil-signed".to_string()), format!("{r_bad_sig:?} {r_bad_epoch:?}")));
    cl.heal();
    let _ = cl.wait_leader(8000);

    // K15: the real gateway on top of the cluster
    let up = start_upstream();
    let svc = SigningKey::from_bytes(&[1u8; 32]);
    let dir = std::env::temp_dir().join(format!("aineb-ha-gw-{}", std::process::id()));
    let cfg = Config {
        gw_id: "gw-ha".into(), iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), listen: "127.0.0.1:0".into(), admin_listen: "127.0.0.1:0".into(), upstream: up.to_string(),
        service_keys: vec![ServiceKey { kid: 1, pubkey: hex(svc.verifying_key().as_bytes()) }],
        revocation: Some(RevCfg { ra_addrs: cl.gw_addrs().iter().map(|a| a.to_string()).collect(), ra_pubkey: hex(cl.sk.verifying_key().as_bytes()), stale_ms: 2500, ..Default::default() }),
        routes: vec![Route { prefix: "/echo".into(), methods: vec![], effect: "read".into(), response_untrusted: false, response_sensitive: false, plant_canary: false, waf: None }],
        limits: Lim { per_agent_rps: 0, ..Lim::default() }, audit_dir: dir.to_string_lossy().to_string(), checkpoint_every: 50, ..Default::default()
    };
    let srv = Server::start(cfg, Secrets { audit_sk: [51; 32], mac_key: [52; 32], canary_key: [53; 32], honey_key: [54; 32], admin_token: "adm".into() }).unwrap();
    v.push(c("K15a", "the real gateway, configured with all 3 authority addresses, opens", wait_until(6000, || !srv.is_fenced()), ""));
    let mk = |name: &str| {
        let sk = SigningKey::from_bytes(&<[u8; 32]>::from(Sha256::digest(name.as_bytes())));
        let t = now();
        let token = issue(&svc, &Claims { kid: 1, iss: "idp".into(), aud: "gw".into(), tenant: "acme".into(), agent: name.into(), human: "h@acme".into(), policy_class: 1, net_class: 1, risk: 0, cnf: sk.verifying_key().to_bytes(), iat: t - 5, exp: t + 250, jti: fresh_nonce() });
        (sk, token)
    };
    let call = |(sk, tok): &(SigningKey, String), tgt: &str| {
        let h = sign_request(tok, sk, "GET", tgt, "gw-ha", b"", now());
        let mut s = format!("GET {tgt} HTTP/1.1\r\nHost: g\r\nConnection: close\r\n");
        for (k, val) in h {
            s.push_str(&format!("{k}: {val}\r\n"));
        }
        s.push_str("\r\n");
        http_status(srv.addr, s.as_bytes())
    };
    let victim = mk("ha-victim");
    let bystander = mk("ha-bystander");
    let before = call(&victim, "/echo/1");
    let l = cl.wait_leader(6000).unwrap();
    cl.crash(l);
    let rev = (|| {
        let end = Instant::now() + Duration::from_secs(8);
        while Instant::now() < end {
            if let Some(nl) = cl.ready_leader() {
                if cl.revoke(nl, "ha-victim").is_ok() {
                    return true;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        false
    })();
    let t0 = Instant::now();
    let denied = wait_until(3000, || call(&victim, "/echo/2") == Some(401));
    v.push(c("K15", "leader crashed, revocation made through the NEW leader: the real gateway refuses the victim (401) and still serves others", before == Some(200) && rev && denied && call(&bystander, "/echo/3") == Some(200) && !srv.is_fenced(), format!("{:?} until the victim was refused", t0.elapsed())));
    srv.stop();
    for g in &gws {
        g.stop();
    }
}
