//! Measures how fast a revocation reaches gateways and cuts ESTABLISHED connections,
//! over real TCP sockets on loopback. Runs serially (one lock) so tests do not distort each other.
//! Everything is in one process on one machine: it measures the mechanism, not a real network.

use aineb_token::revocation::*;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static LOCK: Mutex<()> = Mutex::new(());
static RESULTS: Mutex<Vec<Value>> = Mutex::new(Vec::new());

fn jti(n: u64) -> [u8; 16] {
    let mut o = [0u8; 16];
    o[8..].copy_from_slice(&n.to_be_bytes());
    o
}
fn wait_until(ms: u64, f: impl Fn() -> bool) -> bool {
    let end = now_ns() + ms * 1_000_000;
    while now_ns() < end {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(2));
    }
    f()
}
/// true if the server echoes a byte (connection alive)
fn is_open(s: &mut TcpStream) -> bool {
    let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
    if s.write_all(&[7]).is_err() {
        return false;
    }
    let mut b = [0u8; 1];
    matches!(s.read(&mut b), Ok(1))
}
/// true if the peer closed/reset within `ms` (an idle open connection just times out)
fn closed_within(s: &mut TcpStream, ms: u64) -> bool {
    let _ = s.set_read_timeout(Some(Duration::from_millis(ms)));
    let mut b = [0u8; 1];
    match s.read(&mut b) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
    }
}
fn pct(v: &mut Vec<f64>) -> Value {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    let q = |p: f64| v[((n as f64 - 1.0) * p).round() as usize];
    json!({"n": n, "p50_ms": q(0.5), "p95_ms": q(0.95), "p99_ms": q(0.99), "max_ms": v[n - 1]})
}
fn record(name: &str, v: Value) {
    let mut r = RESULTS.lock().unwrap();
    r.push(json!({"test": name, "data": v}));
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let doc = json!({
        "suite": "Revocation propagation and kill of established connections",
        "environment": {
            "kernel": kernel.trim(), "cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
            "transport": "TCP over loopback, all gateways + RA + clients in ONE process on ONE machine",
            "note": "single-host measurement of the userspace mechanism; no real network latency, no multi-host clock skew"
        },
        "results": *r
    });
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("phase7_revocation_results.json"), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
}
fn cleanup(ra: &std::sync::Arc<Ra>, gws: &[Gw]) {
    ra.stop();
    for g in gws {
        g.stop();
    }
}
fn sk() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

#[test]
fn propagation_and_kill_latency() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    const N: u32 = 8; // gateways
    let m: usize = std::env::var("AINEB_M").ok().and_then(|v| v.parse().ok()).unwrap_or(25); // victim connections per gateway per trial
    let trials: usize = std::env::var("AINEB_TRIALS").ok().and_then(|v| v.parse().ok()).unwrap_or(30);
    let ra = Ra::start(sk(), Duration::from_millis(50));
    let gws: Vec<Gw> = (0..N).map(|i| Gw::start(i, ra.addr, ra.vk(), Duration::from_millis(3000))).collect();
    assert!(wait_until(2000, || ra.gw_count() == N as usize), "gateways did not connect");

    let mut bystanders = vec![];
    for g in &gws {
        for k in 0..m {
            bystanders.push(connect_client(g.addr, &format!("bystander-{}-{}", g.id, k), "h-by", jti(g.id as u64 * 1000 + k as u64)).unwrap());
        }
    }
    let (mut apply, mut kill_done, mut closed) = (vec![], vec![], vec![]);
    let (mut victims_total, mut victims_closed_ok) = (0usize, 0usize);
    for t in 0..trials {
        let agent = format!("victim-{t}");
        let mut readers = vec![];
        for g in &gws {
            for k in 0..m {
                let mut s = connect_client(g.addr, &agent, &format!("h-v{t}"), jti(1_000_000 + (t * 1000 + k) as u64 + ((g.id as u64) << 24))).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                readers.push(thread::spawn(move || {
                    let mut b = [0u8; 1];
                    let r = s.read(&mut b);
                    let ok = match r {
                        Ok(0) => true,
                        Ok(_) => false,
                        Err(e) => !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
                    };
                    (now_ns(), ok)
                }));
            }
        }
        victims_total += readers.len();
        let t0 = now_ns();
        let epoch = ra.revoke(K_AGENT, agent.as_bytes());
        for h in readers {
            let (c, ok) = h.join().unwrap();
            if ok {
                victims_closed_ok += 1;
            }
            closed.push(c.saturating_sub(t0) as f64 / 1e6);
        }
        for g in &gws {
            assert!(wait_until(1000, || g.applied_for(epoch).is_some()));
            let (a, k) = g.applied_for(epoch).unwrap();
            apply.push(a.saturating_sub(t0) as f64 / 1e6);
            kill_done.push(k.saturating_sub(t0) as f64 / 1e6);
        }
    }
    let mut alive = 0;
    for s in bystanders.iter_mut() {
        if is_open(s) {
            alive += 1;
        }
    }
    let closed_stats = pct(&mut closed.clone());
    let max_closed = closed.iter().cloned().fold(0.0, f64::max);
    record("propagation_and_kill_latency", json!({
        "design": {"gateways": N, "victim_conns_per_gateway": m, "trials": trials, "beat_interval_ms": 50, "stale_limit_ms": 3000},
        "victim_connections": victims_total, "victims_closed_by_reset_or_eof": victims_closed_ok,
        "bystander_connections": bystanders.len(), "bystanders_still_working": alive,
        "ms_from_revoke_to_gateway_applied": pct(&mut apply),
        "ms_from_revoke_to_all_kills_done_at_gateway": pct(&mut kill_done),
        "ms_from_revoke_to_client_saw_connection_closed": closed_stats,
        "classification": "DEMONSTRATED (loopback, single host)"
    }));
    cleanup(&ra, &gws);
    assert_eq!(victims_closed_ok, victims_total, "some victim connections were not closed");
    assert_eq!(alive, bystanders.len(), "collateral damage: bystander connections died");
    assert!(max_closed < 1000.0, "slowest close took {max_closed} ms (bound chosen by me: 1000 ms)");
}

#[test]
fn selectivity_and_reconnect() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ra = Ra::start(sk(), Duration::from_millis(50));
    let gws: Vec<Gw> = (0..2).map(|i| Gw::start(i, ra.addr, ra.vk(), Duration::from_secs(5))).collect();
    assert!(wait_until(2000, || ra.gw_count() == 2));
    let mut checks: Vec<Value> = vec![];
    let mut ok_all = true;
    let mut chk = |label: &str, ok: bool| {
        ok_all &= ok;
        checks.push(json!({"check": label, "ok": ok}));
    };
    let mut c: Vec<Vec<TcpStream>> = vec![];
    for g in &gws {
        c.push(vec![
            connect_client(g.addr, "agent-a", "human-h", jti(1)).unwrap(),
            connect_client(g.addr, "agent-b", "human-h", jti(2)).unwrap(),
            connect_client(g.addr, "agent-c", "human-k", jti(3)).unwrap(),
        ]);
    }
    // 1) revoke ONE credential: only that connection dies, on every gateway
    ra.revoke(K_CRED, &jti(1));
    for (i, g) in gws.iter().enumerate() {
        chk(&format!("gw{i}: revoked credential's connection closed"), closed_within(&mut c[i][0], 800));
        chk(&format!("gw{i}: other connections of same agent/human untouched"), is_open(&mut c[i][1]) && is_open(&mut c[i][2]));
        chk(&format!("gw{i}: reconnect with revoked credential denied"), connect_client(g.addr, "agent-a", "human-h", jti(1)).is_err());
        chk(&format!("gw{i}: same agent with a NEW credential still admitted"), connect_client(g.addr, "agent-a", "human-h", jti(9)).is_ok());
    }
    // 2) revoke a HUMAN: every connection carrying that delegation dies, other humans untouched
    ra.revoke(K_HUMAN, b"human-h");
    for (i, g) in gws.iter().enumerate() {
        chk(&format!("gw{i}: human revocation closes agent-b's connection"), closed_within(&mut c[i][1], 800));
        chk(&format!("gw{i}: other human's connection untouched"), is_open(&mut c[i][2]));
        chk(&format!("gw{i}: any new connection under the revoked human denied"), connect_client(g.addr, "agent-z", "human-h", jti(77)).is_err());
    }
    // 3) revoke an AGENT
    ra.revoke(K_AGENT, b"agent-c");
    for (i, g) in gws.iter().enumerate() {
        chk(&format!("gw{i}: agent revocation closes agent-c"), closed_within(&mut c[i][2], 800));
        chk(&format!("gw{i}: agent-c reconnect denied"), connect_client(g.addr, "agent-c", "human-k", jti(55)).is_err());
        chk(&format!("gw{i}: unrelated agent/human still admitted"), connect_client(g.addr, "agent-d", "human-m", jti(66)).is_ok());
    }
    record("selectivity_and_reconnect", json!({"all_ok": ok_all, "checks": checks}));
    cleanup(&ra, &gws);
    assert!(ok_all, "a selectivity/reconnect check failed");
}

#[test]
fn partition_fence_and_heal() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ra = Ra::start(sk(), Duration::from_millis(50));
    let gws: Vec<Gw> = (0..3).map(|i| Gw::start(i, ra.addr, ra.vk(), Duration::from_millis(300))).collect();
    assert!(wait_until(2000, || ra.gw_count() == 3));
    let mut v0 = connect_client(gws[0].addr, "victim", "h", jti(1)).unwrap();
    let mut b0 = connect_client(gws[0].addr, "bystander", "h2", jti(2)).unwrap();
    let mut v2 = connect_client(gws[2].addr, "victim", "h", jti(3)).unwrap();
    let mut b2 = connect_client(gws[2].addr, "bystander", "h2", jti(4)).unwrap();
    assert!(is_open(&mut v2) && is_open(&mut b2));

    ra.partitioned.lock().unwrap().insert(2); // gateway 2 stops hearing from the RA
    let t_part = now_ns();
    assert!(wait_until(3000, || gws[2].is_fenced()), "partitioned gateway never fenced itself");
    let fence_ms = (gws[2].fenced_at_ns() as i128 - t_part as i128) as f64 / 1e6;
    let victim_closed_at_fence = closed_within(&mut v2, 500);
    let bystander_closed_at_fence = closed_within(&mut b2, 500);
    let denied_while_fenced = connect_client(gws[2].addr, "bystander", "h2", jti(5)).is_err();

    // revocation issued while gateway 2 is cut off
    let t_rev = now_ns();
    let epoch = ra.revoke(K_AGENT, b"victim");
    let gw0_killed = closed_within(&mut v0, 800);
    let gw0_close_ms = (now_ns() - t_rev) as f64 / 1e6;
    let gw0_bystander_ok = is_open(&mut b0);
    let gw2_knows = gws[2].is_agent_revoked("victim");

    ra.partitioned.lock().unwrap().remove(&2);
    let t_heal = now_ns();
    let healed = wait_until(3000, || !gws[2].is_fenced() && gws[2].last_epoch() == epoch);
    let heal_ms = (now_ns() - t_heal) as f64 / 1e6;
    let victim_denied_after = connect_client(gws[2].addr, "victim", "h", jti(6)).is_err();
    let bystander_ok_after = connect_client(gws[2].addr, "bystander", "h2", jti(7)).is_ok();

    record("partition_fence_and_heal", json!({
        "stale_limit_ms": 300, "beat_interval_ms": 50,
        "ms_from_partition_start_to_fence": fence_ms,
        "all_connections_on_partitioned_gateway_closed_at_fence": victim_closed_at_fence && bystander_closed_at_fence,
        "new_connections_denied_while_fenced": denied_while_fenced,
        "healthy_gateway_killed_victim_during_partition": gw0_killed, "healthy_gateway_ms_to_close": gw0_close_ms,
        "healthy_gateway_bystander_untouched": gw0_bystander_ok,
        "partitioned_gateway_knew_revocation_during_partition": gw2_knows,
        "healed_and_caught_up": healed, "ms_from_heal_to_unfenced_and_caught_up": heal_ms,
        "after_heal_victim_denied": victim_denied_after, "after_heal_bystander_admitted": bystander_ok_after,
        "guarantee": "a revoked principal keeps access on a cut-off gateway for at most ~stale_limit after the partition begins",
        "classification": "DEMONSTRATED (loopback, single host)"
    }));
    cleanup(&ra, &gws);
    assert!(victim_closed_at_fence && bystander_closed_at_fence && denied_while_fenced);
    assert!(gw0_killed && gw0_bystander_ok && !gw2_knows);
    assert!(healed && victim_denied_after && bystander_ok_after);
    assert!(fence_ms < 1000.0, "fence took {fence_ms} ms");
}

#[test]
fn forged_replayed_and_gap() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ra = Ra::start(sk(), Duration::from_millis(50));
    let gw = Gw::start(0, ra.addr, ra.vk(), Duration::from_secs(5));
    assert!(wait_until(2000, || ra.gw_count() == 1));
    let atk = SigningKey::from_bytes(&[66u8; 32]);
    let mut victim = connect_client(gw.addr, "victim", "h", jti(1)).unwrap();
    let mut checks: Vec<Value> = vec![];
    let mut ok_all = true;
    let mut chk = |label: &str, ok: bool| {
        ok_all &= ok;
        checks.push(json!({"check": label, "ok": ok}));
    };
    chk("real heartbeats flowing before any injection (not fenced)", !gw.is_fenced());

    // forged entry (wrong key)
    gw.handle_msg(make_entry(&atk, 1, K_AGENT, b"victim"));
    chk("entry signed by attacker key rejected", gw.rejected() == 1 && !gw.is_agent_revoked("victim") && is_open(&mut victim));
    // tampered body under a valid signature
    if let Msg::Entry { mut body, sig } = make_entry(&sk(), 1, K_AGENT, b"nobody") {
        let n = body.len();
        body[n - 1] ^= 1;
        gw.handle_msg(Msg::Entry { body, sig });
    }
    chk("tampered entry body rejected", gw.rejected() == 2);
    // out-of-order: epoch 3 arrives first -> applied at once (revocations are monotone), epoch counter waits
    let e3 = make_entry(&sk(), 3, K_AGENT, b"victim");
    gw.handle_msg(e3.clone());
    chk("out-of-order revocation applied immediately and kills the connection", gw.is_agent_revoked("victim") && closed_within(&mut victim, 500));
    chk("contiguous epoch not advanced past the gap", gw.last_epoch() == 0);
    gw.handle_msg(make_entry(&sk(), 1, K_AGENT, b"x1"));
    gw.handle_msg(make_entry(&sk(), 2, K_AGENT, b"x2"));
    chk("after gap is filled, epoch counter reaches 3", gw.last_epoch() == 3);
    // replay of an already-applied entry
    gw.handle_msg(e3);
    chk("replayed entry counted as duplicate, no effect", gw.duplicates() == 1);
    // heartbeats: forged, replayed, and delayed
    gw.handle_msg(make_beat(&atk, 5_000_000, 0, 0));
    chk("beat signed by attacker rejected", gw.rejected() == 3);
    gw.handle_msg(make_beat(&sk(), 0, 0, SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64));
    let old_wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64 - 60_000;
    gw.handle_msg(make_beat(&sk(), 9_000_000, 0, old_wall));
    chk("replayed (old seq) and delayed (old wall clock) beats do not refresh liveness", gw.stale_beats() == 2);
    chk("authority behind what the gateway already applied (rollback / lost log): gateway fences itself", wait_until(1500, || gw.is_fenced()));
    record("forged_replayed_and_gap", json!({"all_ok": ok_all, "checks": checks}));
    cleanup(&ra, std::slice::from_ref(&gw));
    assert!(ok_all, "a forged/replayed/gap check failed");
}


#[test]
fn ra_restart_and_rollback() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = std::env::temp_dir().join(format!("aineb-ra-{}.log", std::process::id()));
    let path = path.to_string_lossy().to_string();
    let _ = std::fs::remove_file(&path);
    let mut checks: Vec<Value> = vec![];
    let mut ok_all = true;
    let mut chk = |label: &str, ok: bool| {
        ok_all &= ok;
        checks.push(json!({"check": label, "ok": ok}));
    };
    let ra1 = Ra::start_on("127.0.0.1:0", sk(), Duration::from_millis(50), Some(&path)).unwrap();
    ra1.try_revoke(K_AGENT, b"x").unwrap();
    ra1.try_revoke(K_AGENT, b"y").unwrap();
    ra1.stop();
    // restart on the same durable log
    let ra2 = Ra::start_on("127.0.0.1:0", sk(), Duration::from_millis(50), Some(&path)).unwrap();
    chk("restarted authority reloads its verified log (epoch 2)", ra2.epoch() == 2);
    let e3 = ra2.try_revoke(K_AGENT, b"z").unwrap();
    chk("epoch sequence CONTINUES after restart (3, not 1)", e3 == 3);
    let gw = Gw::start_with(1, ra2.addr, ra2.vk(), Duration::from_secs(3), false, true);
    chk("a fresh gateway starts fenced", gw.is_fenced());
    let caught = wait_until(3000, || !gw.is_fenced() && gw.last_epoch() == 3);
    chk("fresh gateway catches up to epoch 3 and only then opens", caught);
    chk("revocations from before AND after the restart are all enforced", gw.is_agent_revoked("x") && gw.is_agent_revoked("y") && gw.is_agent_revoked("z"));
    // a restarted gateway that already applied epoch 3 sees an authority that lost its log
    let _ = std::fs::OpenOptions::new().append(true).open(&path).and_then(|mut f| { use std::io::Write; writeln!(f, "deadbeef") });
    let bad = Ra::start_on("127.0.0.1:0", sk(), Duration::from_millis(50), Some(&path));
    chk("a corrupted log is refused at startup", bad.is_err());
    let _ = std::fs::remove_file(&path);
    let wrong = {
        let ra = Ra::start_on("127.0.0.1:0", sk(), Duration::from_millis(50), Some(&path)).unwrap();
        ra.try_revoke(K_AGENT, b"q").unwrap();
        Ra::start_on("127.0.0.1:0", SigningKey::from_bytes(&[10u8; 32]), Duration::from_millis(50), Some(&path))
    };
    chk("a log signed by a different key is refused at startup", wrong.is_err());
    // valid signatures but a broken sequence (an entry duplicated at the end) must also be refused
    let _ = std::fs::remove_file(&path);
    {
        let ra = Ra::start_on("127.0.0.1:0", sk(), Duration::from_millis(50), Some(&path)).unwrap();
        ra.try_revoke(K_AGENT, b"a").unwrap();
        ra.try_revoke(K_AGENT, b"b").unwrap();
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let first = text.lines().next().unwrap().to_string();
    let _ = std::fs::OpenOptions::new().append(true).open(&path).and_then(|mut f| { use std::io::Write; writeln!(f, "{first}") });
    chk("a log with a duplicated / out-of-order entry is refused at startup", Ra::start_on("127.0.0.1:0", sk(), Duration::from_millis(50), Some(&path)).is_err());
    // rollback: the authority claims to be at epoch 0 although the gateway has applied 3
    gw.handle_msg(make_beat(&sk(), u64::MAX / 2, 0, SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64));
    chk("authority behind the gateway (rollback / lost log): gateway fences", gw.is_fenced());
    thread::sleep(Duration::from_millis(400));
    chk("and stays fenced (does not quietly reopen)", gw.is_fenced());
    // a gateway that is BEHIND stays closed until it has applied everything
    let wall = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    let gw2 = Gw::start_with(2, "127.0.0.1:9".parse().unwrap(), ra2.vk(), Duration::from_secs(60), false, true);
    gw2.handle_msg(make_beat(&sk(), 10, 5, wall())); // the authority says epoch 5, this gateway has 0
    thread::sleep(Duration::from_millis(150));
    chk("a heartbeat showing the gateway is BEHIND does not reopen it", gw2.is_fenced());
    for e in 1..=5u64 {
        gw2.handle_msg(make_entry(&sk(), e, K_AGENT, format!("u{e}").as_bytes()));
    }
    gw2.handle_msg(make_beat(&sk(), 11, 5, wall()));
    chk("after applying epochs 1-5, an exactly-caught-up heartbeat reopens it", !gw2.is_fenced() && gw2.last_epoch() == 5);
    gw2.stop();
    let _ = std::fs::remove_file(&path);
    record("ra_restart_and_rollback", json!({"all_ok": ok_all, "checks": checks}));
    ra2.stop();
    gw.stop();
    assert!(ok_all, "a restart/rollback check failed");
}


#[test]
fn duplicate_gateway_ids() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ra = Ra::start(sk(), Duration::from_millis(50));
    let (g1, g2) = (Gw::start(7, ra.addr, ra.vk(), Duration::from_secs(3)), Gw::start(7, ra.addr, ra.vk(), Duration::from_secs(3)));
    assert!(wait_until(2000, || ra.gw_count() == 2), "both gateways should be connected");
    ra.revoke(K_AGENT, b"dup-id-agent");
    let both = wait_until(1500, || g1.is_agent_revoked("dup-id-agent") && g2.is_agent_revoked("dup-id-agent"));
    record("duplicate_gateway_ids", json!({"all_ok": both, "checks": [{"check": "two gateways sharing one id both receive revocations (neither starves the other)", "ok": both}]}));
    ra.stop();
    g1.stop();
    g2.stop();
    assert!(both, "a gateway starved because another one used the same id");
}
