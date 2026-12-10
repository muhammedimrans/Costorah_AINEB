//! aineb-netem: a TCP relay that adds one-way delay (and jitter) in both directions, for emulating links between
//! hosts where the kernel has no netem qdisc. Byte order is preserved; each chunk is delivered no earlier than
//! `delay` after it was read.
//!
//!   aineb-netem --listen 127.0.0.1:17102 --target 10.77.0.12:7100 --delay-ms 10 [--jitter-ms 2] [--control FILE]
//!
//! With --control, the file is re-read every 100 ms: "<delay_ms> <jitter_ms>" changes the delay for data read from
//! then on; "blackhole" stops forwarding (data is read and dropped; new connections are accepted and stall).
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

struct Link {
    delay_us: AtomicU64,
    jitter_us: AtomicU64,
    blackhole: AtomicBool,
    seed: AtomicU64,
}
impl Link {
    fn sample(&self) -> Duration {
        let j = self.jitter_us.load(SeqCst);
        let r = if j == 0 {
            0
        } else {
            let mut x = self.seed.load(SeqCst);
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.seed.store(x, SeqCst);
            x % (j + 1)
        };
        Duration::from_micros(self.delay_us.load(SeqCst) + r)
    }
}

fn pump(mut from: TcpStream, mut to: TcpStream, link: Arc<Link>) {
    let (tx, rx) = mpsc::channel::<(Instant, Vec<u8>)>();
    let mut to2 = to.try_clone().unwrap();
    let writer = thread::spawn(move || {
        while let Ok((at, b)) = rx.recv() {
            let now = Instant::now();
            if at > now {
                thread::sleep(at - now);
            }
            if b.is_empty() || to2.write_all(&b).is_err() {
                break;
            }
        }
        let _ = to2.shutdown(std::net::Shutdown::Write);
    });
    let mut last = Instant::now();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => {
                let at = (Instant::now() + link.sample()).max(last);
                let _ = tx.send((at, Vec::new()));
                break;
            }
            Ok(n) => {
                if link.blackhole.load(SeqCst) {
                    continue;
                }
                let at = (Instant::now() + link.sample()).max(last);
                last = at;
                if tx.send((at, buf[..n].to_vec())).is_err() {
                    break;
                }
            }
        }
    }
    let _ = writer.join();
    let _ = to.flush();
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut f: HashMap<String, String> = HashMap::new();
    for p in a.chunks(2) {
        if p.len() == 2 {
            f.insert(p[0].trim_start_matches("--").to_string(), p[1].clone());
        }
    }
    let need = |k: &str| f.get(k).cloned().unwrap_or_else(|| {
        eprintln!("aineb-netem: missing --{k}");
        std::process::exit(2)
    });
    let ms = |k: &str| f.get(k).map(|v| v.parse::<f64>().expect(k)).unwrap_or(0.0);
    let link = Arc::new(Link { delay_us: AtomicU64::new((ms("delay-ms") * 1000.0) as u64), jitter_us: AtomicU64::new((ms("jitter-ms") * 1000.0) as u64), blackhole: AtomicBool::new(false), seed: AtomicU64::new(0x9e3779b97f4a7c15) });
    if let Some(c) = f.get("control").cloned() {
        let l = link.clone();
        thread::spawn(move || loop {
            if let Ok(s) = std::fs::read_to_string(&c) {
                let s = s.trim();
                if s == "blackhole" {
                    l.blackhole.store(true, SeqCst);
                } else {
                    l.blackhole.store(false, SeqCst);
                    let v: Vec<f64> = s.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                    if let Some(d) = v.first() {
                        l.delay_us.store((d * 1000.0) as u64, SeqCst);
                    }
                    if let Some(j) = v.get(1) {
                        l.jitter_us.store((j * 1000.0) as u64, SeqCst);
                    }
                }
            }
            thread::sleep(Duration::from_millis(100));
        });
    }
    let target = need("target");
    let l = TcpListener::bind(need("listen")).unwrap_or_else(|e| {
        eprintln!("aineb-netem: {e}");
        std::process::exit(1)
    });
    for c in l.incoming().flatten() {
        let (link, target) = (link.clone(), target.clone());
        thread::spawn(move || {
            let _ = c.set_nodelay(true);
            let Ok(up) = TcpStream::connect_timeout(&target.parse().unwrap(), Duration::from_secs(3)) else { return };
            let _ = up.set_nodelay(true);
            let (c2, up2) = (c.try_clone().unwrap(), up.try_clone().unwrap());
            let l2 = link.clone();
            let t = thread::spawn(move || pump(c2, up2, l2));
            pump(up, c, link);
            let _ = t.join();
        });
    }
}
