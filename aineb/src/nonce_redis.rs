//! Shared nonce store on Redis, so every gateway replica of one group sees the same "already used" set.
//! Atomicity comes from `SET key 1 NX EX ttl`. Hand-written minimal RESP client (no extra crates).
//!
//! Safety rules (each is tested):
//!  * any Redis error => StoreError => the gateway answers 503 (fail closed), never "allow".
//!  * If Redis RESTARTS it forgets every nonce, so a request captured a moment earlier could be replayed.
//!    We read Redis's `run_id` on every new connection; if it changed, ALL requests are refused for
//!    `blackout_secs` (default 2*skew+1 = 11 s), which is longer than any proof-of-possession can still be valid.
//!  * the password (if any) is sent with AUTH on every new connection.

use crate::canary::hex;
use crate::{NonceStore, StoreError};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Mutex;
use std::time::Duration;

pub struct RedisStore {
    addr: SocketAddr,
    password: Option<String>,
    prefix: String,
    timeout: Duration,
    blackout_secs: u64,
    pool: Mutex<Vec<TcpStream>>,
    run_id: Mutex<Option<String>>,
    blackout_until: AtomicU64, // unix seconds
    pub restarts_detected: AtomicU64,
}

enum Reply {
    Simple(String),
    Nil,
    Bulk(Vec<u8>),
    Int(i64),
    Err(String),
}

fn read_line(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        s.read_exact(&mut b)?;
        if b[0] == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(line);
        }
        line.push(b[0]);
        if line.len() > 4096 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
    }
}
fn read_reply(s: &mut TcpStream) -> io::Result<Reply> {
    let l = read_line(s)?;
    let (t, rest) = (l.first().copied().unwrap_or(b'?'), String::from_utf8_lossy(&l[1.min(l.len())..]).to_string());
    Ok(match t {
        b'+' => Reply::Simple(rest),
        b'-' => Reply::Err(rest),
        b':' => Reply::Int(rest.parse().unwrap_or(0)),
        b'$' => {
            let n: i64 = rest.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad bulk length"))?;
            if n < 0 {
                Reply::Nil
            } else {
                if n > 65536 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "bulk too large"));
                }
                let mut v = vec![0u8; n as usize + 2];
                s.read_exact(&mut v)?;
                v.truncate(n as usize);
                Reply::Bulk(v)
            }
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected reply")),
    })
}
fn send_cmd(s: &mut TcpStream, args: &[&[u8]]) -> io::Result<Reply> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a);
        out.extend_from_slice(b"\r\n");
    }
    s.write_all(&out)?;
    read_reply(s)
}
fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

impl RedisStore {
    pub fn new(addr: &str, password: Option<String>, prefix: &str, blackout_secs: u64, timeout_ms: u64) -> Result<RedisStore, String> {
        let addr: SocketAddr = addr.parse().map_err(|e| format!("redis addr: {e}"))?;
        let st = RedisStore {
            addr, password, prefix: prefix.into(), timeout: Duration::from_millis(timeout_ms), blackout_secs,
            pool: Mutex::new(Vec::new()), run_id: Mutex::new(None), blackout_until: AtomicU64::new(0), restarts_detected: AtomicU64::new(0),
        };
        // connect once at startup so a wrong address/password is reported immediately
        let c = st.connect().map_err(|e| format!("cannot reach redis at {addr}: {e}"))?;
        st.pool.lock().unwrap().push(c);
        Ok(st)
    }

    fn connect(&self) -> io::Result<TcpStream> {
        let mut s = TcpStream::connect_timeout(&self.addr, self.timeout)?;
        s.set_read_timeout(Some(self.timeout))?;
        s.set_write_timeout(Some(self.timeout))?;
        s.set_nodelay(true)?;
        if let Some(pw) = &self.password {
            match send_cmd(&mut s, &[b"AUTH", pw.as_bytes()])? {
                Reply::Simple(_) => {}
                _ => return Err(io::Error::new(io::ErrorKind::PermissionDenied, "redis AUTH failed")),
            }
        }
        // identity of this Redis process: a change means it restarted and lost every nonce
        let info = match send_cmd(&mut s, &[b"INFO", b"server"])? {
            Reply::Bulk(info) => info,
            Reply::Err(e) => return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("redis refused INFO: {e}"))),
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected INFO reply")),
        };
        {
            let text = String::from_utf8_lossy(&info);
            let id = text.lines().find_map(|l| l.strip_prefix("run_id:")).map(|v| v.trim().to_string());
            if let Some(id) = id {
                let mut cur = self.run_id.lock().unwrap();
                if let Some(old) = cur.as_ref() {
                    if *old != id {
                        self.blackout_until.store(unix_now() + self.blackout_secs, SeqCst);
                        self.restarts_detected.fetch_add(1, SeqCst);
                    }
                }
                *cur = Some(id);
            }
        }
        Ok(s)
    }

    fn try_set(&self, s: &mut TcpStream, key: &str, ttl: u64) -> io::Result<bool> {
        match send_cmd(s, &[b"SET", key.as_bytes(), b"1", b"NX", b"EX", ttl.to_string().as_bytes()])? {
            Reply::Simple(_) => Ok(true),
            Reply::Nil => Ok(false),
            Reply::Err(e) => Err(io::Error::new(io::ErrorKind::Other, e)),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected SET reply")),
        }
    }
}

impl NonceStore for RedisStore {
    fn insert_if_absent(&self, key: [u8; 48], now: u64, ttl_secs: u64) -> Result<bool, StoreError> {
        if now < self.blackout_until.load(SeqCst) {
            return Err(StoreError);
        }
        let k = format!("{}{}", self.prefix, hex(&key));
        let pooled = self.pool.lock().unwrap().pop();
        let reused = pooled.is_some();
        let mut conn = match pooled {
            Some(c) => c,
            None => self.connect().map_err(|_| StoreError)?,
        };
        let mut res = self.try_set(&mut conn, &k, ttl_secs);
        if res.is_err() && reused {
            // the pooled connection may simply be stale (Redis restarted / idle timeout): retry once on a FRESH
            // connection, which also re-checks the run_id
            conn = self.connect().map_err(|_| StoreError)?;
            res = self.try_set(&mut conn, &k, ttl_secs);
        }
        if now < self.blackout_until.load(SeqCst) || unix_now() < self.blackout_until.load(SeqCst) {
            return Err(StoreError); // a restart was detected while serving this very request
        }
        match res {
            Ok(fresh) => {
                let mut p = self.pool.lock().unwrap();
                if p.len() < 32 {
                    p.push(conn);
                }
                Ok(fresh)
            }
            Err(_) => Err(StoreError),
        }
    }
}
