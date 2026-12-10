//! aineb-run: start an AI agent so that the AINEB gateway is the ONLY thing it can reach. Needs no root.
//!
//!   aineb-run --gateway HOST:PORT [--port 8443] [--rw DIR,...] [--ro PATH,...] [--best-effort] [--report FILE] -- CMD ARGS...
//!
//! The agent sees the gateway at 127.0.0.1:<port> (also in $AINEB_GATEWAY). Inside, it runs in a new user + network
//! namespace with only loopback, under Landlock (filesystem, TCP connect to <port> only, scoped abstract sockets and
//! signals) and seccomp (see src/confine.rs). Outside, this launcher relays the forwarder's Unix socket to the gateway.
//! Exit status is the agent's.
use aineb_token::confine;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;

fn die(m: &str) -> ! {
    eprintln!("aineb-run: {m}");
    std::process::exit(125)
}

fn relay<A: Read + Write + Send + 'static, B: Read + Write + Send + 'static>(a: A, a2: A, b: B, b2: B, sa: impl Fn() + Send + 'static, sb: impl Fn() + Send + 'static) {
    let t = thread::spawn(move || {
        let (mut r, mut w) = (a, b2);
        let _ = std::io::copy(&mut r, &mut w);
        sb();
    });
    let (mut r, mut w) = (b, a2);
    let _ = std::io::copy(&mut r, &mut w);
    sa();
    let _ = t.join();
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let split = args.iter().position(|a| a == "--").unwrap_or_else(|| die("missing -- before the agent command"));
    let (opts, cmd) = (&args[..split], &args[split + 1..]);
    if cmd.is_empty() {
        die("no agent command");
    }
    let mut gateway = None;
    let (mut port, mut rw, mut ro, mut best, mut report) = (8443u16, Vec::new(), Vec::new(), false, None);
    let mut i = 0;
    while i < opts.len() {
        let v = || opts.get(i + 1).cloned().unwrap_or_else(|| die(&format!("{} needs a value", opts[i])));
        match opts[i].as_str() {
            "--gateway" => gateway = Some(v()),
            "--port" => port = v().parse().unwrap_or_else(|_| die("--port")),
            "--rw" => rw.extend(v().split(',').map(String::from)),
            "--ro" => ro.extend(v().split(',').map(String::from)),
            "--report" => report = Some(v()),
            "--best-effort" => {
                best = true;
                i += 1;
                continue;
            }
            o => die(&format!("unknown option {o}")),
        }
        i += 2;
    }
    let gateway = gateway.unwrap_or_else(|| die("--gateway HOST:PORT is required"));
    let dir = std::env::temp_dir().join(format!("aineb-run-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| die(&format!("{dir:?}: {e}")));
    let sock = dir.join("gw.sock");
    let ul = UnixListener::bind(&sock).unwrap_or_else(|e| die(&format!("bind {sock:?}: {e}")));

    // fork BEFORE starting any thread: the child must be single-threaded to enter a new user namespace
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        die("fork");
    }
    if pid > 0 {
        // ---- launcher (host namespace): relay forwarder connections to the gateway
        drop(ul.try_clone());
        let gw = gateway.clone();
        thread::spawn(move || {
            for c in ul.incoming().flatten() {
                let gw = gw.clone();
                thread::spawn(move || {
                    let Ok(t) = TcpStream::connect(&gw) else { return };
                    let (c2, t2) = (c.try_clone().unwrap(), t.try_clone().unwrap());
                    let (c3, t3) = (c.try_clone().unwrap(), t.try_clone().unwrap());
                    relay(c, c2, t, t2, move || { let _ = c3.shutdown(Shutdown::Write); }, move || { let _ = t3.shutdown(Shutdown::Write); });
                });
            }
        });
        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        let _ = std::fs::remove_dir_all(&dir);
        std::process::exit(if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 128 + libc::WTERMSIG(status) });
    }

    // ---- child: new namespaces, then forwarder + agent
    drop(ul);
    let mut lines = Vec::new();
    match confine::enter_netns() {
        Ok(m) => lines.push(m),
        Err(e) if best => lines.push(format!("netns: NOT available ({e}); best effort")),
        Err(e) => die(&format!("{e} (use --best-effort to run without a network namespace)")),
    }
    let tl = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| die(&format!("forwarder bind 127.0.0.1:{port}: {e}")));
    let mut all_ro: Vec<String> = confine::DEFAULT_RO.iter().map(|s| s.to_string()).collect();
    all_ro.extend(ro);
    // the agent binary itself must be readable/executable
    if let Ok(p) = which(&cmd[0]) {
        all_ro.push(p);
    }
    let pol = confine::Policy { ro: all_ro, rw, connect_port: port, best_effort: best };
    match confine::landlock(&pol) {
        Ok(m) => lines.push(m),
        Err(e) => die(&e),
    }
    // the forwarder is forked AFTER Landlock so it shares the agent's Landlock domain: Landlock's signal scoping would
    // otherwise block the parent-death signal that ends it when the agent exits
    let fpid = unsafe { libc::fork() };
    if fpid == 0 {
        // forwarder: dies with the agent (prctl is variadic: the signal must be passed as an unsigned long), and never
        // holds the caller's stdout/stderr open
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong);
            if libc::getppid() == 1 {
                libc::_exit(0); // the agent already died before the signal was armed
            }
            let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if devnull >= 0 {
                libc::dup2(devnull, 0);
                libc::dup2(devnull, 1);
                libc::dup2(devnull, 2);
            }
        }
        for c in tl.incoming().flatten() {
            let sock = sock.clone();
            thread::spawn(move || {
                let Ok(u) = UnixStream::connect(&sock) else { return };
                let (c2, u2) = (c.try_clone().unwrap(), u.try_clone().unwrap());
                let (c3, u3) = (c.try_clone().unwrap(), u.try_clone().unwrap());
                relay(c, c2, u, u2, move || { let _ = c3.shutdown(Shutdown::Write); }, move || { let _ = u3.shutdown(Shutdown::Write); });
            });
        }
        std::process::exit(0);
    }
    drop(tl);
    match confine::seccomp() {
        Ok(m) => lines.push(m),
        Err(e) => die(&format!("seccomp: {e}")),
    }
    if let Some(r) = report {
        // written before exec, from inside the sandbox: only possible if the report path is in an --rw directory
        let _ = std::fs::write(&r, lines.join("\n") + "\n");
    }
    std::env::set_var("AINEB_GATEWAY", format!("127.0.0.1:{port}"));
    let cargs: Vec<std::ffi::CString> = cmd.iter().map(|a| std::ffi::CString::new(a.as_str()).unwrap()).collect();
    let mut ptrs: Vec<*const libc::c_char> = cargs.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe { libc::execvp(ptrs[0], ptrs.as_ptr()) };
    die(&format!("exec {}: {}", cmd[0], std::io::Error::last_os_error()));
}

fn which(c: &str) -> Result<String, ()> {
    if c.contains('/') {
        return std::fs::canonicalize(c).map(|p| p.to_string_lossy().into_owned()).map_err(|_| ());
    }
    for d in std::env::var("PATH").unwrap_or_default().split(':') {
        let p = std::path::Path::new(d).join(c);
        if p.is_file() {
            return std::fs::canonicalize(p).map(|p| p.to_string_lossy().into_owned()).map_err(|_| ());
        }
    }
    Err(())
}
