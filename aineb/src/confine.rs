//! Unprivileged agent confinement (phase 14, feature 6), used by the `aineb-run` launcher.
//!
//! No root and no eBPF: everything here is available to an ordinary user on Linux 6.7+ (Landlock ABI 4+).
//!
//!  1. network namespace (inside a new user namespace): the agent's only interface is a loopback with nothing on it
//!     but a small forwarder to the AINEB gateway. Landlock network rules work by PORT, not address, so the namespace
//!     is what stops "connect to any host on port 443"; Landlock is the second wall (connect to the forwarder's port
//!     only, bind nothing).
//!  2. Landlock filesystem rules: read-only system paths, read-write only the work directories named on the command
//!     line; abstract Unix sockets and signals scoped to the sandbox (ABI 6).
//!  3. seccomp: no other socket families (AF_UNIX would reach host daemons through the filesystem, AF_NETLINK and
//!     AF_PACKET reach the network stack), no namespace changes, ptrace, bpf, io_uring, kernel modules, mounts,
//!     keyrings, or userfaultfd.
//!
//! Every layer is required by default: if the kernel cannot enforce one fully, the launcher refuses to start the
//! agent (fail closed) unless `--best-effort` is given.

use landlock::{path_beneath_rules, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope, ABI};
use seccompiler::{SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule, TargetArch};
use std::collections::BTreeMap;

pub struct Policy {
    pub ro: Vec<String>,
    pub rw: Vec<String>,
    /// the only TCP port the agent may connect to (the in-namespace forwarder)
    pub connect_port: u16,
    pub best_effort: bool,
}

pub const DEFAULT_RO: &[&str] = &["/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ssl", "/etc/ca-certificates", "/etc/alternatives", "/etc/localtime", "/etc/nsswitch.conf", "/etc/passwd", "/etc/group", "/dev/null", "/dev/urandom", "/dev/zero", "/proc/self"];

/// Landlock: returns a description of what is enforced.
pub fn landlock(p: &Policy) -> Result<String, String> {
    let abi = ABI::V6;
    let level = if p.best_effort { CompatLevel::BestEffort } else { CompatLevel::HardRequirement };
    let existing = |v: &[String]| -> Vec<String> { v.iter().filter(|x| std::path::Path::new(x).exists()).cloned().collect() };
    let ro = existing(&p.ro);
    let rw = existing(&p.rw);
    let st = Ruleset::default()
        .set_compatibility(level)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| e.to_string())?
        .handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)
        .map_err(|e| e.to_string())?
        .scope(Scope::AbstractUnixSocket | Scope::Signal)
        .map_err(|e| e.to_string())?
        .create()
        .map_err(|e| e.to_string())?
        .add_rules(path_beneath_rules(&ro, AccessFs::from_read(abi)))
        .map_err(|e| e.to_string())?
        .add_rules(path_beneath_rules(&rw, AccessFs::from_all(abi)))
        .map_err(|e| e.to_string())?
        .add_rule(NetPort::new(p.connect_port, AccessNet::ConnectTcp))
        .map_err(|e| e.to_string())?
        .restrict_self()
        .map_err(|e| e.to_string())?;
    match st.ruleset {
        RulesetStatus::FullyEnforced => Ok("landlock: fully enforced (ABI 6: fs, tcp, scopes)".into()),
        RulesetStatus::PartiallyEnforced if p.best_effort => Ok("landlock: PARTIALLY enforced (best effort)".into()),
        RulesetStatus::NotEnforced if p.best_effort => Ok("landlock: NOT enforced (best effort)".into()),
        s => Err(format!("landlock not fully enforced: {s:?}")),
    }
}

const DENIED: &[i64] = &[
    libc::SYS_ptrace, libc::SYS_process_vm_readv, libc::SYS_process_vm_writev, libc::SYS_mount, libc::SYS_umount2, libc::SYS_pivot_root, libc::SYS_chroot,
    libc::SYS_unshare, libc::SYS_setns, libc::SYS_bpf, libc::SYS_perf_event_open, libc::SYS_userfaultfd, libc::SYS_io_uring_setup, libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register, libc::SYS_keyctl, libc::SYS_add_key, libc::SYS_request_key, libc::SYS_kexec_load, libc::SYS_kexec_file_load, libc::SYS_init_module,
    libc::SYS_finit_module, libc::SYS_delete_module, libc::SYS_open_by_handle_at, libc::SYS_name_to_handle_at, libc::SYS_swapon, libc::SYS_swapoff, libc::SYS_reboot,
    libc::SYS_acct, libc::SYS_quotactl, libc::SYS_fsopen, libc::SYS_fsmount, libc::SYS_move_mount, libc::SYS_open_tree, libc::SYS_mount_setattr,
];

/// seccomp: EPERM for the syscalls above, for socket() outside AF_INET/AF_INET6, and for clone() asking for new user or
/// network namespaces; ENOSYS for clone3 (its flags live in memory seccomp cannot read, so libc falls back to clone).
pub fn seccomp() -> Result<String, String> {
    let e = |x: seccompiler::BackendError| x.to_string();
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for s in DENIED {
        rules.insert(*s, vec![]);
    }
    rules.insert(
        libc::SYS_socket,
        vec![SeccompRule::new(vec![
            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, libc::AF_INET as u64).map_err(e)?,
            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, libc::AF_INET6 as u64).map_err(e)?,
        ])
        .map_err(e)?],
    );
    let ns = [libc::CLONE_NEWUSER as u64, libc::CLONE_NEWNET as u64, libc::CLONE_NEWNS as u64, libc::CLONE_NEWPID as u64];
    rules.insert(libc::SYS_clone, ns.iter().map(|f| SeccompRule::new(vec![SeccompCondition::new(0, SeccompCmpArgLen::Qword, SeccompCmpOp::MaskedEq(*f), *f).unwrap()]).unwrap()).collect());
    let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(|e| e.to_string())?;
    let f1 = SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::Errno(libc::EPERM as u32), arch).map_err(|e| e.to_string())?;
    let f2 = SeccompFilter::new(BTreeMap::from([(libc::SYS_clone3, vec![])]), SeccompAction::Allow, SeccompAction::Errno(libc::ENOSYS as u32), arch).map_err(|e| e.to_string())?;
    for f in [f1, f2] {
        let prog: seccompiler::BpfProgram = f.try_into().map_err(|e: seccompiler::BackendError| e.to_string())?;
        seccompiler::apply_filter(&prog).map_err(|e| e.to_string())?;
    }
    Ok(format!("seccomp: {} syscalls denied, socket() limited to AF_INET/AF_INET6, namespace clone flags denied, clone3 -> ENOSYS", DENIED.len()))
}

fn write_file(p: &str, s: &str) -> Result<(), String> {
    std::fs::write(p, s).map_err(|e| format!("{p}: {e}"))
}

/// New user + network namespace for the calling (single-threaded) process, with loopback up.
pub fn enter_netns() -> Result<String, String> {
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
        return Err(format!("unshare(user+net): {}", std::io::Error::last_os_error()));
    }
    write_file("/proc/self/setgroups", "deny")?;
    write_file("/proc/self/uid_map", &format!("{uid} {uid} 1"))?;
    write_file("/proc/self/gid_map", &format!("{gid} {gid} 1"))?;
    // bring lo up
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return Err("socket for ioctl".into());
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        for (i, b) in b"lo\0".iter().enumerate() {
            ifr.ifr_name[i] = *b as libc::c_char;
        }
        if libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut ifr) != 0 {
            libc::close(fd);
            return Err(format!("SIOCGIFFLAGS: {}", std::io::Error::last_os_error()));
        }
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        if libc::ioctl(fd, libc::SIOCSIFFLAGS, &ifr) != 0 {
            libc::close(fd);
            return Err(format!("SIOCSIFFLAGS: {}", std::io::Error::last_os_error()));
        }
        libc::close(fd);
    }
    Ok(format!("netns: new user+network namespace (uid {uid} mapped to itself), only loopback"))
}

