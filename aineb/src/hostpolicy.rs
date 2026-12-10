//! Host enforcement policy for agent workloads (phase 14, feature 9): generates a Cilium Tetragon TracingPolicy.
//!
//! Landlock (aineb-run) confines an agent the launcher started. Tetragon confines whatever runs in a pod or cgroup,
//! whoever started it, in the kernel:
//!   * `security_file_permission` + Override(-EPERM): writes outside the allowed prefixes, reads of secret paths
//!   * `security_bprm_check` + Override(-EPERM): executing listed binaries (shells, network tools, package managers)
//! Override returns the error synchronously, so the operation never happens. Sigkill is asynchronous (the call may
//! complete first), so it is only ever added NEXT TO Override, to stop a process that keeps trying.
//! Needs a kernel with CONFIG_BPF_KPROBE_OVERRIDE (and the hooks must be error-injectable, which security_* are).
//! Running the policy needs Tetragon on the node: that part is the lab step.

use serde_json::{json, Value};

pub struct HostPolicy {
    pub name: String,
    /// Kubernetes pod labels that select the agent pods
    pub pod_labels: Vec<(String, String)>,
    pub write_allowed: Vec<String>,
    pub read_denied: Vec<String>,
    pub exec_denied: Vec<String>,
    pub kill: bool,
}

pub const DEFAULT_READ_DENIED: &[&str] = &["/etc/shadow", "/etc/gshadow", "/root/", "/home/", "/var/run/secrets/kubernetes.io/", "/run/secrets/", "/proc/kcore", "/etc/ssh/"];
pub const DEFAULT_EXEC_DENIED: &[&str] = &["/bin/sh", "/bin/bash", "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/curl", "/usr/bin/wget", "/usr/bin/nc", "/usr/bin/ncat", "/usr/bin/socat", "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/pip", "/usr/bin/pip3", "/usr/bin/npm"];

const MAY_WRITE: &str = "2";
const MAY_READ: &str = "4";

fn actions(kill: bool) -> Value {
    let mut a = vec![json!({"action": "Override", "argError": -1})];
    if kill {
        a.push(json!({"action": "Sigkill"}));
    }
    Value::Array(a)
}

pub fn tetragon(p: &HostPolicy) -> Result<Value, String> {
    if p.write_allowed.is_empty() {
        return Err("at least one write-allowed prefix is required (otherwise the agent cannot write anything)".into());
    }
    for x in p.write_allowed.iter().chain(&p.read_denied).chain(&p.exec_denied) {
        if !x.starts_with('/') {
            return Err(format!("{x}: paths must be absolute"));
        }
    }
    let labels: serde_json::Map<String, Value> = p.pod_labels.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect();
    let mut kprobes = vec![json!({
        "call": "security_file_permission",
        "syscall": false,
        "args": [{"index": 0, "type": "file"}, {"index": 1, "type": "int"}],
        "selectors": [
            {   // writes anywhere outside the allowed prefixes
                "matchArgs": [
                    {"index": 0, "operator": "NotPrefix", "values": p.write_allowed},
                    {"index": 1, "operator": "Mask", "values": [MAY_WRITE]}
                ],
                "matchActions": actions(p.kill)
            },
            {   // reads of secret locations
                "matchArgs": [
                    {"index": 0, "operator": "Prefix", "values": p.read_denied},
                    {"index": 1, "operator": "Mask", "values": [MAY_READ]}
                ],
                "matchActions": actions(p.kill)
            }
        ]
    })];
    if !p.exec_denied.is_empty() {
        kprobes.push(json!({
            "call": "security_bprm_check",
            "syscall": false,
            "args": [{"index": 0, "type": "linux_binprm"}],
            "selectors": [{
                "matchArgs": [{"index": 0, "operator": "Equal", "values": p.exec_denied}],
                "matchActions": actions(p.kill)
            }]
        }));
    }
    Ok(json!({
        "apiVersion": "cilium.io/v1alpha1",
        "kind": "TracingPolicy",
        "metadata": {"name": p.name, "annotations": {"aineb.io/generated-by": "aineb-tool tetragon-policy", "aineb.io/requires": "CONFIG_BPF_KPROBE_OVERRIDE"}},
        "spec": {"podSelector": {"matchLabels": labels}, "kprobes": kprobes}
    }))
}

/// Structural checks a CI job can run without a cluster: every enforcement selector uses Override (never Sigkill
/// alone), every path is absolute, and the hooks are the error-injectable security_* functions.
pub fn lint(v: &Value) -> Vec<String> {
    let mut e = Vec::new();
    if v["kind"] != "TracingPolicy" {
        e.push("kind must be TracingPolicy".into());
    }
    for k in v["spec"]["kprobes"].as_array().cloned().unwrap_or_default() {
        let call = k["call"].as_str().unwrap_or("");
        if !call.starts_with("security_") {
            e.push(format!("{call}: Override only works on error-injectable functions; use a security_* hook"));
        }
        for sel in k["selectors"].as_array().cloned().unwrap_or_default() {
            let acts: Vec<String> = sel["matchActions"].as_array().cloned().unwrap_or_default().iter().filter_map(|a| a["action"].as_str().map(String::from)).collect();
            if acts.iter().any(|a| a == "Sigkill") && !acts.iter().any(|a| a == "Override") {
                e.push(format!("{call}: Sigkill without Override (asynchronous: the operation can still complete)"));
            }
            if !acts.iter().any(|a| a == "Override") {
                e.push(format!("{call}: selector does not enforce (no Override)"));
            }
            for m in sel["matchArgs"].as_array().cloned().unwrap_or_default() {
                if m["index"] == 0 {
                    for p in m["values"].as_array().cloned().unwrap_or_default() {
                        if !p.as_str().map(|s| s.starts_with('/')).unwrap_or(false) {
                            e.push(format!("{call}: non-absolute path {p}"));
                        }
                    }
                }
            }
        }
    }
    e
}
