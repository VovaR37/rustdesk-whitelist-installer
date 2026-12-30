//! RustDesk Panel: exact-ID registration and rendezvous admission policy.
//! This is not authentication of the calling peer or a substitute for client security.
use hbb_common::log;
use once_cell::sync::Lazy;
use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_FILE: u64 = 1_048_576;
const MAX_LOG: u64 = 2_097_152;
const REFRESH: Duration = Duration::from_secs(1);

struct Policy {
    checked: Option<Instant>,
    rules: HashMap<String, bool>,
    valid: bool,
}

static POLICY: Lazy<Mutex<Policy>> = Lazy::new(|| Mutex::new(Policy {
    checked: None,
    rules: HashMap::new(),
    valid: false,
}));

struct DeniedWindow {
    since: Instant,
    seen: HashSet<(String, &'static str)>,
}

static DENIED: Lazy<Mutex<DeniedWindow>> = Lazy::new(|| Mutex::new(DeniedWindow {
    since: Instant::now(),
    seen: HashSet::new(),
}));

fn policy_path() -> PathBuf {
    std::env::var_os("RD_PANEL_ACCESS_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/rustdesk-panel/access.json"))
}

fn log_path() -> PathBuf {
    std::env::var_os("RD_PANEL_DENIED_LOG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/log/rustdesk-panel-denied.log"))
}

fn read_rules() -> io::Result<HashMap<String, bool>> {
    let mut bytes = Vec::new();
    File::open(policy_path())?.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "access file too large"));
    }
    parse_rules(&bytes)
}

fn parse_rules(bytes: &[u8]) -> io::Result<HashMap<String, bool>> {
    serde_json::from_slice(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn allowed(rules: &HashMap<String, bool>, id: &str) -> bool {
    rules.get(id) == Some(&true)
}

/// Stop startup if policy cannot be read. An invalid runtime update fails closed.
pub(crate) fn initialize() -> io::Result<()> {
    let rules = read_rules()?;
    let mut policy = POLICY.lock().unwrap_or_else(|e| e.into_inner());
    log::info!("rustdesk-panel-allowlist-v1: {} explicit ID rules", rules.len());
    policy.rules = rules;
    policy.valid = true;
    policy.checked = Some(Instant::now());
    Ok(())
}

pub(crate) fn is_allowed(id: &str) -> bool {
    let mut policy = POLICY.lock().unwrap_or_else(|e| e.into_inner());
    if policy.checked.map_or(true, |t| t.elapsed() >= REFRESH) {
        policy.checked = Some(Instant::now());
        match read_rules() {
            Ok(rules) => {
                if !policy.valid { log::info!("Panel allowlist recovered"); }
                policy.rules = rules;
                policy.valid = true;
            }
            Err(error) => {
                if policy.valid { log::error!("Panel allowlist unavailable; denying IDs: {}", error); }
                policy.rules.clear();
                policy.valid = false;
            }
        }
    }
    policy.valid && allowed(&policy.rules, id)
}

/// Bounded, deduplicated JSONL audit log. Never write into a panel-owned directory as root.
pub(crate) fn check(id: &str, action: &'static str) -> bool {
    if is_allowed(id) { return true; }
    let mut denied = DENIED.lock().unwrap_or_else(|e| e.into_inner());
    if denied.since.elapsed() >= Duration::from_secs(60) {
        denied.since = Instant::now();
        denied.seen.clear();
    }
    let safe_id: String = id.chars().take(100).collect();
    if denied.seen.len() < 60 && denied.seen.insert((safe_id.clone(), action)) {
        if let Ok(mut file) = OpenOptions::new().append(true).open(log_path()) {
            if file.metadata().map_or(false, |m| m.len() < MAX_LOG) {
                let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                let mut line = serde_json::json!({"ts": stamp, "id": safe_id, "action": action}).to_string();
                line.push('\n');
                let _ = file.write_all(line.as_bytes());
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist_is_exact_and_default_deny() {
        let p = parse_rules(br#"{"123456789":true,"987654321":false,"Desk-A":true}"#).unwrap();
        assert!(allowed(&p,"123456789"));
        assert!(allowed(&p,"Desk-A"));
        assert!(!allowed(&p,"desk-a"));
        assert!(!allowed(&p,"987654321"));
        assert!(!allowed(&p,"unknown"));
        assert!(!allowed(&p,""));
    }

    #[test]
    fn invalid_or_empty_policy_never_grants_access() {
        assert!(parse_rules(b"not json").is_err());
        assert!(parse_rules(br#"{"123456":1}"#).is_err());
        assert!(!allowed(&parse_rules(b"{}").unwrap(),"123456"));
    }
}
