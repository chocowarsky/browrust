use browrust_core::{BrowError, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

/// Persisted loopback endpoint descriptor for an active daemon instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonEndpoint {
    pub port: u16,
    pub token: String,
    pub pid: u32,
    pub allow_loopback: bool,
    pub safe_mode: bool,
    #[serde(default)]
    pub headed: bool,
    #[serde(default)]
    pub persist: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdp_url: Option<String>,
}

/// Returns the user-private state directory for storing `daemon.json`.
#[must_use]
pub fn default_state_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("BROWRUST_STATE_DIR") {
        return PathBuf::from(custom);
    }
    if let Some(dir) = dirs::data_local_dir().or_else(dirs::runtime_dir) {
        return dir.join("browrust");
    }
    std::env::temp_dir().join("browrust")
}

#[must_use]
pub fn endpoint_file_path(state_dir: &Path, profile: &str) -> PathBuf {
    let safe_profile: String = profile
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let name = if safe_profile.is_empty() || safe_profile == "default" {
        "daemon.json".to_string()
    } else {
        format!("daemon-{safe_profile}.json")
    };
    state_dir.join(name)
}

/// Generates a 256-bit cryptographically random hex bearer token.
#[must_use]
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Constant-time bearer token check preventing timing side-channel leaks.
#[must_use]
pub fn verify_token_ct(expected: &str, provided: &str) -> bool {
    let a = expected.as_bytes();
    let b = provided.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

pub fn write_endpoint(path: &Path, endpoint: &DaemonEndpoint) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(endpoint)
        .map_err(|e| BrowError::Daemon(format!("failed to serialize endpoint: {e}")))?;

    std::fs::write(path, json)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

pub fn read_endpoint(path: &Path) -> Result<DaemonEndpoint> {
    let raw = std::fs::read_to_string(path)?;
    serde_json::from_str(&raw)
        .map_err(|e| BrowError::Daemon(format!("corrupt daemon endpoint file: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_strong_tokens_and_verifies_constant_time() {
        let t1 = generate_token();
        let t2 = generate_token();
        assert_eq!(t1.len(), 64);
        assert_ne!(t1, t2);
        assert!(verify_token_ct(&t1, &t1));
        assert!(!verify_token_ct(&t1, &t2));
        assert!(!verify_token_ct(&t1, "short"));
    }
}
