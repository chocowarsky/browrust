use crate::error::{BrowError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const RESERVED_WINDOWS_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Validates a persistent browser profile name against path traversal,
/// reserved device names, and invalid characters.
pub fn validate_profile_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err(BrowError::InvalidAction(format!(
            "profile name '{name}' must be 1..=48 ASCII characters"
        )));
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(BrowError::InvalidAction(format!(
            "profile name '{name}' contains invalid path characters"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(BrowError::InvalidAction(format!(
            "profile name '{name}' may only contain letters, digits, '-' or '_'"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "ephemeral" {
        return Err(BrowError::InvalidAction(
            "profile name 'ephemeral' is reserved for incognito sessions".to_string(),
        ));
    }
    if RESERVED_WINDOWS_NAMES.contains(&lower.as_str()) {
        return Err(BrowError::InvalidAction(format!(
            "profile name '{name}' is a reserved OS device name"
        )));
    }
    Ok(trimmed.to_string())
}

/// Persisted metadata and per-profile security policy stored in `meta.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileMeta {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub created_unix: u64,
    pub last_used_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_mode: Option<bool>,
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub deny_hosts: Vec<String>,
}

/// Inventory summary returned by `ProfileManager::list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub meta: ProfileMeta,
    pub chrome_data_dir: PathBuf,
    pub has_cookies_db: bool,
    pub size_bytes: u64,
}

/// Manages named persistent Chrome user-data directories and per-profile security policies.
#[derive(Debug, Clone)]
pub struct ProfileManager {
    root_dir: PathBuf,
}

impl ProfileManager {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn profile_dir(&self, name: &str) -> Result<PathBuf> {
        let valid = validate_profile_name(name)?;
        Ok(self.root_dir.join(valid))
    }

    pub fn chrome_user_data_dir(&self, name: &str) -> Result<PathBuf> {
        Ok(self.profile_dir(name)?.join("chrome-data"))
    }

    /// Creates a persistent profile directory and writes its `meta.json` policy file.
    pub fn create(
        &self,
        name: &str,
        description: Option<String>,
        safe_mode: Option<bool>,
        allow_hosts: Vec<String>,
        deny_hosts: Vec<String>,
    ) -> Result<ProfileMeta> {
        let valid = validate_profile_name(name)?;
        let dir = self.root_dir.join(&valid);
        let chrome_dir = dir.join("chrome-data");
        create_private_dir(&self.root_dir)?;
        create_private_dir(&dir)?;
        create_private_dir(&chrome_dir)?;

        let now = unix_now();
        let meta = ProfileMeta {
            name: valid,
            description,
            created_unix: now,
            last_used_unix: now,
            safe_mode,
            allow_hosts,
            deny_hosts,
        };
        write_meta(&dir.join("meta.json"), &meta)?;
        Ok(meta)
    }

    /// Loads an existing profile or initializes it lazily, updating `last_used_unix`.
    pub fn get_or_create(&self, name: &str) -> Result<(ProfileMeta, PathBuf)> {
        let valid = validate_profile_name(name)?;
        let dir = self.root_dir.join(&valid);
        let chrome_dir = dir.join("chrome-data");
        let meta_path = dir.join("meta.json");

        let mut meta = if meta_path.exists() {
            read_meta(&meta_path)?
        } else {
            self.create(&valid, None, None, Vec::new(), Vec::new())?
        };
        create_private_dir(&chrome_dir)?;
        meta.last_used_unix = unix_now();
        write_meta(&meta_path, &meta)?;
        Ok((meta, chrome_dir))
    }

    /// Lists all persistent profiles sorted by name.
    pub fn list(&self) -> Result<Vec<ProfileSummary>> {
        if !self.root_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.root_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let meta_path = path.join("meta.json");
            let name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_string(),
                None => continue,
            };
            if validate_profile_name(&name).is_err() {
                continue;
            }
            let meta = if meta_path.exists() {
                match read_meta(&meta_path) {
                    Ok(m) => m,
                    Err(_) => continue,
                }
            } else {
                let now = unix_now();
                ProfileMeta {
                    name,
                    description: None,
                    created_unix: now,
                    last_used_unix: now,
                    safe_mode: None,
                    allow_hosts: Vec::new(),
                    deny_hosts: Vec::new(),
                }
            };
            let chrome_data_dir = path.join("chrome-data");
            let has_cookies_db = chrome_data_dir.join("Default/Network/Cookies").exists()
                || chrome_data_dir.join("Default/Cookies").exists();
            let size_bytes = dir_size_bytes(&path);
            out.push(ProfileSummary {
                meta,
                chrome_data_dir,
                has_cookies_db,
                size_bytes,
            });
        }
        out.sort_by(|a, b| a.meta.name.cmp(&b.meta.name));
        Ok(out)
    }

    /// Safely deletes a persistent profile directory and all stored browser data.
    pub fn delete(&self, name: &str) -> Result<()> {
        let dir = self.profile_dir(name)?;
        if !dir.exists() {
            return Ok(());
        }
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn create_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_meta(path: &Path, meta: &ProfileMeta) -> Result<()> {
    let encoded = serde_json::to_string_pretty(meta)
        .map_err(|e| BrowError::Daemon(format!("failed to serialize profile metadata: {e}")))?;
    std::fs::write(path, encoded)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn read_meta(path: &Path) -> Result<ProfileMeta> {
    let raw = std::fs::read_to_string(path)?;
    serde_json::from_str(&raw)
        .map_err(|e| BrowError::Parse(format!("corrupt profile meta.json: {e}")))
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            total = total.saturating_add(dir_size_bytes(&path));
        } else if let Ok(md) = entry.metadata() {
            total = total.saturating_add(md.len());
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn validates_profile_names_strictly() {
        assert_eq!(validate_profile_name("work-google").unwrap(), "work-google");
        assert_eq!(validate_profile_name("personal_1").unwrap(), "personal_1");
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../etc").is_err());
        assert!(validate_profile_name("foo/bar").is_err());
        assert!(validate_profile_name("foo\\bar").is_err());
        assert!(validate_profile_name("con").is_err());
        assert!(validate_profile_name("NUL").is_err());
        assert!(validate_profile_name("ephemeral").is_err());
        assert!(validate_profile_name(&"a".repeat(49)).is_err());
    }

    #[test]
    fn create_list_get_and_delete_profile() {
        let tmp = TempDir::new().unwrap();
        let mgr = ProfileManager::new(tmp.path().join("profiles"));

        let created = mgr
            .create(
                "google-work",
                Some("Work Google account".to_string()),
                Some(true),
                vec!["*.google.com".to_string()],
                vec!["admin.google.com".to_string()],
            )
            .unwrap();
        assert_eq!(created.name, "google-work");
        assert_eq!(created.safe_mode, Some(true));

        let (loaded, chrome_dir) = mgr.get_or_create("google-work").unwrap();
        assert_eq!(loaded.name, "google-work");
        assert_eq!(loaded.allow_hosts, vec!["*.google.com".to_string()]);
        assert!(chrome_dir.exists());

        let list = mgr.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].meta.name, "google-work");
        assert!(!list[0].has_cookies_db);

        mgr.delete("google-work").unwrap();
        assert!(mgr.list().unwrap().is_empty());
    }
}
