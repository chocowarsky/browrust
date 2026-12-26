pub mod redact;
pub mod sanitize;
pub mod scope;
pub mod ssrf;

/// Destructive or financial action verbs blocked when `--safe-mode` is active.
pub const FORBIDDEN_SAFE_MODE_VERBS: &[&str] = &[
    "delete",
    "remove",
    "destroy",
    "terminate",
    "wipe",
    "purge",
    "refund",
    "settle",
    "payout",
    "transfer",
    "withdraw",
    "purchase",
    "buy now",
    "pay now",
    "place order",
    "confirm payment",
    "charge",
    "reset password",
    "deactivate",
    "unsubscribe",
    "revoke",
    "drop",
];

/// Returns the matched forbidden verb if `label` appears to perform a destructive/financial action.
#[must_use]
pub fn check_safe_mode_label(label: &str) -> Option<&'static str> {
    let lower = label.to_ascii_lowercase();
    FORBIDDEN_SAFE_MODE_VERBS
        .iter()
        .copied()
        .find(|verb| contains_word_phrase(&lower, verb))
}

fn contains_word_phrase(haystack: &str, phrase: &str) -> bool {
    let mut start = 0;
    while let Some(idx) = haystack[start..].find(phrase) {
        let abs = start + idx;
        let end = abs + phrase.len();
        let left_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        let right_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Sensitive filenames and extensions blocked from `upload_file` when `--safe-mode` is active.
const FORBIDDEN_UPLOAD_SEGMENTS: &[&str] = &[
    ".env",
    ".ssh",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    ".aws",
    "credentials",
    ".npmrc",
    ".netrc",
    ".git-credentials",
    "mcp_config.json",
    "daemon.json",
    "cookies",
    "login data",
    "local state",
    "keychain",
];

const FORBIDDEN_UPLOAD_EXTENSIONS: &[&str] = &[".pem", ".key", ".pfx", ".p12"];

/// Returns the matched sensitive rule if `path` looks like a secret, key, browser credential file,
/// or Windows UNC/network path (which can leak NetNTLMv2 hashes via SMB).
#[must_use]
pub fn check_safe_upload_path(path: &std::path::Path) -> Option<&'static str> {
    let raw = path.to_string_lossy();
    if raw.starts_with("\\\\") || raw.starts_with("//") {
        return Some("UNC/network path (NTLM leak risk)");
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        for ext in FORBIDDEN_UPLOAD_EXTENSIONS {
            if lower.ends_with(ext) {
                return Some(ext);
            }
        }
        if lower.starts_with(".env.")
            || lower.starts_with("id_rsa")
            || lower.starts_with("id_ed25519")
        {
            return Some("sensitive credential file");
        }
    }
    for comp in path.components() {
        #[cfg(windows)]
        if let std::path::Component::Prefix(prefix) = comp {
            if matches!(
                prefix.kind(),
                std::path::Prefix::UNC(_, _) | std::path::Prefix::VerbatimUNC(_, _)
            ) {
                return Some("UNC/network path (NTLM leak risk)");
            }
        }
        let s = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        for rule in FORBIDDEN_UPLOAD_SEGMENTS {
            if s == *rule {
                return Some(rule);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_mode_detects_destructive_verbs_without_false_positives() {
        assert_eq!(check_safe_mode_label("Delete Account"), Some("delete"));
        assert_eq!(
            check_safe_mode_label("Confirm Payment"),
            Some("confirm payment")
        );
        assert_eq!(check_safe_mode_label("Transfer Funds"), Some("transfer"));
        assert_eq!(check_safe_mode_label("Place Order"), Some("place order"));
        assert_eq!(check_safe_mode_label("Submit Feedback"), None);
        assert_eq!(check_safe_mode_label("Backdrop Filter"), None);
        assert_eq!(check_safe_mode_label("View Details"), None);
    }

    #[test]
    fn safe_upload_blocks_secrets_and_allows_normal_files() {
        use std::path::Path;
        assert!(check_safe_upload_path(Path::new("/tmp/report.pdf")).is_none());
        assert!(check_safe_upload_path(Path::new("C:\\docs\\avatar.png")).is_none());
        assert!(check_safe_upload_path(Path::new("/app/.env")).is_some());
        assert!(check_safe_upload_path(Path::new("/app/.env.local")).is_some());
        assert!(check_safe_upload_path(Path::new("/home/u/.ssh/id_rsa")).is_some());
        assert!(check_safe_upload_path(Path::new("/home/u/.ssh/id_ed25519.pub")).is_some());
        assert!(check_safe_upload_path(Path::new("/tmp/server.pem")).is_some());
        assert!(check_safe_upload_path(Path::new("/tmp/cert.key")).is_some());
        assert!(check_safe_upload_path(Path::new("/chrome/Default/Network/Cookies")).is_some());
        assert!(check_safe_upload_path(Path::new("/cfg/mcp_config.json")).is_some());
        assert!(check_safe_upload_path(Path::new("/cfg/daemon.json")).is_some());
        assert!(check_safe_upload_path(Path::new(r"\\attacker.example\share\file.txt")).is_some());
        assert!(check_safe_upload_path(Path::new("//attacker.example/share/file.txt")).is_some());
    }
}
