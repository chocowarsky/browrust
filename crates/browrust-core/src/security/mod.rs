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
}
