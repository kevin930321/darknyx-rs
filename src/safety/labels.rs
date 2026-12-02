use once_cell::sync::Lazy;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SafetyRatingBadge {
    pub label: &'static str,
    pub severity: &'static str,
}

pub const DEFAULT_LABEL: SafetyRatingBadge = SafetyRatingBadge {
    label: "Unrated",
    severity: "neutral",
};

pub static PUBLIC_LABELS: Lazy<HashMap<&'static str, SafetyRatingBadge>> = Lazy::new(|| {
    HashMap::from([
        ("legitimate", SafetyRatingBadge { label: "Verified", severity: "good" }),
        ("forum", SafetyRatingBadge { label: "Unrated", severity: "neutral" }),
        ("unclassified", SafetyRatingBadge { label: "Unrated", severity: "neutral" }),
        ("unrated", SafetyRatingBadge { label: "Unrated", severity: "neutral" }),
        ("illicit-marketplace", SafetyRatingBadge { label: "Suspicious", severity: "warn" }),
        ("fraud-risk", SafetyRatingBadge { label: "Dangerous", severity: "bad" }),
        ("confirmed-leak", SafetyRatingBadge { label: "Dangerous", severity: "bad" }),
        ("malware-risk", SafetyRatingBadge { label: "Dangerous", severity: "bad" }),
        ("phishing-clone-suspect", SafetyRatingBadge { label: "Dangerous", severity: "bad" }),
        ("exit-scam-suspect", SafetyRatingBadge { label: "Suspicious", severity: "warn" }),
        ("extremism-risk", SafetyRatingBadge { label: "Dangerous", severity: "bad" }),
        ("hacking-services-risk", SafetyRatingBadge { label: "Dangerous", severity: "bad" }),
        ("csam-confirmed", SafetyRatingBadge { label: "Dangerous", severity: "bad" }),
    ])
});

pub static SUPPRESSED_RATINGS: Lazy<HashSet<&'static str>> =
    Lazy::new(|| HashSet::from(["csam-confirmed"]));

pub static INTERNAL_ONLY_CATEGORIES: Lazy<HashSet<&'static str>> =
    Lazy::new(|| HashSet::from(["extremism-violence", "csam"]));

pub static VALID_CATEGORIES: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    HashSet::from([
        "marketplace",
        "forum",
        "leak-dump",
        "fraud",
        "carding",
        "crypto-services",
        "counterfeits",
        "drugs",
        "legitimate-mirror",
        "ransomware",
        "hacking-services",
        "weapons",
        "breach-forum",
        "other",
    ])
});

pub static VALID_ENTITY_TYPES: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    HashSet::from([
        "btc",
        "eth",
        "xmr",
        "ip",
        "email",
        "cve",
        "session_token",
        "phone",
        "api_key",
        "iban",
        "certificate",
        "private_key",
        "bin",
        "price",
        "telegram_handle",
        "vendor_handle",
        "card_type",
        "bitcoin_private_key",
        "crypto_wallet_seed_phrase",
        "pgp_key",
        "sql_injection",
        "onion_link",
        "social_handle",
        "company_identifier",
        "encoded_blob",
        "file_hash",
        "crypto_tx_hash",
        "altcoin_address",
        "swift_bic",
        "postcode_us",
        "postcode_uk",
        "gps_coordinates",
        "mac_address",
        "domain_mention",
        "discord_id",
        "whatsapp_link",
        "ransom_amount",
    ])
});

pub fn public_label(safety_rating: Option<&str>) -> SafetyRatingBadge {
    match safety_rating {
        Some(r) => PUBLIC_LABELS.get(r).cloned().unwrap_or(DEFAULT_LABEL),
        None => DEFAULT_LABEL,
    }
}

pub fn is_suppressed(safety_rating: Option<&str>) -> bool {
    matches!(safety_rating, Some(r) if SUPPRESSED_RATINGS.contains(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_labels_and_suppression() {
        assert_eq!(public_label(Some("legitimate")).label, "Verified");
        assert_eq!(public_label(Some("illicit-marketplace")).severity, "warn");
        assert_eq!(public_label(Some("confirmed-leak")).severity, "bad");
        assert_eq!(public_label(None).label, "Unrated");
        assert!(is_suppressed(Some("csam-confirmed")));
        assert!(!is_suppressed(Some("confirmed-leak")));
        assert_eq!(VALID_ENTITY_TYPES.len(), 37);
        assert_eq!(VALID_CATEGORIES.len(), 14);
    }
}
