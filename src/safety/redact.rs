use once_cell::sync::Lazy;
use regex::{Captures, Regex};
use sha2::{Digest, Sha256};

static EMAIL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b([a-zA-Z0-9_.+-])([a-zA-Z0-9_.+-]*)(@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)\b")
        .unwrap()
});

static SSN_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").unwrap());

static CREDIT_CARD_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:\d[ -]?){13,19}\b").unwrap());

// Rust `regex` crate does not support lookarounds; match optional non-digit boundaries around phone candidates.
static PHONE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)(^|[^\d])(\+?\d[\d\-\s().]{7,}\d)([^\d]|$)").unwrap());

fn mask_digits(text: &str) -> String {
    let digit_positions: Vec<usize> = text
        .char_indices()
        .filter_map(|(idx, ch)| if ch.is_ascii_digit() { Some(idx) } else { None })
        .collect();
    if digit_positions.len() < 6 {
        return text.to_string();
    }
    let len = digit_positions.len();
    let keep = [
        digit_positions[0],
        digit_positions[1],
        digit_positions[len - 2],
        digit_positions[len - 1],
    ];
    let mut out = String::with_capacity(text.len());
    for (idx, ch) in text.char_indices() {
        if ch.is_ascii_digit() && !keep.contains(&idx) {
            out.push('*');
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn redact(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }

    let step1 = EMAIL_RE.replace_all(text, |caps: &Captures| {
        let first = &caps[1];
        let rest_len = caps[2].len().max(3);
        let domain = &caps[3];
        format!("{first}{}{domain}", "*".repeat(rest_len))
    });

    let step2 = SSN_RE.replace_all(&step1, |caps: &Captures| mask_digits(&caps[0]));

    let step3 = CREDIT_CARD_RE.replace_all(&step2, |caps: &Captures| mask_digits(&caps[0]));

    let step4 = PHONE_RE.replace_all(&step3, |caps: &Captures| {
        format!("{}{}{}", &caps[1], mask_digits(&caps[2]), &caps[3])
    });

    step4.into_owned()
}

pub fn hash_email(email: &str) -> String {
    let normalized = email.trim().to_lowercase();
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_pii() {
        let input = "Contact j.miller@acme-corp.org or +1-415-555-0194, SSN 123-45-6789.";
        let out = redact(input);
        assert!(out.contains("j*******@acme-corp.org"));
        assert!(!out.contains("555-01"));
        assert!(out.contains("12*-**-**89"));
    }

    #[test]
    fn test_hash_email_deterministic() {
        assert_eq!(
            hash_email(" Exposed@Example.com "),
            hash_email("exposed@example.com")
        );
        assert_eq!(hash_email("test@example.com").len(), 64);
    }
}
