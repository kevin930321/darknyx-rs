use once_cell::sync::Lazy;
use regex::Regex;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ClassificationResult {
    pub category: String,
    pub confidence: f64,
}

struct PatternRule {
    category: &'static str,
    keywords: Vec<(Regex, f64)>,
}

static SCAM_PATTERNS: Lazy<Vec<PatternRule>> = Lazy::new(|| {
    vec![
        PatternRule {
            category: "phishing",
            keywords: vec![
                (Regex::new(r"(?i)\bverify\s+(your\s+)?(account|identity|wallet|login)\b").unwrap(), 0.32),
                (Regex::new(r"(?i)\b(suspended|locked|compromised|unusual\s+activity)\b").unwrap(), 0.28),
                (Regex::new(r"(?i)\bwithin\s+\d+\s+hours?\b").unwrap(), 0.20),
                (Regex::new(r"(?i)\bclick\s+(here|below|the\s+link)\b").unwrap(), 0.16),
                (Regex::new(r"(?i)\b(password|otp|2fa|ssn|pin|security\s+alert)\b").unwrap(), 0.16),
                (Regex::new(r"(?i)https?://[^\s]+").unwrap(), 0.12),
            ],
        },
        PatternRule {
            category: "crypto-investment-scam",
            keywords: vec![
                (Regex::new(r"(?i)\bguaranteed\s+(returns?|profits?|yield)\b").unwrap(), 0.36),
                (Regex::new(r"(?i)\b\d+%\s*(daily|weekly|monthly|roi|return)\b").unwrap(), 0.32),
                (Regex::new(r"(?i)\b(crypto|bitcoin|btc|eth|usdt|forex|trading\s+bot|algorithm)\b").unwrap(), 0.20),
                (Regex::new(r"(?i)\b(early\s+investors|spots\s+close|limited\s+slots|deposit\s+to)\b").unwrap(), 0.22),
            ],
        },
        PatternRule {
            category: "fake-delivery",
            keywords: vec![
                (Regex::new(r"(?i)\b(package|parcel|shipment|delivery|courier|usps|fedex|dhl|ups)\b").unwrap(), 0.28),
                (Regex::new(r"(?i)\b(redelivery|customs\s+fee|postage|shipping\s+fee|failed\s+delivery|held\s+at)\b").unwrap(), 0.36),
                (Regex::new(r"(?i)\$\d+(?:\.\d{2})?\b").unwrap(), 0.14),
                (Regex::new(r"(?i)\btracking\b").unwrap(), 0.14),
            ],
        },
        PatternRule {
            category: "tech-support-scam",
            keywords: vec![
                (Regex::new(r"(?i)\b(virus|infected|trojan|malware|spyware|hacked)\b").unwrap(), 0.32),
                (Regex::new(r"(?i)\bcall\s+(this\s+number|immediately|support|toll[- ]free)\b").unwrap(), 0.30),
                (Regex::new(r"(?i)\b(anydesk|teamviewer|remote[- ]access|windows\s+defender|apple\s+support)\b").unwrap(), 0.28),
                (Regex::new(r"(?i)\bdata\s+will\s+be\s+lost\b").unwrap(), 0.20),
            ],
        },
        PatternRule {
            category: "job-scam",
            keywords: vec![
                (Regex::new(r"(?i)\b(work\s+from\s+home|remote\s+job|earn\s+\$\d+/(?:day|hour|week))\b").unwrap(), 0.30),
                (Regex::new(r"(?i)\b(starter\s+kit|upfront\s+fee|training\s+fee|equipment\s+check)\b").unwrap(), 0.34),
                (Regex::new(r"(?i)\b(reship|reshipping|parcel\s+mule|process\s+payments)\b").unwrap(), 0.34),
                (Regex::new(r"(?i)\btelegram\b").unwrap(), 0.12),
            ],
        },
        PatternRule {
            category: "romance-scam",
            keywords: vec![
                (Regex::new(r"(?i)\b(customs\s+fee|flight\s+ticket|emergency\s+funds|stranded|deployed|overseas)\b").unwrap(), 0.30),
                (Regex::new(r"(?i)\b(so\s+close\s+to\s+you|soulmate|marry\s+you|come\s+see\s+you)\b").unwrap(), 0.28),
                (Regex::new(r"(?i)\b(gift\s+card|itunes|steam\s+card|wire\s+transfer|western\s+union)\b").unwrap(), 0.30),
            ],
        },
        PatternRule {
            category: "lottery-inheritance-scam",
            keywords: vec![
                (Regex::new(r"(?i)\b(lottery|sweepstakes|unclaimed\s+estate|inheritance|beneficiary|jackpot)\b").unwrap(), 0.38),
                (Regex::new(r"(?i)\b(processing\s+fee|release\s+funds|claim\s+your\s+prize|selected\s+to\s+receive)\b").unwrap(), 0.34),
                (Regex::new(r"(?i)\$\d{3,}[,\d]*\b").unwrap(), 0.14),
            ],
        },
    ]
});

static SITE_PATTERNS: Lazy<Vec<PatternRule>> = Lazy::new(|| {
    vec![
        PatternRule {
            category: "phishing-clone",
            keywords: vec![
                (Regex::new(r"(?i)\b(sign\s+in|log\s+in|verify\s+account|seed\s+phrase|wallet\s+connect|mnemonic)\b").unwrap(), 0.32),
                (Regex::new(r"(?i)\b(account\s+suspended|urgent\s+verification|confirm\s+password)\b").unwrap(), 0.32),
                (Regex::new(r"(?i)\b(paypal|binance|coinbase|metamask|chase|wellsfargo|microsoft|apple\s+id)\b").unwrap(), 0.24),
            ],
        },
        PatternRule {
            category: "scam-shop",
            keywords: vec![
                (Regex::new(r"(?i)\b(80%|90%|95%)\s*off\b").unwrap(), 0.34),
                (Regex::new(r"(?i)\b(act\s+now|only\s+\d+\s+left|expires\s+in\s+\d+|flash\s+sale)\b").unwrap(), 0.26),
                (Regex::new(r"(?i)\b(crypto\s+only|no\s+refunds|wholesale\s+clearance|luxury\s+replica)\b").unwrap(), 0.28),
            ],
        },
        PatternRule {
            category: "legitimate",
            keywords: vec![
                (Regex::new(r"(?i)\b(documentation|about\s+us|privacy\s+policy|terms\s+of\s+service|open\s+source|contact)\b").unwrap(), 0.26),
                (Regex::new(r"(?i)\b(research|journalism|news|university|github|mozilla|wikipedia|example\s+domain)\b").unwrap(), 0.30),
            ],
        },
    ]
});

static URL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)https?://[^\s<>"']+|(?:[a-z0-9-]+\.)+[a-z0-9-]+\.onion(?:/[^\s<>"']*)?"#)
        .unwrap()
});

const SCAM_THRESHOLD: f64 = 0.28;
const SITE_THRESHOLD: f64 = 0.24;

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

pub fn classify_scam_text(text: &str) -> ClassificationResult {
    let cleaned: String = text.trim().chars().take(4000).collect();
    if cleaned.is_empty() {
        return ClassificationResult {
            category: "legitimate".to_string(),
            confidence: 0.0,
        };
    }

    let mut best_category = "legitimate";
    let mut best_score = 0.0_f64;

    for rule in SCAM_PATTERNS.iter() {
        let mut score = 0.0_f64;
        for (re, weight) in &rule.keywords {
            if re.is_match(&cleaned) {
                score += weight;
            }
        }
        if score > best_score {
            best_score = score;
            best_category = rule.category;
        }
    }

    let confidence = round3(best_score.min(0.96));
    if confidence < SCAM_THRESHOLD {
        return ClassificationResult {
            category: "legitimate".to_string(),
            confidence: round3((1.0 - confidence).max(0.18)),
        };
    }
    ClassificationResult {
        category: best_category.to_string(),
        confidence,
    }
}

pub fn classify_site_text(text: &str) -> ClassificationResult {
    let cleaned: String = text.trim().chars().take(4000).collect();
    if cleaned.is_empty() {
        return ClassificationResult {
            category: "other".to_string(),
            confidence: 0.0,
        };
    }

    let mut best_category = "other";
    let mut best_score = 0.0_f64;

    for rule in SITE_PATTERNS.iter() {
        let mut score = 0.0_f64;
        for (re, weight) in &rule.keywords {
            if re.is_match(&cleaned) {
                score += weight;
            }
        }
        if score > best_score {
            best_score = score;
            best_category = rule.category;
        }
    }

    let confidence = round3(best_score.min(0.95));
    if confidence < SITE_THRESHOLD {
        return ClassificationResult {
            category: "other".to_string(),
            confidence: round3(confidence.max(0.20)),
        };
    }
    ClassificationResult {
        category: best_category.to_string(),
        confidence,
    }
}

/// Automatic content + safety classifier for crawled onion pages.
pub fn classify_crawled_page(title: &str, body: &str) -> (&'static str, &'static str) {
    let combined = format!("{title} {body}").to_lowercase();

    if combined.contains("ransomware")
        || combined.contains("extortion")
        || combined.contains("countdown")
        || combined.contains("lockbit")
    {
        return ("ransomware", "confirmed-leak");
    }
    if combined.contains("leak dump")
        || combined.contains("breach")
        || combined.contains("stealer log")
        || combined.contains("exfiltrat")
        || combined.contains("sql dump")
    {
        return ("leak-dump", "confirmed-leak");
    }
    if combined.contains("carding")
        || combined.contains("fullz")
        || combined.contains("cvv")
        || combined.contains("high-balance bin")
    {
        return ("carding", "fraud-risk");
    }
    if combined.contains("seed phrase")
        || combined.contains("mnemonic")
        || combined.contains("verify wallet")
        || combined.contains("wallet restore")
    {
        return ("fraud", "phishing-clone-suspect");
    }
    if combined.contains("zero-day")
        || combined.contains("zeroday")
        || combined.contains("pre-auth rce")
        || combined.contains("cve-")
    {
        return ("hacking-services", "hacking-services-risk");
    }
    if combined.contains("coinjoin")
        || combined.contains("bitcoin mixer")
        || combined.contains("monero mixer")
        || combined.contains("tumbling")
    {
        return ("crypto-services", "exit-scam-suspect");
    }
    if combined.contains("marketplace")
        || combined.contains("escrow")
        || combined.contains("vendor")
    {
        return ("marketplace", "illicit-marketplace");
    }
    if combined.contains("forum") || combined.contains("opsec") || combined.contains("thread") {
        return ("forum", "forum");
    }
    if combined.contains("journalism")
        || combined.contains("securedrop")
        || combined.contains("whistleblow")
        || combined.contains("privacy policy")
    {
        return ("legitimate-mirror", "unrated");
    }
    ("other", "unrated")
}

pub fn extract_urls(text: &str, max: usize) -> Vec<String> {
    let mut unique = Vec::new();
    for m in URL_RE.find_iter(text) {
        let s = m.as_str().to_string();
        if !unique.contains(&s) {
            unique.push(s);
            if unique.len() >= max {
                break;
            }
        }
    }
    unique
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scam_and_site_classifier() {
        let phishing = classify_scam_text(
            "Verify your wallet within 24 hours or your account will be suspended: https://evil.test/login",
        );
        assert_eq!(phishing.category, "phishing");
        assert!(phishing.confidence >= 0.5);

        let clean = classify_scam_text("Hey, are we still meeting at noon for coffee?");
        assert_eq!(clean.category, "legitimate");

        let urls = extract_urls("check https://example.com/a and http://abc123.onion/test and https://example.com/a", 3);
        assert_eq!(urls.len(), 2);
    }
}
