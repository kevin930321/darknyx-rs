use std::collections::HashSet;

pub const EMBED_DIM: usize = 384;

const CONCEPT_GROUPS: &[&[&str]] = &[
    &["leak", "breach", "dump", "exfiltrate", "exfiltrated", "stealer", "credential", "password", "csv", "database"],
    &["crypto", "bitcoin", "btc", "monero", "xmr", "mixer", "coinjoin", "tumbling", "wallet", "escrow"],
    &["scam", "phishing", "fraud", "clone", "seed", "mnemonic", "suspended", "urgent", "fake"],
    &["hack", "exploit", "cve", "rce", "zeroday", "vulnerability", "vpn", "poc", "bypass"],
    &["ransomware", "extortion", "lockbit", "akira", "play", "ransomhub", "victim", "countdown", "decrypt"],
    &["marketplace", "bazaar", "vendor", "listing", "multisig", "carding", "fullz", "cvv", "counterfeit"],
    &["privacy", "tor", "onion", "pgp", "gpg", "securedrop", "journalism", "whistleblower", "opsec"],
];

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn add_feature(vec: &mut [f32], feature: &str, weight: f32) {
    let h = fnv1a_64(feature.as_bytes());
    let idx = (h as usize) % EMBED_DIM;
    let sign = if (h >> 63) == 1 { -1.0_f32 } else { 1.0_f32 };
    vec[idx] += sign * weight;
}

/// Deterministic 384-dim L2-normalized semantic + lexical embedding.
/// Zero external model downloads; uses word unigrams, bigrams, char 4-grams,
/// and cybersecurity concept cluster expansions.
pub fn embed_text(text: &str) -> Vec<f32> {
    let mut vec = vec![0.0_f32; EMBED_DIM];
    let lower = text.to_lowercase();

    let tokens: Vec<String> = lower
        .split(|c: char| !c.is_alphanumeric() && c != '-')
        .filter(|t| t.len() >= 2)
        .take(512)
        .map(|s| s.to_string())
        .collect();

    if tokens.is_empty() {
        return vec;
    }

    let mut seen_concepts: HashSet<usize> = HashSet::new();

    for (i, tok) in tokens.iter().enumerate() {
        add_feature(&mut vec, &format!("w:{tok}"), 1.5);

        if i + 1 < tokens.len() {
            add_feature(&mut vec, &format!("b:{tok}_{}", tokens[i + 1]), 1.1);
        }

        let chars: Vec<char> = tok.chars().collect();
        if chars.len() >= 4 {
            for win in chars.windows(4) {
                let gram: String = win.iter().collect();
                add_feature(&mut vec, &format!("c4:{gram}"), 0.45);
            }
        }

        for (cid, group) in CONCEPT_GROUPS.iter().enumerate() {
            if group.iter().any(|kw| tok.contains(kw)) && seen_concepts.insert(cid) {
                add_feature(&mut vec, &format!("concept:{cid}"), 2.2);
                for &syn in *group {
                    add_feature(&mut vec, &format!("syn:{syn}"), 0.35);
                }
            }
        }
    }

    let norm: f32 = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 1e-8 {
        for x in &mut vec {
            *x /= norm;
        }
    }
    vec
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    dot.clamp(-1.0, 1.0)
}

pub fn encode_embedding(vec: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vec.len() * 4);
    for &f in vec {
        out.extend_from_slice(&f.to_le_bytes());
    }
    out
}

pub fn decode_embedding(bytes: &[u8]) -> Option<Vec<f32>> {
    if bytes.len() != EMBED_DIM * 4 {
        return None;
    }
    let mut out = Vec::with_capacity(EMBED_DIM);
    for chunk in bytes.chunks_exact(4) {
        out.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semantic_similarity() {
        let a = embed_text("CorpDump Archive leaked corporate credentials and stealer dump");
        let b = embed_text("BreachHub database leak with passwords");
        let c = embed_text("Fresh organic recipes and gardening tips");
        assert!(cosine_similarity(&a, &b) > cosine_similarity(&a, &c));

        let raw = encode_embedding(&a);
        let decoded = decode_embedding(&raw).unwrap();
        assert!((cosine_similarity(&a, &decoded) - 1.0).abs() < 1e-5);
    }
}
