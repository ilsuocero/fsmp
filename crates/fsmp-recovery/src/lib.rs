use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("invalid Shamir threshold {threshold} for total shares {total}")]
    InvalidParams { threshold: u8, total: u8 },
    #[error("not enough shares: need {need}, got {got}")]
    InsufficientShares { need: usize, got: usize },
    #[error("duplicate or invalid share index {0}")]
    InvalidShareIndex(u8),
    #[error("share integrity MAC mismatch on share index {0}")]
    CorruptedShare(u8),
    #[error("recovered secret failed VSS commitment verification")]
    CommitmentMismatch,
    #[error("5-question USB recovery vault requires a valid .fsmp address")]
    PersonalAddressRequired,
    #[error("invalid USB recovery question set: {0}")]
    InvalidQuestionSet(String),
    #[error("fewer than 3 answers matched the USB recovery commitment")]
    RecoveryAnswersMismatch,
    #[error("invalid Shamir share file: {0}")]
    InvalidShareFile(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiableShare {
    pub index: u8,
    pub threshold: u8,
    pub total: u8,
    pub commitment: [u8; 32],
    pub data: Vec<u8>,
    pub share_mac: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgShamirShareFile {
    pub format: String,
    pub org: String,
    pub relay_url: String,
    pub share_index: u8,
    pub threshold: u8,
    pub total: u8,
    pub share: VerifiableShare,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SovereignShamirShareFile {
    pub format: String,
    pub scope: String,
    pub target: String,
    #[serde(default)]
    pub relay_urls: Vec<String>,
    pub share_index: u8,
    pub threshold: u8,
    pub total: u8,
    pub share: VerifiableShare,
}

fn sanitize_share_filename_part(raw: &str) -> String {
    let stripped = raw
        .trim()
        .to_ascii_lowercase()
        .replace("p:", "")
        .replace("o:", "");
    let mut out = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "sovereign".to_string()
    } else {
        out
    }
}

/// Exports a high-entropy M-of-N Shamir recovery kit (`fsmp-shamir-share-v2`) unified for personal and org `.fsmp` mailboxes.
pub fn export_shamir_share_kit(
    scope: &str,
    target: &str,
    secret: &[u8; 32],
    relay_urls: Vec<String>,
    threshold: u8,
    total: u8,
) -> Result<Vec<(String, SovereignShamirShareFile)>, RecoveryError> {
    let clean_scope = scope.trim().to_ascii_lowercase();
    if !matches!(
        clean_scope.as_str(),
        "personal" | "org-root" | "org-mailbox"
    ) {
        return Err(RecoveryError::InvalidShareFile(format!(
            "unsupported share scope '{scope}'"
        )));
    }
    let clean_target = target.trim().to_ascii_lowercase();
    if clean_target.is_empty() {
        return Err(RecoveryError::InvalidShareFile(
            "target cannot be empty".to_string(),
        ));
    }
    let clean_relays: Vec<String> = relay_urls
        .into_iter()
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
        .collect();

    let shares = split_secret(secret, threshold, total)?;
    let prefix = sanitize_share_filename_part(&clean_target);
    let mut out = Vec::with_capacity(shares.len());
    for share in shares {
        let filename = format!("{prefix}-share-{}-of-{total}.fsmp-share", share.index);
        let file = SovereignShamirShareFile {
            format: "fsmp-shamir-share-v2".to_string(),
            scope: clean_scope.clone(),
            target: clean_target.clone(),
            relay_urls: clean_relays.clone(),
            share_index: share.index,
            threshold: share.threshold,
            total: share.total,
            share,
        };
        out.push((filename, file));
    }
    Ok(out)
}

/// Parses either `fsmp-shamir-share-v2` or legacy `fsmp-org-shamir-share-v1` JSON into a unified share file.
pub fn parse_any_shamir_share_json(raw: &str) -> Result<SovereignShamirShareFile, RecoveryError> {
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| RecoveryError::InvalidShareFile(format!("invalid JSON: {e}")))?;
    let format = val
        .get("format")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if format == "fsmp-shamir-share-v2" {
        let parsed: SovereignShamirShareFile = serde_json::from_value(val)
            .map_err(|e| RecoveryError::InvalidShareFile(e.to_string()))?;
        if parsed.target.trim().is_empty() || parsed.scope.trim().is_empty() {
            return Err(RecoveryError::InvalidShareFile(
                "missing target or scope in v2 share".to_string(),
            ));
        }
        return Ok(parsed);
    }
    if format == "fsmp-org-shamir-share-v1" {
        let legacy: OrgShamirShareFile = serde_json::from_value(val)
            .map_err(|e| RecoveryError::InvalidShareFile(e.to_string()))?;
        let target = legacy.org.trim().to_ascii_lowercase();
        if target.is_empty() {
            return Err(RecoveryError::InvalidShareFile(
                "missing org in v1 share".to_string(),
            ));
        }
        let relay = legacy.relay_url.trim().trim_end_matches('/').to_string();
        return Ok(SovereignShamirShareFile {
            format: "fsmp-shamir-share-v2".to_string(),
            scope: "org-root".to_string(),
            target,
            relay_urls: if relay.is_empty() {
                Vec::new()
            } else {
                vec![relay]
            },
            share_index: legacy.share_index,
            threshold: legacy.threshold,
            total: legacy.total,
            share: legacy.share,
        });
    }
    Err(RecoveryError::InvalidShareFile(format!(
        "unsupported share format '{format}'"
    )))
}

/// Recovers `(target, relay_urls, 32-byte secret)` from a set of unified Shamir share files.
pub fn recover_from_shamir_share_files(
    files: &[SovereignShamirShareFile],
) -> Result<(String, Vec<String>, [u8; 32]), RecoveryError> {
    if files.is_empty() {
        return Err(RecoveryError::InsufficientShares { need: 1, got: 0 });
    }
    let first = &files[0];
    if first.threshold < 2 || first.total < first.threshold {
        return Err(RecoveryError::InvalidParams {
            threshold: first.threshold,
            total: first.total,
        });
    }
    let first_target = first.target.trim().to_ascii_lowercase();
    let first_scope = first.scope.trim().to_ascii_lowercase();
    if first_target.is_empty() || first_scope.is_empty() {
        return Err(RecoveryError::InvalidShareFile(
            "share file missing target/scope".to_string(),
        ));
    }

    let mut shares = Vec::with_capacity(files.len());
    let mut relays = Vec::new();
    for f in files {
        if f.target.trim().to_ascii_lowercase() != first_target
            || f.scope.trim().to_ascii_lowercase() != first_scope
            || f.threshold != first.threshold
            || f.total != first.total
            || f.share.index != f.share_index
        {
            return Err(RecoveryError::InvalidShareFile(
                "mismatched target, scope, threshold, or index across share files".to_string(),
            ));
        }
        for r in &f.relay_urls {
            let clean = r.trim().trim_end_matches('/').to_string();
            if !clean.is_empty() && !relays.contains(&clean) {
                relays.push(clean);
            }
        }
        shares.push(f.share.clone());
    }

    let recovered = recover_secret(&shares)?;
    let seed: [u8; 32] = recovered.try_into().map_err(|_| {
        RecoveryError::InvalidShareFile("recovered secret must be 32 bytes".to_string())
    })?;
    Ok((first_target, relays, seed))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbQuestionInput {
    pub question: String,
    pub answer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbAnswerInput {
    pub index: u8,
    pub answer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbQuestionSlot {
    pub index: u8,
    pub question: String,
    pub masked_share_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonalUsbRecoveryFile {
    pub format: String,
    pub address: String,
    pub relay_urls: Vec<String>,
    pub threshold: u8,
    pub total: u8,
    pub kdf: String,
    pub salt_hex: String,
    pub commitment_hex: String,
    pub slots: Vec<UsbQuestionSlot>,
}

pub const USB_QA_KDF_ROUNDS: u32 = 131_072;

fn fold_latin_accent(ch: char) -> char {
    match ch {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => 'a',
        'è' | 'é' | 'ê' | 'ë' => 'e',
        'ì' | 'í' | 'î' | 'ï' => 'i',
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' => 'o',
        'ù' | 'ú' | 'û' | 'ü' => 'u',
        'ç' => 'c',
        'ñ' => 'n',
        _ => ch,
    }
}

/// Normalizes a free-form recovery answer by folding case/Latin accents and removing spacing/punctuation.
pub fn normalize_recovery_answer(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars().flat_map(|c| c.to_lowercase()) {
        let folded = fold_latin_accent(ch);
        if folded.is_ascii_alphanumeric() || (!folded.is_ascii() && folded.is_alphanumeric()) {
            out.push(folded);
        }
    }
    out
}

/// Derives a 32-byte XOR mask from a normalized answer for a single question slot.
pub fn derive_usb_qa_mask(salt: &[u8; 16], slot_index: u8, normalized_answer: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-USB-QA-KDF-v1|");
    h.update(salt);
    h.update(&[slot_index]);
    h.update(b"|");
    h.update(normalized_answer.as_bytes());
    let mut state = *h.finalize().as_bytes();
    for i in 0u32..USB_QA_KDF_ROUNDS {
        let mut step = blake3::Hasher::new();
        step.update(&state);
        step.update(salt);
        step.update(&[slot_index]);
        step.update(&i.to_le_bytes());
        state = *step.finalize().as_bytes();
    }
    state
}

/// Creates a 3-of-5 single-USB 5-question recovery vault for a `.fsmp` mailbox.
#[deprecated(
    note = "Deprecated in v0.7.0 due to OSINT risk; use 3-of-5 SovereignShamirShareFile kit"
)]
pub fn create_personal_usb_recovery(
    address: &str,
    master_seed: &[u8; 32],
    relay_urls: Vec<String>,
    qa: &[UsbQuestionInput],
) -> Result<PersonalUsbRecoveryFile, RecoveryError> {
    let clean_addr = address.trim().to_ascii_lowercase();
    if !clean_addr.contains('@') || !clean_addr.ends_with(".fsmp") {
        return Err(RecoveryError::PersonalAddressRequired);
    }
    if qa.len() != 5 {
        return Err(RecoveryError::InvalidQuestionSet(format!(
            "expected exactly 5 questions, got {}",
            qa.len()
        )));
    }
    let mut norm_pairs = Vec::with_capacity(5);
    for (idx, item) in qa.iter().enumerate() {
        let q = item.question.trim().to_string();
        if q.is_empty() {
            return Err(RecoveryError::InvalidQuestionSet(format!(
                "question #{} cannot be empty",
                idx + 1
            )));
        }
        let norm_a = normalize_recovery_answer(&item.answer);
        if norm_a.chars().count() < 2 {
            return Err(RecoveryError::InvalidQuestionSet(format!(
                "answer #{} must contain at least 2 alphanumeric characters",
                idx + 1
            )));
        }
        norm_pairs.push((q, norm_a));
    }

    let shares = split_secret(master_seed, 3, 5)?;
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);

    let mut slots = Vec::with_capacity(5);
    for (i, share) in shares.iter().enumerate() {
        let mask = derive_usb_qa_mask(&salt, share.index, &norm_pairs[i].1);
        let mut masked = [0u8; 32];
        for (b, (s_byte, m_byte)) in share.data.iter().zip(mask.iter()).enumerate() {
            masked[b] = s_byte ^ m_byte;
        }
        slots.push(UsbQuestionSlot {
            index: share.index,
            question: norm_pairs[i].0.clone(),
            masked_share_hex: hex::encode(masked),
        });
    }

    Ok(PersonalUsbRecoveryFile {
        format: "fsmp-personal-usb-recovery-v1".to_string(),
        address: clean_addr,
        relay_urls,
        threshold: 3,
        total: 5,
        kdf: format!("blake3-iter-{USB_QA_KDF_ROUNDS}"),
        salt_hex: hex::encode(salt),
        commitment_hex: hex::encode(shares[0].commitment),
        slots,
    })
}

/// Recovers a 32-byte personal master seed when at least 3 of the 5 answers match.
#[deprecated(
    note = "Deprecated in v0.7.0 due to OSINT risk; use 3-of-5 SovereignShamirShareFile kit"
)]
pub fn recover_personal_usb_recovery(
    vault: &PersonalUsbRecoveryFile,
    answers: &[UsbAnswerInput],
) -> Result<[u8; 32], RecoveryError> {
    if vault.format != "fsmp-personal-usb-recovery-v1"
        || vault.threshold != 3
        || vault.total != 5
        || vault.slots.len() != 5
    {
        return Err(RecoveryError::InvalidQuestionSet(
            "invalid personal USB recovery vault header".to_string(),
        ));
    }
    let salt: [u8; 16] = hex::decode(&vault.salt_hex)
        .map_err(|_| RecoveryError::InvalidQuestionSet("invalid saltHex".to_string()))?
        .try_into()
        .map_err(|_| RecoveryError::InvalidQuestionSet("saltHex must be 16 bytes".to_string()))?;
    let commitment: [u8; 32] = hex::decode(&vault.commitment_hex)
        .map_err(|_| RecoveryError::InvalidQuestionSet("invalid commitmentHex".to_string()))?
        .try_into()
        .map_err(|_| {
            RecoveryError::InvalidQuestionSet("commitmentHex must be 32 bytes".to_string())
        })?;

    let mut candidates: Vec<VerifiableShare> = Vec::new();
    let mut seen_indices = Vec::new();
    for ans in answers {
        if seen_indices.contains(&ans.index) {
            continue;
        }
        let norm = normalize_recovery_answer(&ans.answer);
        if norm.is_empty() {
            continue;
        }
        let Some(slot) = vault.slots.iter().find(|s| s.index == ans.index) else {
            continue;
        };
        let masked = hex::decode(&slot.masked_share_hex)
            .map_err(|_| RecoveryError::InvalidQuestionSet("invalid maskedShareHex".to_string()))?;
        if masked.len() != 32 {
            return Err(RecoveryError::InvalidQuestionSet(
                "maskedShareHex must be 32 bytes".to_string(),
            ));
        }
        let mask = derive_usb_qa_mask(&salt, slot.index, &norm);
        let data: Vec<u8> = masked.iter().zip(mask.iter()).map(|(x, m)| x ^ m).collect();
        let share_mac = compute_share_mac(&commitment, slot.index, 3, &data);
        seen_indices.push(ans.index);
        candidates.push(VerifiableShare {
            index: slot.index,
            threshold: 3,
            total: 5,
            commitment,
            data,
            share_mac,
        });
    }

    if candidates.len() < 3 {
        return Err(RecoveryError::InsufficientShares {
            need: 3,
            got: candidates.len(),
        });
    }

    for a in 0..candidates.len() {
        for b in (a + 1)..candidates.len() {
            for c in (b + 1)..candidates.len() {
                if let Ok(recovered) = recover_secret(&[
                    candidates[a].clone(),
                    candidates[b].clone(),
                    candidates[c].clone(),
                ]) {
                    if let Ok(seed) = recovered.try_into() {
                        return Ok(seed);
                    }
                }
            }
        }
    }

    Err(RecoveryError::RecoveryAnswersMismatch)
}

/// GF(2^8) multiplication with AES irreducible polynomial 0x11b.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi_bit = a & 0x80;
        a <<= 1;
        if hi_bit != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> u8 {
    debug_assert_ne!(a, 0);
    gf_pow(a, 254)
}

fn compute_commitment(secret: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-VSS-v1");
    h.update(secret);
    *h.finalize().as_bytes()
}

fn compute_share_mac(commitment: &[u8; 32], index: u8, threshold: u8, data: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-SHARE-v1");
    h.update(commitment);
    h.update(&[index, threshold]);
    h.update(data);
    *h.finalize().as_bytes()
}

/// Splits a secret into `total` verifiable Shamir shares requiring `threshold` shares to recover.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total: u8,
) -> Result<Vec<VerifiableShare>, RecoveryError> {
    if threshold < 2 || threshold > total || total == 0 || secret.is_empty() {
        return Err(RecoveryError::InvalidParams { threshold, total });
    }

    let commitment = compute_commitment(secret);
    let mut rng = rand::thread_rng();

    // Generate random polynomial coefficients per byte: coeffs[byte_idx][0..threshold]
    let mut coeffs: Vec<Vec<u8>> = Vec::with_capacity(secret.len());
    for &b in secret {
        let mut poly = vec![0u8; threshold as usize];
        poly[0] = b;
        if threshold > 1 {
            rng.fill_bytes(&mut poly[1..]);
        }
        coeffs.push(poly);
    }

    let mut shares = Vec::with_capacity(total as usize);
    for idx in 1..=total {
        let mut data = Vec::with_capacity(secret.len());
        for poly in &coeffs {
            // Horner's method evaluation at x = idx
            let mut acc = 0u8;
            for &c in poly.iter().rev() {
                acc = gf_mul(acc, idx) ^ c;
            }
            data.push(acc);
        }
        let share_mac = compute_share_mac(&commitment, idx, threshold, &data);
        shares.push(VerifiableShare {
            index: idx,
            threshold,
            total,
            commitment,
            data,
            share_mac,
        });
    }

    Ok(shares)
}

/// Recovers the original secret from at least `threshold` verifiable Shamir shares.
pub fn recover_secret(shares: &[VerifiableShare]) -> Result<Vec<u8>, RecoveryError> {
    if shares.is_empty() {
        return Err(RecoveryError::InsufficientShares { need: 2, got: 0 });
    }

    let raw_threshold = shares[0].threshold;
    let total = shares[0].total;
    if raw_threshold < 2 || total < raw_threshold {
        return Err(RecoveryError::InvalidParams {
            threshold: raw_threshold,
            total,
        });
    }
    let threshold = raw_threshold as usize;
    let commitment = shares[0].commitment;
    let secret_len = shares[0].data.len();
    if secret_len == 0 {
        return Err(RecoveryError::InvalidShareFile(
            "empty share payload".to_string(),
        ));
    }

    if shares.len() < threshold {
        return Err(RecoveryError::InsufficientShares {
            need: threshold,
            got: shares.len(),
        });
    }

    let mut seen = Vec::with_capacity(threshold);
    for s in shares.iter().take(threshold) {
        if s.threshold != raw_threshold || s.total != total || s.commitment != commitment {
            return Err(RecoveryError::CommitmentMismatch);
        }
        if s.index == 0 || seen.contains(&s.index) || s.data.len() != secret_len {
            return Err(RecoveryError::InvalidShareIndex(s.index));
        }
        let expected_mac = compute_share_mac(&commitment, s.index, s.threshold, &s.data);
        if expected_mac != s.share_mac {
            return Err(RecoveryError::CorruptedShare(s.index));
        }
        seen.push(s.index);
    }

    let active = &shares[..threshold];
    let mut recovered = vec![0u8; secret_len];

    // Precompute Lagrange basis polynomials evaluated at x = 0: l_j(0) = prod_{m != j} x_m / (x_m ^ x_j)
    let mut lagrange = vec![0u8; threshold];
    for (j, sj) in active.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (m, sm) in active.iter().enumerate() {
            if m != j {
                num = gf_mul(num, sm.index);
                den = gf_mul(den, sm.index ^ sj.index);
            }
        }
        lagrange[j] = gf_mul(num, gf_inv(den));
    }

    for byte_i in 0..secret_len {
        let mut val = 0u8;
        for (j, sj) in active.iter().enumerate() {
            val ^= gf_mul(sj.data[byte_i], lagrange[j]);
        }
        recovered[byte_i] = val;
    }

    if compute_commitment(&recovered) != commitment {
        return Err(RecoveryError::CommitmentMismatch);
    }

    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_and_recovers_3_of_5_and_2_of_3() {
        let master_seed = [0xA5u8; 32];
        let shares = split_secret(&master_seed, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        // Recover with shares #1, #3, #5
        let subset = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
        let rec = recover_secret(&subset).unwrap();
        assert_eq!(rec, master_seed);

        // Model B 2-of-3 trustee recovery
        let trustee_shares = split_secret(&master_seed, 2, 3).unwrap();
        let rec_b =
            recover_secret(&[trustee_shares[1].clone(), trustee_shares[2].clone()]).unwrap();
        assert_eq!(rec_b, master_seed);
    }

    #[test]
    fn detects_corrupted_share() {
        let secret = b"sovereign-master-key-material-32";
        let mut shares = split_secret(secret, 2, 3).unwrap();
        shares[1].data[0] ^= 0xff;
        let err = recover_secret(&shares[..2]).unwrap_err();
        assert!(matches!(err, RecoveryError::CorruptedShare(2)));
    }

    #[test]
    #[allow(deprecated)]
    fn normalizes_answers_and_recovers_3_of_5_personal_usb_vault() {
        assert_eq!(normalize_recovery_answer("02-123 456"), "02123456");
        assert_eq!(
            normalize_recovery_answer("Città Studi, 12!"),
            "cittastudi12"
        );

        let seed = [0x42u8; 32];
        let qa = vec![
            UsbQuestionInput {
                question: "Primo numero della tua ragazza?".to_string(),
                answer: "02-123 456".to_string(),
            },
            UsbQuestionInput {
                question: "Quartiere di nascita?".to_string(),
                answer: "Città Studi, 12!".to_string(),
            },
            UsbQuestionInput {
                question: "Nome primo cane?".to_string(),
                answer: "Fido".to_string(),
            },
            UsbQuestionInput {
                question: "Piatto preferito?".to_string(),
                answer: "Carbonara".to_string(),
            },
            UsbQuestionInput {
                question: "Prima auto?".to_string(),
                answer: "Panda 750".to_string(),
            },
        ];

        assert!(matches!(
            create_personal_usb_recovery(
                "invalid-not-fsmp",
                &seed,
                vec!["https://fsmp.acme.example".to_string()],
                &qa,
            ),
            Err(RecoveryError::PersonalAddressRequired)
        ));

        let vault = create_personal_usb_recovery(
            "alice.smith@celeste-aaaa.fsmp",
            &seed,
            vec!["https://fsmp.acme.example".to_string()],
            &qa,
        )
        .unwrap();

        // Exactly 3 answers with different formatting/punctuation/accents succeed
        let rec_3 = recover_personal_usb_recovery(
            &vault,
            &[
                UsbAnswerInput {
                    index: 1,
                    answer: "02123456".to_string(),
                },
                UsbAnswerInput {
                    index: 2,
                    answer: "citta studi 12".to_string(),
                },
                UsbAnswerInput {
                    index: 5,
                    answer: "panda-750".to_string(),
                },
            ],
        )
        .unwrap();
        assert_eq!(rec_3, seed);

        // 5 submitted answers where 2 are wrong still unlock from the 3 right ones
        let rec_mixed = recover_personal_usb_recovery(
            &vault,
            &[
                UsbAnswerInput {
                    index: 1,
                    answer: "sbagliata1".to_string(),
                },
                UsbAnswerInput {
                    index: 2,
                    answer: "cittastudi12".to_string(),
                },
                UsbAnswerInput {
                    index: 3,
                    answer: "FIDO".to_string(),
                },
                UsbAnswerInput {
                    index: 4,
                    answer: "sbagliata4".to_string(),
                },
                UsbAnswerInput {
                    index: 5,
                    answer: "panda750".to_string(),
                },
            ],
        )
        .unwrap();
        assert_eq!(rec_mixed, seed);

        // Only 2 right answers + 1 wrong must fail
        let err = recover_personal_usb_recovery(
            &vault,
            &[
                UsbAnswerInput {
                    index: 1,
                    answer: "02123456".to_string(),
                },
                UsbAnswerInput {
                    index: 2,
                    answer: "cittastudi12".to_string(),
                },
                UsbAnswerInput {
                    index: 3,
                    answer: "errore".to_string(),
                },
            ],
        )
        .unwrap_err();
        assert!(matches!(err, RecoveryError::RecoveryAnswersMismatch));
    }

    #[test]
    fn exports_and_recovers_unified_shamir_kit_for_personal_and_org() {
        let personal_seed = [0x5Cu8; 32];
        let personal_kit = export_shamir_share_kit(
            "personal",
            "alice.smith@celeste-aaaa.fsmp",
            &personal_seed,
            vec!["https://fsmp.acme.example/".to_string()],
            3,
            5,
        )
        .unwrap();
        assert_eq!(personal_kit.len(), 5);
        assert_eq!(
            personal_kit[0].0,
            "alice.smith_celeste-aaaa.fsmp-share-1-of-5.fsmp-share"
        );

        let subset = vec![
            personal_kit[0].1.clone(),
            personal_kit[2].1.clone(),
            personal_kit[4].1.clone(),
        ];
        let (target, relays, recovered) = recover_from_shamir_share_files(&subset).unwrap();
        assert_eq!(target, "alice.smith@celeste-aaaa.fsmp");
        assert_eq!(relays, vec!["https://fsmp.acme.example".to_string()]);
        assert_eq!(recovered, personal_seed);

        // Legacy v1 org share file seamlessly upgrades via parse_any_shamir_share_json
        let org_seed = [0x9Au8; 32];
        let org_shares = split_secret(&org_seed, 3, 5).unwrap();
        let legacy_files: Vec<SovereignShamirShareFile> = org_shares[..3]
            .iter()
            .map(|s| {
                let v1 = OrgShamirShareFile {
                    format: "fsmp-org-shamir-share-v1".to_string(),
                    org: "acme".to_string(),
                    relay_url: "https://fsmp.acme.example".to_string(),
                    share_index: s.index,
                    threshold: s.threshold,
                    total: s.total,
                    share: s.clone(),
                };
                parse_any_shamir_share_json(&serde_json::to_string(&v1).unwrap()).unwrap()
            })
            .collect();
        let (org_target, _, org_rec) = recover_from_shamir_share_files(&legacy_files).unwrap();
        assert_eq!(org_target, "acme");
        assert_eq!(org_rec, org_seed);
    }

    #[test]
    fn shamir_rejects_degenerate_threshold_duplicates_and_metadata_mismatch() {
        let seed = [0x11u8; 32];
        assert!(matches!(
            split_secret(&seed, 0, 3),
            Err(RecoveryError::InvalidParams { .. })
        ));
        assert!(matches!(
            split_secret(&seed, 1, 3),
            Err(RecoveryError::InvalidParams { .. })
        ));

        let mut shares = split_secret(&seed, 2, 3).unwrap();
        // Zero threshold in share rejected
        let mut zero_t = shares[0].clone();
        zero_t.threshold = 0;
        assert!(matches!(
            recover_secret(&[zero_t, shares[1].clone()]),
            Err(RecoveryError::InvalidParams { .. })
        ));

        // Duplicate index rejected
        assert!(matches!(
            recover_secret(&[shares[0].clone(), shares[0].clone()]),
            Err(RecoveryError::InvalidShareIndex(1))
        ));

        // Mismatched commitment across active shares rejected
        shares[1].commitment[0] ^= 0xff;
        assert!(matches!(
            recover_secret(&shares[..2]),
            Err(RecoveryError::CommitmentMismatch)
        ));
    }
}
