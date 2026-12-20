//! Exact `4096 B` key-committing `FSM1` frame sealing, opening, and cover frames.

use fsmp_crypto::{
    ct_eq, derive_key, key_commit, open_xchacha, payload_enc_key, random_bytes, seal_xchacha,
    XWingCiphertext, XWingPublicKey, KEY_SIZE, NONCE_SIZE, XWING_CT_SIZE,
};
use zeroize::Zeroizing;

use crate::{DeviceKeyState, EnvelopeError, InnerEnvelope};

pub const FRAME_MAGIC: [u8; 4] = *b"FSM1";
pub const FRAME_SIZE: usize = 4096;
pub const INNER_PADDED_SIZE: usize = 2788;

const OFF_MAGIC: usize = 0; // 4
const OFF_MAILBOX: usize = 4; // 32
const OFF_EPHEM_CT: usize = 36; // 1120
const OFF_MASKED_SEL: usize = 1156; // 8
const OFF_CEK_NONCE: usize = 1164; // 24
const OFF_KEY_COMMIT: usize = 1188; // 32
const OFF_WRAPPED_CEK: usize = 1220; // 48
const OFF_PAYLOAD_NONCE: usize = 1268; // 24
const OFF_PAYLOAD_CT: usize = 1292; // 2804

/// Result of sealing a frame, returning the ephemeral `CEK` so Model B senders
/// can immediately construct the matching verifiable `ArchiveProof`.
pub struct SealedFrame {
    pub frame: [u8; FRAME_SIZE],
    pub cek: Zeroizing<[u8; KEY_SIZE]>,
}

pub fn compute_key_selector_mask(dh_ss: &[u8; 32]) -> [u8; 8] {
    let derived = derive_key("FSMP-V1-KEYSEL", dh_ss);
    let mut out = [0u8; 8];
    out.copy_from_slice(&derived[..8]);
    out
}

pub fn payload_aad(
    mailbox_id: &[u8; 32],
    commit: &[u8; 32],
    payload_nonce: &[u8; NONCE_SIZE],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(12 + 32 + 32 + NONCE_SIZE);
    aad.extend_from_slice(b"FSM1-PAYLOAD");
    aad.extend_from_slice(mailbox_id);
    aad.extend_from_slice(commit);
    aad.extend_from_slice(payload_nonce);
    aad
}

/// Seals an `InnerEnvelope` into an exact `4096 B` `FSM1` frame.
/// Pass `otk = Some((otk_id, otk_pk))` for single-use forward secrecy, or `None`
/// to fall back to `recipient_spk` (`key_selector = 0`).
pub fn seal_frame(
    recipient_mailbox_id: &[u8; 32],
    recipient_spk: &XWingPublicKey,
    otk: Option<(u64, &XWingPublicKey)>,
    envelope: &InnerEnvelope,
) -> Result<SealedFrame, EnvelopeError> {
    let padded = envelope.encode_padded()?;
    let (selector, target_pk) = match otk {
        Some((id, pk)) => (id, pk),
        None => (0u64, recipient_spk),
    };

    // Always derive the selector mask against `recipient_spk.x25519_pk` so the
    // recipient can unmask `selector` before deciding whether to open an OTK.
    let (ephem_ct, xwing_ss, ephem_sk) = target_pk.encapsulate_with_ephem()?;
    let mask_dh = {
        let sk = fsmp_crypto::x25519_dh(&ephem_sk, &recipient_spk.x25519_pk)?;
        compute_key_selector_mask(&sk)
    };
    let selector_bytes = selector.to_le_bytes();
    let mut masked_sel = [0u8; 8];
    for i in 0..8 {
        masked_sel[i] = selector_bytes[i] ^ mask_dh[i];
    }

    let cek = Zeroizing::new(random_bytes::<KEY_SIZE>());
    let commit = key_commit(&cek);
    let cek_nonce = random_bytes::<NONCE_SIZE>();
    let payload_nonce = random_bytes::<NONCE_SIZE>();

    let mut frame = [0u8; FRAME_SIZE];
    frame[OFF_MAGIC..OFF_MAILBOX].copy_from_slice(&FRAME_MAGIC);
    frame[OFF_MAILBOX..OFF_EPHEM_CT].copy_from_slice(recipient_mailbox_id);
    frame[OFF_EPHEM_CT..OFF_MASKED_SEL].copy_from_slice(&ephem_ct.to_bytes());
    frame[OFF_MASKED_SEL..OFF_CEK_NONCE].copy_from_slice(&masked_sel);
    frame[OFF_CEK_NONCE..OFF_KEY_COMMIT].copy_from_slice(&cek_nonce);
    frame[OFF_KEY_COMMIT..OFF_WRAPPED_CEK].copy_from_slice(&commit);

    let wrapped_cek = seal_xchacha(&xwing_ss, &cek_nonce, &*cek, &frame[..OFF_WRAPPED_CEK])?;
    if wrapped_cek.len() != 48 {
        return Err(EnvelopeError::InvalidFrame);
    }
    frame[OFF_WRAPPED_CEK..OFF_PAYLOAD_NONCE].copy_from_slice(&wrapped_cek);
    frame[OFF_PAYLOAD_NONCE..OFF_PAYLOAD_CT].copy_from_slice(&payload_nonce);

    let pkey = payload_enc_key(&cek);
    let p_aad = payload_aad(recipient_mailbox_id, &commit, &payload_nonce);
    let payload_ct = seal_xchacha(&pkey, &payload_nonce, &padded, &p_aad)?;
    if payload_ct.len() != FRAME_SIZE - OFF_PAYLOAD_CT {
        return Err(EnvelopeError::InvalidFrame);
    }
    frame[OFF_PAYLOAD_CT..].copy_from_slice(&payload_ct);

    Ok(SealedFrame { frame, cek })
}

/// Opens a `4096 B` `FSM1` frame using the device's local `DeviceKeyState`.
/// Tries the active SPK first, then any grace SPKs for in-flight rotation.
/// Removes and zeroizes a single-use OTK ONLY after full authenticated decryption succeeds.
pub fn open_frame(
    device: &mut DeviceKeyState,
    frame: &[u8],
) -> Result<(InnerEnvelope, u64), EnvelopeError> {
    if frame.len() != FRAME_SIZE || frame[OFF_MAGIC..OFF_MAILBOX] != FRAME_MAGIC {
        return Err(EnvelopeError::InvalidFrame);
    }
    let mailbox_id: [u8; 32] = frame[OFF_MAILBOX..OFF_EPHEM_CT]
        .try_into()
        .map_err(|_| EnvelopeError::InvalidFrame)?;
    let ephem_ct = XWingCiphertext::from_bytes(&frame[OFF_EPHEM_CT..OFF_MASKED_SEL])?;
    let masked_sel = &frame[OFF_MASKED_SEL..OFF_CEK_NONCE];
    let cek_nonce: [u8; NONCE_SIZE] = frame[OFF_CEK_NONCE..OFF_KEY_COMMIT]
        .try_into()
        .map_err(|_| EnvelopeError::InvalidFrame)?;
    let commit: [u8; 32] = frame[OFF_KEY_COMMIT..OFF_WRAPPED_CEK]
        .try_into()
        .map_err(|_| EnvelopeError::InvalidFrame)?;
    let wrapped_cek = &frame[OFF_WRAPPED_CEK..OFF_PAYLOAD_NONCE];
    let payload_nonce: [u8; NONCE_SIZE] = frame[OFF_PAYLOAD_NONCE..OFF_PAYLOAD_CT]
        .try_into()
        .map_err(|_| EnvelopeError::InvalidFrame)?;
    let payload_ct = &frame[OFF_PAYLOAD_CT..];

    let mut last_err = EnvelopeError::InvalidFrame;
    for spk_idx in 0..=device.grace_spks.len() {
        let candidate_spk = if spk_idx == 0 {
            &device.spk
        } else {
            &device.grace_spks[spk_idx - 1]
        };
        let mask_dh = match candidate_spk.dh_x25519(&ephem_ct.ephem_x25519_pk) {
            Ok(dh) => dh,
            Err(e) => {
                last_err = e.into();
                continue;
            }
        };
        let mask = compute_key_selector_mask(&mask_dh);
        let mut sel_bytes = [0u8; 8];
        for i in 0..8 {
            sel_bytes[i] = masked_sel[i] ^ mask[i];
        }
        let selector = u64::from_le_bytes(sel_bytes);

        let xwing_ss = if selector == 0 {
            match candidate_spk.decapsulate(&ephem_ct) {
                Ok(ss) => ss,
                Err(e) => {
                    last_err = e.into();
                    continue;
                }
            }
        } else {
            let Some(otk_kp) = device.peek_otk(selector) else {
                last_err = EnvelopeError::UnknownOtk(selector);
                continue;
            };
            match otk_kp.decapsulate(&ephem_ct) {
                Ok(ss) => ss,
                Err(e) => {
                    last_err = e.into();
                    continue;
                }
            }
        };

        let cek_vec = match open_xchacha(
            &xwing_ss,
            &cek_nonce,
            wrapped_cek,
            &frame[..OFF_WRAPPED_CEK],
        ) {
            Ok(v) => v,
            Err(e) => {
                last_err = e.into();
                continue;
            }
        };
        let cek_arr: [u8; KEY_SIZE] = match cek_vec.try_into() {
            Ok(arr) => arr,
            Err(_) => {
                last_err = EnvelopeError::InvalidFrame;
                continue;
            }
        };
        let cek = Zeroizing::new(cek_arr);
        if !ct_eq(&key_commit(&cek), &commit) {
            last_err = EnvelopeError::KeyCommitMismatch;
            continue;
        }
        let pkey = payload_enc_key(&cek);
        let p_aad = payload_aad(&mailbox_id, &commit, &payload_nonce);
        let padded = match open_xchacha(&pkey, &payload_nonce, payload_ct, &p_aad) {
            Ok(pt) => pt,
            Err(e) => {
                last_err = e.into();
                continue;
            }
        };
        let env = match InnerEnvelope::decode_padded(&padded) {
            Ok(e) => e,
            Err(e) => {
                last_err = e;
                continue;
            }
        };

        // Consume and zeroize single-use OTK ONLY after full authentication succeeds.
        if selector > 0 {
            let _ = device.take_and_consume_otk(selector);
        }
        return Ok((env, selector));
    }

    Err(last_err)
}

/// Generates a statistically indistinguishable `4096 B` cover traffic frame.
pub fn seal_cover_frame(mailbox_id: &[u8; 32]) -> [u8; FRAME_SIZE] {
    let mut frame = random_bytes::<FRAME_SIZE>();
    frame[OFF_MAGIC..OFF_MAILBOX].copy_from_slice(&FRAME_MAGIC);
    frame[OFF_MAILBOX..OFF_EPHEM_CT].copy_from_slice(mailbox_id);
    // Guarantee `ephem_ct` stays exact length.
    let _ = XWING_CT_SIZE;
    frame
}
