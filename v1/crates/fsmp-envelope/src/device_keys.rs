//! Per-device key hierarchy and single-use OTK state.
//!
//! Private OTKs, `K_dev_spk`, and `K_dev_sign` MUST NEVER be serialized for
//! relay synchronization or shared with other devices.

use std::collections::HashMap;

use fsmp_crypto::{derive_mailbox_id, Ed25519Keypair, XWingKeypair, XWingPublicKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::EnvelopeError;

pub const MAX_GRACE_SPKS: usize = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicOtk {
    pub otk_id: u64,
    pub xwing_pk: XWingPublicKey,
}

/// Strictly local per-device secret state (intentionally does NOT implement Serialize).
pub struct DeviceKeyState {
    pub device_id: [u8; 16],
    pub sign_kp: Ed25519Keypair,
    pub spk: XWingKeypair,
    pub grace_spks: Vec<XWingKeypair>,
    pub mailbox_id: [u8; 32],
    next_otk_id: u64,
    otks: HashMap<u64, XWingKeypair>,
}

impl DeviceKeyState {
    pub fn generate(device_id: [u8; 16]) -> Result<Self, EnvelopeError> {
        let sign_kp = Ed25519Keypair::generate();
        let spk = XWingKeypair::generate()?;
        let mailbox_id = derive_mailbox_id(&spk.public_key());
        Ok(Self {
            device_id,
            sign_kp,
            spk,
            grace_spks: Vec::new(),
            mailbox_id,
            next_otk_id: 1,
            otks: HashMap::new(),
        })
    }

    pub fn from_parts(device_id: [u8; 16], sign_kp: Ed25519Keypair, spk: XWingKeypair) -> Self {
        let mailbox_id = derive_mailbox_id(&spk.public_key());
        Self {
            device_id,
            sign_kp,
            spk,
            grace_spks: Vec::new(),
            mailbox_id,
            next_otk_id: 1,
            otks: HashMap::new(),
        }
    }

    pub fn generate_otk_batch(&mut self, count: usize) -> Result<Vec<PublicOtk>, EnvelopeError> {
        let mut batch = Vec::with_capacity(count);
        for _ in 0..count {
            let otk_id = self.next_otk_id;
            self.next_otk_id = self.next_otk_id.saturating_add(1);
            let kp = XWingKeypair::generate()?;
            let pk = kp.public_key();
            self.otks.insert(otk_id, kp);
            batch.push(PublicOtk {
                otk_id,
                xwing_pk: pk,
            });
        }
        Ok(batch)
    }

    pub fn otk_count(&self) -> usize {
        self.otks.len()
    }

    pub fn has_otk(&self, otk_id: u64) -> bool {
        self.otks.contains_key(&otk_id)
    }

    pub fn peek_otk(&self, otk_id: u64) -> Option<&XWingKeypair> {
        self.otks.get(&otk_id)
    }

    pub fn insert_otk(&mut self, otk_id: u64, kp: XWingKeypair) {
        self.otks.insert(otk_id, kp);
        if otk_id >= self.next_otk_id {
            self.next_otk_id = otk_id.saturating_add(1);
        }
    }

    /// Removes and zeroizes a single-use OTK immediately after consumption.
    pub fn take_and_consume_otk(&mut self, otk_id: u64) -> Result<XWingKeypair, EnvelopeError> {
        self.otks
            .remove(&otk_id)
            .ok_or(EnvelopeError::UnknownOtk(otk_id))
    }

    pub fn rotate_spk(&mut self) -> Result<XWingPublicKey, EnvelopeError> {
        let new_spk = XWingKeypair::generate()?;
        let old = std::mem::replace(&mut self.spk, new_spk);
        self.grace_spks.insert(0, old);
        while self.grace_spks.len() > MAX_GRACE_SPKS {
            if let Some(mut dropped) = self.grace_spks.pop() {
                dropped.zeroize();
            }
        }
        Ok(self.spk.public_key())
    }
}

impl Drop for DeviceKeyState {
    fn drop(&mut self) {
        self.spk.zeroize();
        for g in &mut self.grace_spks {
            g.zeroize();
        }
        for (_, mut kp) in self.otks.drain() {
            kp.zeroize();
        }
    }
}
