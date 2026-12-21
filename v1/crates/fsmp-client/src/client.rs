//! Ergonomic `FsmpClient` SDK wrapping encrypted vault storage, DNSSEC/KT/Witness
//! verification, OHTTP transport, PADMÉ attachments, and sovereign backups.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fsmp_crypto::{
    cbor_encode, random_bytes, Argon2Params, Ed25519Keypair, XWingKeypair, DEFAULT_POW_BITS,
    DEFAULT_POW_M_KIB, DEFAULT_POW_T_COST,
};
use fsmp_identity::{
    ContactCard, DeviceGrant, DnsResolver, DohResolver, DomainPolicy, FsmpAddress,
};
use fsmp_transport::{OhttpTransport, SsrfPolicy};
use fsmp_vault::{read_encrypted_file, write_encrypted_file, MailboxDb, StoredMessage};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    attachments::OVERFLOW_MANIFEST_MIME,
    backup::{export_password_backup, export_shamir_3of5_backup},
    config::BridgeProfile,
    outbound::{send_mail, OutboundMailRequest},
    poller::{poll_once, refill_otks_if_needed},
    types::{
        AccountSummary, AddressInfo, MessageSummary, MessageView, OpenRegisterRequest,
        ShamirBackupBundle, DEFAULT_DOH_ENDPOINTS,
    },
};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ClientAccountsStore {
    accounts: Vec<BridgeProfile>,
    #[serde(default)]
    self_card_uris: std::collections::HashMap<String, String>,
}

/// Thread-safe high-level FSMP 0.11.0 client backed by an encrypted local vault.
#[derive(Clone)]
pub struct FsmpClient {
    data_dir: PathBuf,
    vault_pass: Zeroizing<Vec<u8>>,
    allow_local: bool,
    strict_dnssec: bool,
    store: Arc<Mutex<ClientAccountsStore>>,
}

impl FsmpClient {
    pub fn version() -> &'static str {
        env!("CARGO_PKG_VERSION")
    }

    pub fn validate_address(raw: &str) -> Result<AddressInfo, String> {
        let parsed = FsmpAddress::parse(raw).map_err(|e| e.to_string())?;
        let (kind, fqdn) = match &parsed {
            FsmpAddress::DomainAnchored { fqdn, .. } => ("domain_anchored", Some(fqdn.clone())),
            FsmpAddress::SelfCertifying { .. } => ("self_certifying", None),
        };
        Ok(AddressInfo {
            canonical: parsed.canonical(),
            kind: kind.to_string(),
            fqdn,
        })
    }

    pub fn open(
        data_dir: impl AsRef<Path>,
        passphrase: &str,
        allow_local: bool,
        strict_dnssec: bool,
    ) -> Result<Self, String> {
        let dir = data_dir.as_ref().to_path_buf();
        if passphrase.trim().len() < 4 {
            return Err("vault passphrase must be at least 4 characters".to_string());
        }
        std::fs::create_dir_all(dir.join("roots")).map_err(|e| e.to_string())?;
        let vault_pass = Zeroizing::new(passphrase.as_bytes().to_vec());
        let accounts_path = dir.join("accounts.vault");
        let store: ClientAccountsStore = if accounts_path.exists() {
            let raw = Zeroizing::new(
                read_encrypted_file(&accounts_path, &vault_pass).map_err(|e| e.to_string())?,
            );
            serde_json::from_slice(&raw).map_err(|e| e.to_string())?
        } else {
            ClientAccountsStore::default()
        };
        Ok(Self {
            data_dir: dir,
            vault_pass,
            allow_local,
            strict_dnssec,
            store: Arc::new(Mutex::new(store)),
        })
    }

    fn account_hash(address: &str) -> String {
        let h = blake3::hash(address.trim().to_ascii_lowercase().as_bytes());
        hex::encode(&h.as_bytes()[..8])
    }

    fn save_store(&self, store: &ClientAccountsStore) -> Result<(), String> {
        let path = self.data_dir.join("accounts.vault");
        let json = Zeroizing::new(serde_json::to_vec(store).map_err(|e| e.to_string())?);
        write_encrypted_file(&path, &self.vault_pass, Argon2Params::production(), &json)
            .map_err(|e| e.to_string())
    }

    fn save_root(&self, address: &str, kp: &Ed25519Keypair) -> Result<(), String> {
        let path = self
            .data_dir
            .join("roots")
            .join(format!("{}.root", Self::account_hash(address)));
        let json = Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({
                "address": address,
                "user_root_seed_hex": hex::encode(kp.seed_bytes()),
            }))
            .map_err(|e| e.to_string())?,
        );
        write_encrypted_file(&path, &self.vault_pass, Argon2Params::production(), &json)
            .map_err(|e| e.to_string())
    }

    fn load_root(&self, address: &str) -> Result<Ed25519Keypair, String> {
        let path = self
            .data_dir
            .join("roots")
            .join(format!("{}.root", Self::account_hash(address)));
        let raw = Zeroizing::new(
            read_encrypted_file(&path, &self.vault_pass).map_err(|e| e.to_string())?,
        );
        let val: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        let seed_hex = val["user_root_seed_hex"]
            .as_str()
            .ok_or("missing user_root_seed_hex")?;
        let seed_vec = Zeroizing::new(hex::decode(seed_hex.trim()).map_err(|e| e.to_string())?);
        let seed: [u8; 32] = seed_vec
            .as_slice()
            .try_into()
            .map_err(|_| "invalid seed length")?;
        Ok(Ed25519Keypair::from_seed(seed))
    }

    fn find_profile(&self, address: &str) -> Result<BridgeProfile, String> {
        let g = self.store.lock().map_err(|_| "lock poisoned")?;
        g.accounts
            .iter()
            .find(|a| a.address.eq_ignore_ascii_case(address.trim()))
            .cloned()
            .ok_or_else(|| "account not found".to_string())
    }

    fn open_db(&self, prof: &BridgeProfile) -> Result<MailboxDb, String> {
        let path = self
            .data_dir
            .join(format!("db_{}.sqlite", Self::account_hash(&prof.address)));
        let mk = prof.vault_master_key().map_err(|e| e.to_string())?;
        MailboxDb::open(&path, &mk).map_err(|e| e.to_string())
    }

    fn ssrf(&self) -> SsrfPolicy {
        if self.allow_local {
            SsrfPolicy::for_local_tests()
        } else {
            SsrfPolicy::default()
        }
    }

    fn to_summary(p: &BridgeProfile) -> AccountSummary {
        AccountSummary {
            address: p.address.clone(),
            dropbox_url: p.dropbox_url.clone(),
            ohttp_relay_url: p.ohttp_relay_url.clone(),
            directory_url: p.directory_url.clone(),
            domain_policy: p.domain_policy.map(|pol| match pol {
                DomainPolicy::OrgOnly => "org_only".to_string(),
                DomainPolicy::OpenProvider => "open_provider".to_string(),
            }),
            local_password: p.local_password.clone(),
        }
    }

    pub fn list_accounts(&self) -> Result<Vec<AccountSummary>, String> {
        let g = self.store.lock().map_err(|_| "lock poisoned")?;
        Ok(g.accounts.iter().map(Self::to_summary).collect())
    }

    /// Creates a domain-less self-certifying account and returns `(address, contact_card_uri)`.
    pub fn create_self_certifying_account(
        &self,
        local_part: &str,
        hint: Option<&str>,
        dropbox_url: &str,
        ohttp_url: &str,
    ) -> Result<(String, String), String> {
        let now = fsmp_transport::unix_now_s();
        let user_root = Ed25519Keypair::generate();
        let dev_sign = Ed25519Keypair::generate();
        let dev_spk = XWingKeypair::generate().map_err(|e| e.to_string())?;
        let dev_id = random_bytes::<16>();
        let grant = DeviceGrant::issue(
            &user_root,
            dev_id,
            dev_sign.public_key(),
            dev_spk.public_key(),
            dropbox_url.to_string(),
            now,
            now + 365 * 86_400,
        )
        .map_err(|e| e.to_string())?;
        let card = ContactCard::issue(
            &user_root,
            local_part,
            hint,
            vec![grant.clone()],
            vec![dropbox_url.to_string()],
            now,
            now + 365 * 86_400,
        )
        .map_err(|e| e.to_string())?;
        let uri = card.to_uri().map_err(|e| e.to_string())?;
        self.save_root(&card.address, &user_root)?;
        let prof = BridgeProfile {
            address: card.address.clone(),
            device_id: dev_id,
            user_root_pk: user_root.public_key(),
            device_sign_seed_hex: hex::encode(dev_sign.seed_bytes()),
            device_spk_sk_hex: hex::encode(&*dev_spk.to_secret_bytes()),
            device_grant: grant,
            membership_attestation: None,
            dropbox_url: dropbox_url.to_string(),
            ohttp_relay_url: ohttp_url.to_string(),
            directory_url: None,
            domain_policy: Some(DomainPolicy::OpenProvider),
            local_password: hex::encode(random_bytes::<12>()),
            vault_master_key_hex: hex::encode(random_bytes::<32>()),
            next_otk_id: 1,
        };
        let mut g = self.store.lock().map_err(|_| "lock poisoned")?;
        g.accounts.push(prof);
        g.self_card_uris.insert(card.address.clone(), uri.clone());
        self.save_store(&g)?;
        Ok((card.address, uri))
    }

    /// Registers a sovereign `open_provider` account using a user-signed proof.
    pub async fn register_open_account(
        &self,
        req: &OpenRegisterRequest,
    ) -> Result<AccountSummary, String> {
        let parsed = FsmpAddress::parse(&req.address).map_err(|e| e.to_string())?;
        let fqdn = parsed
            .fqdn()
            .ok_or("open registration requires a domain-anchored .fsmp.alt address")?
            .to_string();
        let canonical = parsed.canonical();
        let now = fsmp_transport::unix_now_s();
        let user_root = Ed25519Keypair::generate();
        let dev_sign = Ed25519Keypair::generate();
        let dev_spk = XWingKeypair::generate().map_err(|e| e.to_string())?;
        let dev_id = random_bytes::<16>();
        let grant = DeviceGrant::issue(
            &user_root,
            dev_id,
            dev_sign.public_key(),
            dev_spk.public_key(),
            req.dropbox_url.clone(),
            now,
            now + 365 * 86_400,
        )
        .map_err(|e| e.to_string())?;
        #[derive(Serialize)]
        struct Body<'a> {
            tag: &'static str,
            fqdn: &'a str,
            address: &'a str,
            user_root_pk: &'a fsmp_crypto::Ed25519PublicKey,
            logical_time_s: u64,
        }
        let pk = user_root.public_key();
        let msg = cbor_encode(&Body {
            tag: "FSMP-V1-OPEN-REGISTER",
            fqdn: &fqdn,
            address: &canonical,
            user_root_pk: &pk,
            logical_time_s: now,
        })
        .map_err(|e| e.to_string())?;
        let client = fsmp_transport::build_http_client(15).map_err(|e| e.to_string())?;
        let resp = client
            .post(format!("{}/v1/register", req.directory_url.trim_end_matches('/')))
            .json(&serde_json::json!({ "address": canonical, "user_root_pk": pk, "devices": [grant], "logical_time_s": now, "register_sig": user_root.sign(&msg) }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("open registration failed: HTTP {}", resp.status()));
        }
        self.save_root(&canonical, &user_root)?;
        let prof = BridgeProfile {
            address: canonical.clone(),
            device_id: dev_id,
            user_root_pk: pk,
            device_sign_seed_hex: hex::encode(dev_sign.seed_bytes()),
            device_spk_sk_hex: hex::encode(&*dev_spk.to_secret_bytes()),
            device_grant: grant,
            membership_attestation: None,
            dropbox_url: req.dropbox_url.clone(),
            ohttp_relay_url: req.ohttp_url.clone(),
            directory_url: Some(req.directory_url.clone()),
            domain_policy: Some(DomainPolicy::OpenProvider),
            local_password: hex::encode(random_bytes::<12>()),
            vault_master_key_hex: hex::encode(random_bytes::<32>()),
            next_otk_id: 1,
        };
        let summary = Self::to_summary(&prof);
        let mut g = self.store.lock().map_err(|_| "lock poisoned")?;
        g.accounts
            .retain(|a| !a.address.eq_ignore_ascii_case(&canonical));
        g.accounts.push(prof);
        self.save_store(&g)?;
        Ok(summary)
    }

    pub fn import_contact_card(&self, account: &str, card_uri: &str) -> Result<String, String> {
        let prof = self.find_profile(account)?;
        let db = self.open_db(&prof)?;
        let card = ContactCard::from_uri(card_uri).map_err(|e| e.to_string())?;
        card.verify(fsmp_transport::unix_now_s())
            .map_err(|e| e.to_string())?;
        match FsmpAddress::parse(&card.address).map_err(|e| e.to_string())? {
            FsmpAddress::SelfCertifying { key_id, .. } => {
                db.put_contact_card(&key_id, &card)
                    .map_err(|e| e.to_string())?;
                Ok(card.address)
            }
            _ => Err("contact card must contain a self-certifying address".to_string()),
        }
    }

    async fn make_ohttp(&self, ohttp_url: &str) -> Result<OhttpTransport, String> {
        let ssrf = self.ssrf();
        let cfg = OhttpTransport::fetch_config(ohttp_url, ssrf)
            .await
            .map_err(|e| e.to_string())?;
        OhttpTransport::new(ohttp_url.to_string(), cfg, ssrf).map_err(|e| e.to_string())
    }

    fn default_doh(&self) -> Result<DohResolver, String> {
        let doh = DEFAULT_DOH_ENDPOINTS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        DohResolver::new(doh, self.strict_dnssec).map_err(|e| e.to_string())
    }

    pub async fn send_message(
        &self,
        account: &str,
        mut req: OutboundMailRequest,
        custom_resolver: Option<&dyn DnsResolver>,
    ) -> Result<(i64, usize), String> {
        let prof = self.find_profile(account)?;
        let dev = prof.device_state().map_err(|e| e.to_string())?;
        let db = self.open_db(&prof)?;
        if req.pow_m_kib == 0 {
            req.pow_m_kib = DEFAULT_POW_M_KIB;
        }
        if req.pow_t_cost == 0 {
            req.pow_t_cost = DEFAULT_POW_T_COST;
        }
        if req.pow_bits == 0 {
            req.pow_bits = DEFAULT_POW_BITS;
        }
        let tr = self.make_ohttp(&prof.ohttp_relay_url).await?;
        match custom_resolver {
            Some(r) => send_mail(&prof, &dev, &db, r, &tr, &req).await,
            None => send_mail(&prof, &dev, &db, &self.default_doh()?, &tr, &req).await,
        }
    }

    pub async fn poll_account(
        &self,
        account: &str,
        custom_resolver: Option<&dyn DnsResolver>,
    ) -> Result<usize, String> {
        let mut prof = self.find_profile(account)?;
        let mut dev = prof.device_state().map_err(|e| e.to_string())?;
        let db = self.open_db(&prof)?;
        let tr = self.make_ohttp(&prof.ohttp_relay_url).await?;
        if let Ok(added) = refill_otks_if_needed(&mut prof, &mut dev, &db, &tr, 16).await {
            if added > 0 {
                if let Ok(mut g) = self.store.lock() {
                    if let Some(slot) = g
                        .accounts
                        .iter_mut()
                        .find(|a| a.address.eq_ignore_ascii_case(&prof.address))
                    {
                        *slot = prof.clone();
                        let _ = self.save_store(&g);
                    }
                }
            }
        }
        match custom_resolver {
            Some(r) => poll_once(&prof, &mut dev, &db, r, &tr).await,
            None => poll_once(&prof, &mut dev, &db, &self.default_doh()?, &tr).await,
        }
    }

    pub fn list_messages(
        &self,
        account: &str,
        folder: &str,
    ) -> Result<Vec<MessageSummary>, String> {
        let prof = self.find_profile(account)?;
        let rows = self
            .open_db(&prof)?
            .list_folder(folder)
            .map_err(|e| e.to_string())?;
        Ok(rows
            .into_iter()
            .map(|(uid, m)| MessageSummary {
                uid,
                folder: m.folder,
                from: m.from,
                to: m.to,
                subject: m.subject,
                sent_at_s: m.sent_at_s,
                read: m.read,
                attachment_count: m
                    .attachments
                    .iter()
                    .filter(|a| a.mime_type != OVERFLOW_MANIFEST_MIME)
                    .count(),
            })
            .collect())
    }

    pub fn read_message(&self, account: &str, uid: i64) -> Result<MessageView, String> {
        let prof = self.find_profile(account)?;
        let db = self.open_db(&prof)?;
        let (m, _): (StoredMessage, bool) = db
            .get_message_by_uid(uid)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "message not found".to_string())?;
        let _ = db.set_read_flag(uid, true);
        Ok(MessageView {
            uid,
            folder: m.folder,
            from: m.from,
            to: m.to,
            cc: m.cc,
            subject: m.subject,
            body_text: m.body_text,
            body_html: m.body_html,
            sent_at_s: m.sent_at_s,
            read: true,
            attachments: m
                .attachments
                .iter()
                .filter(|a| a.mime_type != OVERFLOW_MANIFEST_MIME)
                .map(|a| a.filename.clone())
                .collect(),
        })
    }

    pub fn move_message(&self, account: &str, uid: i64, folder: &str) -> Result<bool, String> {
        let prof = self.find_profile(account)?;
        self.open_db(&prof)?
            .update_folder(uid, folder)
            .map_err(|e| e.to_string())
    }

    pub fn delete_message(&self, account: &str, uid: i64) -> Result<bool, String> {
        let prof = self.find_profile(account)?;
        self.open_db(&prof)?
            .delete_by_uid(uid)
            .map_err(|e| e.to_string())
    }

    pub fn export_backup_password(&self, account: &str, password: &str) -> Result<String, String> {
        let prof = self.find_profile(account)?;
        let root_kp = self.load_root(&prof.address)?;
        export_password_backup(&prof, &root_kp, password)
    }

    pub fn export_backup_shamir_3of5(&self, account: &str) -> Result<ShamirBackupBundle, String> {
        let prof = self.find_profile(account)?;
        let root_kp = self.load_root(&prof.address)?;
        export_shamir_3of5_backup(&prof, &root_kp)
    }
}
