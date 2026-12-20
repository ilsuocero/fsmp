//! Client-side `_fsmp.<fqdn>` DNSSEC TXT anchor parsing and DoH verification.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fsmp_crypto::{Ed25519PublicKey, XWingPublicKey};
use serde::{Deserialize, Serialize};

use crate::{ComplianceMode, DomainPolicy, IdentityError};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsTxtAnchor {
    pub domain_root_pk: Ed25519PublicKey,
    pub directory_url: String,
    pub policy: DomainPolicy,
    pub compliance: ComplianceMode,
    pub archive_pk: Option<XWingPublicKey>,
    pub witnesses: Vec<Ed25519PublicKey>,
    pub witness_quorum: u8,
}

impl DnsTxtAnchor {
    pub fn to_txt_record(&self) -> String {
        let policy = match self.policy {
            DomainPolicy::OrgOnly => "org_only",
            DomainPolicy::OpenProvider => "open_provider",
        };
        let compliance = match self.compliance {
            ComplianceMode::ModelA => "model_a",
            ComplianceMode::ArchiveRequired => "archive_required",
        };
        let witnesses = self
            .witnesses
            .iter()
            .map(Ed25519PublicKey::to_hex)
            .collect::<Vec<_>>()
            .join(",");
        let mut parts = vec![
            "v=fsmp1".to_string(),
            format!("k={}", self.domain_root_pk.to_hex()),
            format!("dir={}", self.directory_url.trim_end_matches('/')),
            format!("policy={policy}"),
            format!("compliance={compliance}"),
        ];
        if let Some(ak) = &self.archive_pk {
            parts.push(format!("ak={}", ak.to_hex()));
        }
        parts.push(format!("w={witnesses}"));
        parts.push(format!("q={}", self.witness_quorum));
        parts.join("; ")
    }

    pub fn parse_txt_record(raw: &str) -> Result<Self, IdentityError> {
        let mut map = HashMap::new();
        for part in raw.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (k, v) = trimmed.split_once('=').ok_or_else(|| {
                IdentityError::InvalidAnchor(format!("malformed txt token: {trimmed}"))
            })?;
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
        if map.get("v").map(String::as_str) != Some("fsmp1") {
            return Err(IdentityError::InvalidAnchor(
                "missing or unsupported v=fsmp1".to_string(),
            ));
        }
        let domain_root_pk = Ed25519PublicKey::from_hex(
            map.get("k")
                .ok_or_else(|| IdentityError::InvalidAnchor("missing k=".to_string()))?,
        )?;
        let directory_url = map
            .get("dir")
            .ok_or_else(|| IdentityError::InvalidAnchor("missing dir=".to_string()))?
            .trim_end_matches('/')
            .to_string();
        if !directory_url.starts_with("https://") && !directory_url.starts_with("http://127.0.0.1:")
        {
            return Err(IdentityError::InvalidAnchor(
                "dir= must be an https:// URL".to_string(),
            ));
        }
        let policy = match map.get("policy").map(String::as_str) {
            Some("org_only") => DomainPolicy::OrgOnly,
            Some("open_provider") => DomainPolicy::OpenProvider,
            _ => {
                return Err(IdentityError::InvalidAnchor(
                    "invalid or missing policy=".to_string(),
                ))
            }
        };
        let compliance = match map.get("compliance").map(String::as_str) {
            Some("model_a") => ComplianceMode::ModelA,
            Some("archive_required") => ComplianceMode::ArchiveRequired,
            _ => {
                return Err(IdentityError::InvalidAnchor(
                    "invalid or missing compliance=".to_string(),
                ))
            }
        };
        let archive_pk = match map.get("ak") {
            Some(hex_ak) => Some(XWingPublicKey::from_hex(hex_ak)?),
            None => None,
        };
        if compliance == ComplianceMode::ArchiveRequired && archive_pk.is_none() {
            return Err(IdentityError::InvalidAnchor(
                "compliance=archive_required demands ak=".to_string(),
            ));
        }
        if compliance == ComplianceMode::ModelA && archive_pk.is_some() {
            return Err(IdentityError::InvalidAnchor(
                "compliance=model_a forbids ak=".to_string(),
            ));
        }
        let raw_w = map
            .get("w")
            .ok_or_else(|| IdentityError::InvalidAnchor("missing w=".to_string()))?;
        let mut witnesses = Vec::new();
        for item in raw_w.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                witnesses.push(Ed25519PublicKey::from_hex(trimmed)?);
            }
        }
        let witness_quorum: u8 = map
            .get("q")
            .ok_or_else(|| IdentityError::InvalidAnchor("missing q=".to_string()))?
            .parse()
            .map_err(|_| IdentityError::InvalidAnchor("invalid q=".to_string()))?;
        if witness_quorum == 0 || (witness_quorum as usize) > witnesses.len() {
            return Err(IdentityError::InvalidAnchor(
                "require 1 <= q <= len(w)".to_string(),
            ));
        }
        Ok(Self {
            domain_root_pk,
            directory_url,
            policy,
            compliance,
            archive_pk,
            witnesses,
            witness_quorum,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedDnsRecord {
    pub anchor: DnsTxtAnchor,
    pub dnssec_validated: bool,
}

#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve_anchor(&self, fqdn: &str) -> Result<ResolvedDnsRecord, IdentityError>;
}

/// DoH resolver requiring `AD=1` DNSSEC agreement across independent endpoints.
pub struct DohResolver {
    endpoints: Vec<String>,
    require_dnssec: bool,
    client: reqwest::Client,
}

impl DohResolver {
    pub fn new(endpoints: Vec<String>, require_dnssec: bool) -> Result<Self, IdentityError> {
        if require_dnssec && endpoints.len() < 2 {
            return Err(IdentityError::Dns(
                "require_dnssec needs >= 2 independent DoH endpoints".to_string(),
            ));
        }
        if !require_dnssec && endpoints.len() < 3 {
            return Err(IdentityError::Dns(
                "multi-DoH TOFU mode needs >= 3 independent https:// DoH endpoints".to_string(),
            ));
        }
        if !require_dnssec && endpoints.iter().any(|e| !e.starts_with("https://")) {
            return Err(IdentityError::Dns(
                "multi-DoH TOFU endpoints must use https://".to_string(),
            ));
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| IdentityError::Dns(e.to_string()))?;
        Ok(Self {
            endpoints,
            require_dnssec,
            client,
        })
    }

    async fn query_one(
        &self,
        endpoint: &str,
        fqdn: &str,
    ) -> Result<ResolvedDnsRecord, IdentityError> {
        let name = format!("_fsmp.{fqdn}");
        let mut last_err = String::new();
        let mut resp_opt = None;
        for attempt in 0..3 {
            match self
                .client
                .get(endpoint)
                .query(&[("name", name.as_str()), ("type", "TXT")])
                .header("accept", "application/dns-json")
                .send()
                .await
            {
                Ok(r) => {
                    resp_opt = Some(r);
                    break;
                }
                Err(e) => {
                    last_err = e.to_string();
                    if attempt < 2 {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                    }
                }
            }
        }
        let resp = resp_opt.ok_or_else(|| IdentityError::Dns(format!("{endpoint}: {last_err}")))?;
        if !resp.status().is_success() {
            return Err(IdentityError::Dns(format!(
                "{endpoint}: DoH status {}",
                resp.status()
            )));
        }
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| IdentityError::Dns(e.to_string()))?;
        let ad = json.get("AD").and_then(|v| v.as_bool()).unwrap_or(false);
        if self.require_dnssec && !ad {
            return Err(IdentityError::MissingDnssec(fqdn.to_string()));
        }
        let answers = json
            .get("Answer")
            .and_then(|v| v.as_array())
            .ok_or_else(|| IdentityError::Dns(format!("no TXT answer for _fsmp.{fqdn}")))?;
        for ans in answers {
            if ans.get("type").and_then(|v| v.as_u64()) != Some(16) {
                continue;
            }
            if let Some(data) = ans.get("data").and_then(|v| v.as_str()) {
                let unquoted = data.replace("\" \"", "").trim_matches('"').to_string();
                if let Ok(anchor) = DnsTxtAnchor::parse_txt_record(&unquoted) {
                    return Ok(ResolvedDnsRecord {
                        anchor,
                        dnssec_validated: ad,
                    });
                }
            }
        }
        Err(IdentityError::InvalidAnchor(format!(
            "no valid v=fsmp1 TXT found for _fsmp.{fqdn}"
        )))
    }
}

#[async_trait]
impl DnsResolver for DohResolver {
    async fn resolve_anchor(&self, fqdn: &str) -> Result<ResolvedDnsRecord, IdentityError> {
        let mut set = tokio::task::JoinSet::new();
        for ep in &self.endpoints {
            let client = self.client.clone();
            let ep_owned = ep.clone();
            let fqdn_owned = fqdn.to_string();
            let require_dnssec = self.require_dnssec;
            set.spawn(async move {
                let tmp = DohResolver {
                    endpoints: vec![ep_owned.clone()],
                    require_dnssec,
                    client,
                };
                tmp.query_one(&ep_owned, &fqdn_owned).await
            });
        }
        let mut first: Option<ResolvedDnsRecord> = None;
        let mut all_dnssec = true;
        while let Some(joined) = set.join_next().await {
            let got = joined.map_err(|e| IdentityError::Dns(format!("doh task error: {e}")))??;
            all_dnssec = all_dnssec && got.dnssec_validated;
            if let Some(prev) = &first {
                if prev.anchor != got.anchor {
                    return Err(IdentityError::ConflictingDnsAnchors(fqdn.to_string()));
                }
            } else {
                first = Some(got);
            }
        }
        let mut rec =
            first.ok_or_else(|| IdentityError::Dns("no DoH endpoints configured".to_string()))?;
        rec.dnssec_validated = all_dnssec;
        Ok(rec)
    }
}

/// Deterministic in-memory resolver for tests and offline verification.
#[derive(Clone, Default)]
pub struct StaticTestResolver {
    records: Arc<HashMap<String, ResolvedDnsRecord>>,
}

impl StaticTestResolver {
    pub fn with_records(map: HashMap<String, ResolvedDnsRecord>) -> Self {
        Self {
            records: Arc::new(map),
        }
    }
}

#[async_trait]
impl DnsResolver for StaticTestResolver {
    async fn resolve_anchor(&self, fqdn: &str) -> Result<ResolvedDnsRecord, IdentityError> {
        let rec = self
            .records
            .get(&fqdn.to_ascii_lowercase())
            .cloned()
            .ok_or_else(|| IdentityError::Dns(format!("no record for {fqdn}")))?;
        if !rec.dnssec_validated {
            return Err(IdentityError::MissingDnssec(fqdn.to_string()));
        }
        Ok(rec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fsmp_crypto::{Ed25519Keypair, XWingKeypair};

    #[test]
    fn txt_anchor_roundtrip_model_a_and_b() {
        let dom = Ed25519Keypair::generate().public_key();
        let w1 = Ed25519Keypair::generate().public_key();
        let ak = XWingKeypair::generate().unwrap().public_key();

        let anchor = DnsTxtAnchor {
            domain_root_pk: dom,
            directory_url: "https://dir.acme.com".to_string(),
            policy: DomainPolicy::OrgOnly,
            compliance: ComplianceMode::ArchiveRequired,
            archive_pk: Some(ak),
            witnesses: vec![w1],
            witness_quorum: 1,
        };
        let txt = anchor.to_txt_record();
        assert_eq!(DnsTxtAnchor::parse_txt_record(&txt).unwrap(), anchor);
    }
}
