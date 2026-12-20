//! RFC 9458-style Oblivious HTTP encapsulation over X-Wing + XChaCha20-Poly1305.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    cbor_encode, derive_key, open_xchacha, random_bytes, seal_xchacha, CryptoError,
    XWingCiphertext, XWingKeypair, XWingPublicKey, NONCE_SIZE,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OhttpConfig {
    pub key_id: u8,
    pub xwing_pk: XWingPublicKey,
}

#[derive(Clone)]
pub struct OhttpKeypair {
    pub key_id: u8,
    pub xwing: XWingKeypair,
}

impl OhttpKeypair {
    pub fn generate(key_id: u8) -> Result<Self, CryptoError> {
        Ok(Self {
            key_id,
            xwing: XWingKeypair::generate()?,
        })
    }

    pub fn config(&self) -> OhttpConfig {
        OhttpConfig {
            key_id: self.key_id,
            xwing_pk: self.xwing.public_key(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OhttpInnerRequest {
    pub method: String,
    pub target_url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OhttpInnerResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OhttpSealedRequest {
    pub key_id: u8,
    pub xwing_ct: Vec<u8>,
    pub nonce: [u8; NONCE_SIZE],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OhttpSealedResponse {
    pub nonce: [u8; NONCE_SIZE],
    pub ciphertext: Vec<u8>,
}

pub struct OhttpOpenedRequest {
    pub request: OhttpInnerRequest,
    response_key: Zeroizing<[u8; 32]>,
    req_aad: Vec<u8>,
}

fn ohttp_keys(shared_secret: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let req = Zeroizing::new(derive_key("FSMP-V1-OHTTP-REQ-KEY", shared_secret));
    let resp = Zeroizing::new(derive_key("FSMP-V1-OHTTP-RESP-KEY", shared_secret));
    (req, resp)
}

pub type OhttpSealOutput = (OhttpSealedRequest, Zeroizing<[u8; 32]>, Vec<u8>);

pub fn seal_request(
    config: &OhttpConfig,
    req: &OhttpInnerRequest,
) -> Result<OhttpSealOutput, CryptoError> {
    let (ct, ss) = config.xwing_pk.encapsulate()?;
    let (req_key, resp_key) = ohttp_keys(&ss);
    let ct_bytes = ct.to_bytes().to_vec();
    let nonce = random_bytes::<NONCE_SIZE>();
    let mut aad = Vec::with_capacity(1 + ct_bytes.len());
    aad.push(config.key_id);
    aad.extend_from_slice(&ct_bytes);

    let pt = cbor_encode(req)?;
    let ciphertext = seal_xchacha(&req_key, &nonce, &pt, &aad)?;
    Ok((
        OhttpSealedRequest {
            key_id: config.key_id,
            xwing_ct: ct_bytes,
            nonce,
            ciphertext,
        },
        resp_key,
        aad,
    ))
}

pub fn open_request(
    kp: &OhttpKeypair,
    sealed: &OhttpSealedRequest,
) -> Result<OhttpOpenedRequest, CryptoError> {
    if sealed.key_id != kp.key_id {
        return Err(CryptoError::Kem("ohttp key_id mismatch".to_string()));
    }
    let ct = XWingCiphertext::from_bytes(&sealed.xwing_ct)?;
    let ss = kp.xwing.decapsulate(&ct)?;
    let (req_key, resp_key) = ohttp_keys(&ss);

    let mut aad = Vec::with_capacity(1 + sealed.xwing_ct.len());
    aad.push(sealed.key_id);
    aad.extend_from_slice(&sealed.xwing_ct);

    let pt = open_xchacha(&req_key, &sealed.nonce, &sealed.ciphertext, &aad)?;
    let request: OhttpInnerRequest =
        ciborium::from_reader(pt.as_slice()).map_err(|e| CryptoError::Encoding(e.to_string()))?;
    Ok(OhttpOpenedRequest {
        request,
        response_key: resp_key,
        req_aad: aad,
    })
}

pub fn seal_response(
    opened: &OhttpOpenedRequest,
    resp: &OhttpInnerResponse,
) -> Result<OhttpSealedResponse, CryptoError> {
    let nonce = random_bytes::<NONCE_SIZE>();
    let pt = cbor_encode(resp)?;
    let mut aad = Vec::with_capacity(b"FSM1-OHTTP-RESP".len() + opened.req_aad.len());
    aad.extend_from_slice(b"FSM1-OHTTP-RESP");
    aad.extend_from_slice(&opened.req_aad);
    let ciphertext = seal_xchacha(&opened.response_key, &nonce, &pt, &aad)?;
    Ok(OhttpSealedResponse { nonce, ciphertext })
}

pub fn open_response(
    resp_key: &[u8; 32],
    req_aad: &[u8],
    sealed: &OhttpSealedResponse,
) -> Result<OhttpInnerResponse, CryptoError> {
    let mut aad = Vec::with_capacity(b"FSM1-OHTTP-RESP".len() + req_aad.len());
    aad.extend_from_slice(b"FSM1-OHTTP-RESP");
    aad.extend_from_slice(req_aad);
    let pt = open_xchacha(resp_key, &sealed.nonce, &sealed.ciphertext, &aad)?;
    ciborium::from_reader(pt.as_slice()).map_err(|e| CryptoError::Encoding(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ohttp_roundtrip() {
        let kp = OhttpKeypair::generate(1).unwrap();
        let req = OhttpInnerRequest {
            method: "POST".to_string(),
            target_url: "https://dir.example/v1/lookup".to_string(),
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: b"{}".to_vec(),
        };
        let (sealed_req, resp_key, req_aad) = seal_request(&kp.config(), &req).unwrap();
        let opened = open_request(&kp, &sealed_req).unwrap();
        assert_eq!(opened.request, req);
        let resp = OhttpInnerResponse {
            status: 200,
            headers: vec![],
            body: b"ok".to_vec(),
        };
        let sealed_resp = seal_response(&opened, &resp).unwrap();
        let got = open_response(&resp_key, &req_aad, &sealed_resp).unwrap();
        assert_eq!(got, resp);
    }
}
