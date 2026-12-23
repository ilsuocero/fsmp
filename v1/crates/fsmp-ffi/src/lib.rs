//! Standard C-ABI (`cdylib` / `staticlib`) bindings for the FSMP 0.11.1 Protocol SDK.
//!
//! Every exported function returns heap-allocated UTF-8 JSON strings (`{"ok":true,...}`
//! or `{"ok":false,"error":"..."}`) that callers MUST release with `fsmp_string_free`.
//! Panics are strictly caught at every boundary so Rust never unwinds into C/C++/Swift/Kotlin.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_client::{
    attachments::OutboundAttachment, FsmpClient, OpenRegisterRequest, OutboundMailRequest,
};
use fsmp_crypto::{
    build_totp_otpauth_uri, generate_totp_secret_b32, verify_totp_step, DEFAULT_POW_BITS,
    DEFAULT_POW_M_KIB, DEFAULT_POW_T_COST,
};
use serde::Deserialize;
use tokio::runtime::Runtime;

pub struct FsmpClientHandle {
    client: FsmpClient,
    runtime: Runtime,
}

fn to_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => CString::new("{\"ok\":false,\"error\":\"interior nul byte\"}")
            .map(CString::into_raw)
            .unwrap_or(std::ptr::null_mut()),
    }
}

fn json_ok(val: serde_json::Value) -> *mut c_char {
    let mut obj = match val {
        serde_json::Value::Object(m) => m,
        other => {
            let mut m = serde_json::Map::new();
            m.insert("data".to_string(), other);
            m
        }
    };
    obj.insert("ok".to_string(), serde_json::Value::Bool(true));
    to_c_string(serde_json::Value::Object(obj).to_string())
}

fn json_err(msg: &str) -> *mut c_char {
    to_c_string(serde_json::json!({ "ok": false, "error": msg }).to_string())
}

unsafe fn read_cstr<'a>(ptr: *const c_char, name: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("null pointer for {name}"));
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|_| format!("invalid UTF-8 for {name}"))
}

unsafe fn read_opt_cstr<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        None
    } else {
        CStr::from_ptr(ptr).to_str().ok().filter(|s| !s.is_empty())
    }
}

fn run_json<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> Result<serde_json::Value, String>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(v)) => json_ok(v),
        Ok(Err(e)) => json_err(&e),
        Err(_) => json_err("internal panic trapped at FFI boundary"),
    }
}

/// Returns the FSMP C-ABI major version (currently `1`).
#[no_mangle]
pub extern "C" fn fsmp_abi_version() -> u32 {
    1
}

/// Returns the library version string (caller must free with `fsmp_string_free`).
#[no_mangle]
pub extern "C" fn fsmp_version() -> *mut c_char {
    to_c_string(FsmpClient::version().to_string())
}

/// Releases a UTF-8 string previously returned by any `fsmp_*` function.
///
/// # Safety
/// `ptr` must be either null or a pointer returned by a `fsmp_*` function that has not yet been freed.
#[no_mangle]
pub unsafe extern "C" fn fsmp_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

/// Validates an address strictly against the `.fsmp.alt` grammar (fail-closed).
///
/// # Safety
/// `address` must be a valid NUL-terminated UTF-8 string or null.
#[no_mangle]
pub unsafe extern "C" fn fsmp_validate_address(address: *const c_char) -> *mut c_char {
    run_json(|| {
        let addr = read_cstr(address, "address")?;
        let info = FsmpClient::validate_address(addr)?;
        serde_json::to_value(info).map_err(|e| e.to_string())
    })
}

/// Opens (or initializes) an encrypted local FSMP client store.
///
/// # Safety
/// All non-null pointers must be valid NUL-terminated UTF-8 strings; `err_out`, if non-null,
/// must point to a writable `*mut c_char` slot (caller frees any error string with `fsmp_string_free`).
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_open(
    data_dir: *const c_char,
    passphrase: *const c_char,
    allow_local: bool,
    strict_dnssec: bool,
    err_out: *mut *mut c_char,
) -> *mut FsmpClientHandle {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let dir = read_cstr(data_dir, "data_dir")?;
        let pass = read_cstr(passphrase, "passphrase")?;
        let client = FsmpClient::open(dir, pass, allow_local, strict_dnssec)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        Ok::<FsmpClientHandle, String>(FsmpClientHandle { client, runtime })
    }));
    match res {
        Ok(Ok(handle)) => Box::into_raw(Box::new(handle)),
        Ok(Err(msg)) => {
            if !err_out.is_null() {
                *err_out = to_c_string(msg);
            }
            std::ptr::null_mut()
        }
        Err(_) => {
            if !err_out.is_null() {
                *err_out = to_c_string("internal panic in fsmp_client_open".to_string());
            }
            std::ptr::null_mut()
        }
    }
}

/// Closes and frees an `FsmpClientHandle`.
///
/// # Safety
/// `handle` must be either null or a live pointer returned by `fsmp_client_open`.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_close(handle: *mut FsmpClientHandle) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Creates a domain-less self-certifying account and returns `{ ok, address, contact_card_uri }`.
///
/// # Safety
/// `handle` must be a valid pointer from `fsmp_client_open`; string pointers must be valid UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_create_self_certifying(
    handle: *mut FsmpClientHandle,
    local_part: *const c_char,
    hint: *const c_char,
    dropbox_url: *const c_char,
    ohttp_url: *const c_char,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let local = read_cstr(local_part, "local_part")?;
        let hint_opt = read_opt_cstr(hint);
        let dbx = read_cstr(dropbox_url, "dropbox_url")?;
        let ohttp = read_cstr(ohttp_url, "ohttp_url")?;
        let (address, uri) = h
            .client
            .create_self_certifying_account(local, hint_opt, dbx, ohttp)?;
        Ok(serde_json::json!({ "address": address, "contact_card_uri": uri }))
    })
}

/// Registers an `open_provider` account from a JSON `OpenRegisterRequest`.
///
/// # Safety
/// `handle` must be valid; `req_json` must be a valid NUL-terminated UTF-8 JSON string.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_register_open_json(
    handle: *mut FsmpClientHandle,
    req_json: *const c_char,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let raw = read_cstr(req_json, "req_json")?;
        let req: OpenRegisterRequest = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        let summary = h.runtime.block_on(h.client.register_open_account(&req))?;
        serde_json::to_value(summary).map_err(|e| e.to_string())
    })
}

/// Lists all accounts in the local encrypted vault.
///
/// # Safety
/// `handle` must be a valid pointer from `fsmp_client_open`.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_list_accounts_json(
    handle: *mut FsmpClientHandle,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let accounts = h.client.list_accounts()?;
        Ok(serde_json::json!({ "accounts": accounts }))
    })
}

/// Imports a verified self-certifying `ContactCard` URI into an account's encrypted vault.
///
/// # Safety
/// `handle`, `account`, and `card_uri` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_import_contact_card(
    handle: *mut FsmpClientHandle,
    account: *const c_char,
    card_uri: *const c_char,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let acct = read_cstr(account, "account")?;
        let uri = read_cstr(card_uri, "card_uri")?;
        let imported = h.client.import_contact_card(acct, uri)?;
        Ok(serde_json::json!({ "address": imported }))
    })
}

#[derive(Debug, Deserialize)]
struct FfiAttachment {
    filename: String,
    mime_type: String,
    bytes_b64: String,
}

#[derive(Debug, Deserialize)]
struct FfiSendReq {
    account: String,
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    #[serde(default)]
    bcc: Vec<String>,
    subject: String,
    #[serde(default)]
    in_reply_to: Option<String>,
    #[serde(default)]
    references: Vec<String>,
    text_plain: String,
    #[serde(default)]
    text_html: Option<String>,
    #[serde(default)]
    attachments: Vec<FfiAttachment>,
    #[serde(default)]
    pow_m_kib: Option<u32>,
    #[serde(default)]
    pow_t_cost: Option<u32>,
    #[serde(default)]
    pow_bits: Option<u8>,
}

/// Seals and sends an E2EE message via OHTTP from a JSON payload.
///
/// # Safety
/// `handle` and `req_json` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_send_json(
    handle: *mut FsmpClientHandle,
    req_json: *const c_char,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let raw = read_cstr(req_json, "req_json")?;
        let f: FfiSendReq = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        let mut atts = Vec::with_capacity(f.attachments.len());
        for a in f.attachments {
            let bytes = STANDARD
                .decode(a.bytes_b64.trim())
                .map_err(|e| format!("invalid attachment base64: {e}"))?;
            atts.push(OutboundAttachment {
                filename: a.filename,
                mime_type: a.mime_type,
                bytes,
            });
        }
        let req = OutboundMailRequest {
            to: f.to,
            cc: f.cc,
            bcc: f.bcc,
            subject: f.subject,
            in_reply_to: f.in_reply_to,
            references: f.references,
            text_plain: f.text_plain,
            text_html: f.text_html,
            attachments: atts,
            blind_pass: None,
            pow_m_kib: f.pow_m_kib.unwrap_or(DEFAULT_POW_M_KIB),
            pow_t_cost: f.pow_t_cost.unwrap_or(DEFAULT_POW_T_COST),
            pow_bits: f.pow_bits.unwrap_or(DEFAULT_POW_BITS),
        };
        let (uid, frames) = h
            .runtime
            .block_on(h.client.send_message(&f.account, req, None))?;
        Ok(serde_json::json!({ "uid": uid, "frames": frames }))
    })
}

/// Polls an account's Blind Dropbox via OHTTP and persists decrypted messages.
///
/// # Safety
/// `handle` and `account` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_poll_json(
    handle: *mut FsmpClientHandle,
    account: *const c_char,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let acct = read_cstr(account, "account")?;
        let received = h.runtime.block_on(h.client.poll_account(acct, None))?;
        Ok(serde_json::json!({ "received": received }))
    })
}

/// Lists messages in a folder for an account.
///
/// # Safety
/// `handle`, `account`, and `folder` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_list_messages_json(
    handle: *mut FsmpClientHandle,
    account: *const c_char,
    folder: *const c_char,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let acct = read_cstr(account, "account")?;
        let fld = read_opt_cstr(folder).unwrap_or("INBOX");
        let messages = h.client.list_messages(acct, fld)?;
        Ok(serde_json::json!({ "messages": messages }))
    })
}

/// Reads a single decrypted message by persistent IMAP UID.
///
/// # Safety
/// `handle` and `account` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_read_message_json(
    handle: *mut FsmpClientHandle,
    account: *const c_char,
    uid: i64,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let acct = read_cstr(account, "account")?;
        let msg = h.client.read_message(acct, uid)?;
        serde_json::to_value(msg).map_err(|e| e.to_string())
    })
}

/// Moves a message to a target folder (`INBOX`, `Sent`, `Archive`, `Trash`, `Drafts`).
///
/// # Safety
/// `handle`, `account`, and `folder` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_move_message_json(
    handle: *mut FsmpClientHandle,
    account: *const c_char,
    uid: i64,
    folder: *const c_char,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let acct = read_cstr(account, "account")?;
        let fld = read_cstr(folder, "folder")?;
        let moved = h.client.move_message(acct, uid, fld)?;
        Ok(serde_json::json!({ "moved": moved }))
    })
}

/// Permanently deletes a message by persistent UID.
///
/// # Safety
/// `handle` and `account` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_delete_message_json(
    handle: *mut FsmpClientHandle,
    account: *const c_char,
    uid: i64,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let acct = read_cstr(account, "account")?;
        let deleted = h.client.delete_message(acct, uid)?;
        Ok(serde_json::json!({ "deleted": deleted }))
    })
}

/// Exports a password-encrypted sovereign account backup JSON blob.
///
/// # Safety
/// `handle`, `account`, and `password` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_export_backup_json(
    handle: *mut FsmpClientHandle,
    account: *const c_char,
    password: *const c_char,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let acct = read_cstr(account, "account")?;
        let pass = read_cstr(password, "password")?;
        let backup_json = h.client.export_backup_password(acct, pass)?;
        Ok(serde_json::json!({ "backup_json": backup_json }))
    })
}

/// Exports a passwordless 3-of-5 Feldman VSS (Shamir) sovereign backup bundle.
///
/// # Safety
/// `handle` and `account` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn fsmp_client_export_shamir_json(
    handle: *mut FsmpClientHandle,
    account: *const c_char,
) -> *mut c_char {
    run_json(|| {
        let h = handle.as_ref().ok_or("null client handle")?;
        let acct = read_cstr(account, "account")?;
        let bundle = h.client.export_backup_shamir_3of5(acct)?;
        serde_json::to_value(bundle).map_err(|e| e.to_string())
    })
}

/// Generates a fresh RFC 6238 TOTP secret and `otpauth://` URI.
///
/// # Safety
/// `fqdn` and `issuer` must be valid UTF-8 C strings (or null for default issuer).
#[no_mangle]
pub unsafe extern "C" fn fsmp_totp_generate_json(
    fqdn: *const c_char,
    issuer: *const c_char,
) -> *mut c_char {
    run_json(|| {
        let domain = read_cstr(fqdn, "fqdn")?;
        let iss = read_opt_cstr(issuer).unwrap_or("FSMP Domain Admin");
        let secret = generate_totp_secret_b32();
        let uri = build_totp_otpauth_uri(iss, domain, &secret);
        Ok(serde_json::json!({
            "secret_b32": secret.as_str(),
            "otpauth_uri": uri,
        }))
    })
}

/// Verifies a 6-digit RFC 6238 TOTP code at Unix timestamp `now_s`.
///
/// # Safety
/// `secret_b32` and `code` must be valid UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn fsmp_totp_verify_json(
    secret_b32: *const c_char,
    code: *const c_char,
    now_s: u64,
) -> *mut c_char {
    run_json(|| {
        let sec = read_cstr(secret_b32, "secret_b32")?;
        let tok = read_cstr(code, "code")?;
        let valid = verify_totp_step(sec, tok, now_s).is_ok();
        Ok(serde_json::json!({ "valid": valid }))
    })
}
