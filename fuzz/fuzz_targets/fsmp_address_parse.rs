#![no_main]
use fsmp_identity::{
    label_skeleton, parse_bridge_recipient, DomainRootClaim, EnterprisePolicy, FsmpAddress,
    FsmpDomain, MailboxClaim,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = FsmpAddress::parse(s);
        let _ = FsmpDomain::parse(s);
        let _ = parse_bridge_recipient(s);
        let _ = label_skeleton(s);
        let _ = EnterprisePolicy::from_policy_tag(s);
    }
    if let Ok(dom_claim) = serde_json::from_slice::<DomainRootClaim>(data) {
        let _ = dom_claim.verify(0);
    }
    if let Ok(mb_claim) = serde_json::from_slice::<MailboxClaim>(data) {
        let _ = mb_claim.verify_self(0);
    }
});
