#!/usr/bin/env bash
set -euo pipefail

RELAY_URL="${FSMP_RELAY_URL:-http://127.0.0.1:7700}"
ALICE_TOKEN="${FSMP_ALICE_ADMIN_TOKEN:-lab-admin-token-alice-0123456789abcdef}"
BOB_TOKEN="${FSMP_BOB_ADMIN_TOKEN:-lab-admin-token-bob-0123456789abcdef}"
ALICE_PASS="${FSMP_ALICE_LOCAL_PASSWORD:-lab-local-pass-alice-128bit}"
BOB_PASS="${FSMP_BOB_LOCAL_PASSWORD:-lab-local-pass-bob-128bit}"

export RELAY_URL ALICE_TOKEN BOB_TOKEN ALICE_PASS BOB_PASS

echo "=== 1. Waiting for Relay (${RELAY_URL}) and 3 Client Daemons ==="
python3 - <<'PY'
import json, os, time, urllib.request

relay_url = os.environ["RELAY_URL"]
alice_tok = os.environ["ALICE_TOKEN"]
bob_tok = os.environ["BOB_TOKEN"]

targets = [
    ("relay", f"{relay_url}/health", None),
    ("alice-pc", "http://127.0.0.1:7780/api/status", alice_tok),
    ("alice-phone", "http://127.0.0.1:7781/api/status", alice_tok),
    ("bob-acme", "http://127.0.0.1:7782/api/status", bob_tok),
]

for name, url, tok in targets:
    for _ in range(45):
        try:
            headers = {"Authorization": f"Bearer {tok}"} if tok else {}
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=3) as r:
                if r.status == 200:
                    data = json.loads(r.read())
                    if name == "relay":
                        if data.get("claimCount", 0) >= 2:
                            print(f"PASS {name}: claims={data['claimCount']} domains={data.get('domainCount')} localCds={data.get('localCdsDomain')}")
                            break
                    else:
                        if data.get("merkleRoot"):
                            print(f"PASS {name}: addr={data['address']} bridge={data['bridgeEmail']} tag={data['mnemonicTag']}")
                            break
        except Exception:
            pass
        time.sleep(1)
    else:
        raise SystemExit(f"TIMEOUT waiting for {name} at {url}")
PY

echo "=== 2. Real TCP SMTP Loopback Send (alice@celeste-mja2.fsmp -> bob@acme.example.fsmp) ==="
SECRET_PHRASE="SOVEREIGN_PQ_SECRET_PAYLOAD_9941"
export SECRET_PHRASE
python3 - <<'PY'
import os, smtplib

secret_phrase = os.environ["SECRET_PHRASE"]
alice_pass = os.environ["ALICE_PASS"]

msg = (
    "From: alice@celeste-mja2.fsmp\r\n"
    "To: bob@acme.example.fsmp\r\n"
    "Subject: Thunderbird SMTP Loopback Test\r\n"
    "\r\n"
    f"Hello Bob, this is {secret_phrase} sealed inside X-Wing.\r\n"
)
with smtplib.SMTP("127.0.0.1", 1025, timeout=10) as s:
    code, resp = s.ehlo("thunderbird.local")
    assert code == 250, (code, resp)
    s.login("alice@celeste-mja2.fsmp", alice_pass)
    s.sendmail("alice@celeste-mja2.fsmp", ["bob@acme.example.fsmp"], msg)
print("PASS SMTP loopback 127.0.0.1:1025 authenticated & accepted email -> 250 OK")
PY

echo "=== 3. Real TCP IMAP Fetch on Bob (127.0.0.1:2143) & SignedNonRepudiable Verification ==="
python3 - <<'PY'
import imaplib, json, os, time, urllib.request

secret_phrase = os.environ["SECRET_PHRASE"]
bob_tok = os.environ["BOB_TOKEN"]
bob_pass = os.environ["BOB_PASS"]

def get_bob_msgs():
    req = urllib.request.Request(
        "http://127.0.0.1:7782/api/messages",
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    return json.loads(urllib.request.urlopen(req).read())

for _ in range(25):
    msgs = get_bob_msgs()
    hit = [m for m in msgs if secret_phrase in m.get("body_markdown", "")]
    if hit:
        assert hit[0]["auth_mode"] == "SignedNonRepudiable", hit[0]
        assert hit[0]["from"] == "alice@celeste-mja2.fsmp", hit[0]
        assert hit[0]["folder"] == "Requests", f"Cold contact must land in Requests first, got {hit[0]['folder']}"
        assert hit[0].get("delivery_transport") == "direct-p2p", f"Expected direct-p2p, got {hit[0].get('delivery_transport')}"
        print(f"PASS Bob received cold contact via direct-p2p into Requests & verified SignedNonRepudiable from {hit[0]['from']}")
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL Bob did not receive SMTP-sent FSMP message in time")

M = imaplib.IMAP4("127.0.0.1", 2143)
M.login("bob@acme.example.fsmp", bob_pass)
typ, data = M.select("Requests")
assert typ == "OK" and int(data[0]) >= 1, (typ, data)
M.logout()

trust_req = urllib.request.Request(
    "http://127.0.0.1:7782/api/contacts/trust",
    data=json.dumps({"address": "alice@celeste-mja2.fsmp"}).encode(),
    headers={"Content-Type": "application/json", "Authorization": f"Bearer {bob_tok}"},
    method="POST",
)
trust_res = json.loads(urllib.request.urlopen(trust_req, timeout=10).read())
assert trust_res.get("ok") is True and "alice@celeste-mja2.fsmp" in trust_res.get("trustedContacts", []), trust_res

M = imaplib.IMAP4("127.0.0.1", 2143)
M.login("bob@acme.example.fsmp", bob_pass)
typ, data = M.select("INBOX")
assert typ == "OK" and int(data[0]) >= 1, (typ, data)
typ, fetch_data = M.fetch("1:*", "(RFC822)")
assert typ == "OK", typ
all_emails = "\n".join(
    part[1].decode("utf-8", errors="replace")
    for part in fetch_data
    if isinstance(part, tuple) and len(part) >= 2
)
assert secret_phrase in all_emails, all_emails
assert "alice@celeste-mja2.fsmp" in all_emails, all_emails
assert "X-FSMP-Sender-Class: personal-open; domain=celeste-mja2" in all_emails, all_emails
M.logout()
print("PASS Bob promoted alice@celeste-mja2.fsmp via /api/contacts/trust and IMAP INBOX loopback 127.0.0.1:2143 returned decrypted RFC822 message")
PY

echo "=== 4. Zero-Knowledge & Auth Audit on Relay Storage (401 Unauthenticated, Strict 4096B Parked Frame, Delete-on-ACK) ==="
python3 - <<'PY'
import json, os, urllib.error, urllib.parse, urllib.request

relay_url = os.environ["RELAY_URL"]
resolved = json.loads(
    urllib.request.urlopen(
        f"{relay_url}/api/v1/cds/resolve/" + urllib.parse.quote("bob@acme.example.fsmp", safe=""),
        timeout=10,
    ).read()
)
tag = resolved["claim"]["mailboxTagHex"]

# Unauthenticated pull and passes/register must be rejected with HTTP 401
try:
    urllib.request.urlopen(f"{relay_url}/api/v1/relay/pull/{tag}?after=0", timeout=10)
    raise SystemExit("FAIL Unauthenticated relay pull was allowed")
except urllib.error.HTTPError as e:
    assert e.code == 401, f"Expected 401 on unauth pull, got {e.code}"

try:
    req = urllib.request.Request(
        f"{relay_url}/api/v1/passes/register",
        data=json.dumps({"mailboxTagHex": tag, "commitmentsHex": ["00" * 32]}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    urllib.request.urlopen(req, timeout=10)
    raise SystemExit("FAIL Unauthenticated passes/register was allowed")
except urllib.error.HTTPError as e:
    assert e.code == 401, f"Expected 401 on unauth passes/register, got {e.code}"
print("PASS Unauthenticated /relay/pull and /passes/register rejected with HTTP 401")
PY

if [ -d "android-app/web/node_modules/@noble/post-quantum" ] && command -v node >/dev/null 2>&1; then
  RELAY_URL="${RELAY_URL}" node --input-type=module - <<'JS'
import {
  buildRelayAuthHeaders,
  deriveIdentityFromSeed,
  mineAndSignClaim,
  openAsymmetricFrame,
  randomBytes,
  sealEnvelopeFrame,
} from './android-app/web/src/fsmp-core.js';

const relayUrl = process.env.RELAY_URL;
const health = await (await fetch(`${relayUrl}/health`)).json();
const claimBits = health.claimPowBits ?? 14;
const stampBits = health.stampPowBits ?? 12;

const offlineRecip = deriveIdentityFromSeed('offline.vault@celeste-mja2.fsmp', randomBytes(32));
const offlineClaim = mineAndSignClaim(offlineRecip, claimBits);
const sender = deriveIdentityFromSeed('offline.sender@celeste-mja2.fsmp', randomBytes(32));

const { frame } = sealEnvelopeFrame({
  senderIdentity: sender,
  recipientClaim: offlineClaim,
  subject: 'OFFLINE_ZK_AUDIT_9941',
  bodyMarkdown: 'SOVEREIGN_OFFLINE_PARKED_SECRET_7788',
  authMode: 'SignedNonRepudiable',
  stampPowBits: stampBits,
});
const postRes = await fetch(`${relayUrl}/api/v1/relay/frame`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/octet-stream' },
  body: frame,
});
if (postRes.status !== 202) throw new Error(`Expected 202 parked-offline, got ${postRes.status}`);
const postJson = await postRes.json();
if (postJson.delivery !== 'parked-offline' || postJson.parked !== true) {
  throw new Error(`Expected parked-offline metadata, got ${JSON.stringify(postJson)}`);
}

const pullHdrs = buildRelayAuthHeaders(offlineRecip, 'relay_pull', offlineRecip.mailboxTagHex, '0');
const pullRes = await fetch(`${relayUrl}/api/v1/relay/pull/${offlineRecip.mailboxTagHex}?after=0`, {
  headers: pullHdrs,
});
if (pullRes.status !== 200) throw new Error(`Expected 200 authenticated pull, got ${pullRes.status}`);
const pulled = await pullRes.json();
if (pulled.frames.length !== 1) throw new Error(`Expected 1 parked frame, got ${pulled.frames.length}`);
const raw = Buffer.from(pulled.frames[0].dataBase64, 'base64');
if (raw.length !== 4096) throw new Error(`Non-4096B frame len=${raw.length}`);
if (raw.includes(Buffer.from('SOVEREIGN_OFFLINE_PARKED_SECRET_7788')) || raw.includes(Buffer.from('offline.sender@celeste-mja2.fsmp'))) {
  throw new Error('ZK LEAK in parked 4096B frame');
}
const opened = openAsymmetricFrame(new Uint8Array(raw), offlineRecip);
if (opened.content.bodyMarkdown !== 'SOVEREIGN_OFFLINE_PARKED_SECRET_7788') {
  throw new Error('Decrypted offline parked body mismatch');
}

const seq = pulled.frames[0].seq;
const ackRes = await fetch(`${relayUrl}/api/v1/relay/ack`, {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    ...buildRelayAuthHeaders(offlineRecip, 'relay_ack', offlineRecip.mailboxTagHex, `${seq}|`),
  },
  body: JSON.stringify({ mailboxTagHex: offlineRecip.mailboxTagHex, seqs: [seq], liveTokens: [] }),
});
if (ackRes.status !== 200) throw new Error(`Expected 200 ack, got ${ackRes.status}`);
const afterAck = await (
  await fetch(`${relayUrl}/api/v1/relay/pull/${offlineRecip.mailboxTagHex}?after=0`, {
    headers: buildRelayAuthHeaders(offlineRecip, 'relay_pull', offlineRecip.mailboxTagHex, '0'),
  })
).json();
if (afterAck.frames.length !== 0) {
  throw new Error(`Expected 0 frames after Delete-on-ACK, got ${afterAck.frames.length}`);
}
console.log('PASS Parked offline 4096B frame audited for ZK, pulled with Ed25519 auth, and erased via Delete-on-ACK');
JS
fi

echo "=== 5. DeniableConfidential Reply + Multi-Device CRDT Sync (alice-pc <-> alice-phone) ==="
python3 - <<'PY'
import json, os, time, urllib.request

alice_tok = os.environ["ALICE_TOKEN"]
bob_tok = os.environ["BOB_TOKEN"]

reply_body = "DENIABLE_REPLY_MULTI_DEVICE_7732"
req = urllib.request.Request(
    "http://127.0.0.1:7782/api/send",
    data=json.dumps({
        "to": "alice@celeste-mja2.fsmp",
        "subject": "Confidential Reply",
        "body": reply_body,
        "authMode": "deniable",
    }).encode(),
    headers={"Content-Type": "application/json", "Authorization": f"Bearer {bob_tok}"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as r:
    assert r.status == 200

def get_msgs(port):
    r = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/messages",
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    return json.loads(urllib.request.urlopen(r).read())

target_msg_id = None
for _ in range(25):
    pc_msgs = get_msgs(7780)
    ph_msgs = get_msgs(7781)
    pc_hit = [m for m in pc_msgs if reply_body in m.get("body_markdown", "")]
    ph_hit = [m for m in ph_msgs if reply_body in m.get("body_markdown", "")]
    if pc_hit and ph_hit:
        assert pc_hit[0]["auth_mode"] == "DeniableConfidential"
        target_msg_id = pc_hit[0]["msg_id"]
        print(f"PASS DeniableConfidential reply received on BOTH alice-pc & alice-phone (msg_id={target_msg_id})")
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL Deniable reply did not appear on both alice-pc and alice-phone")

flag_req = urllib.request.Request(
    f"http://127.0.0.1:7780/api/messages/{target_msg_id}/flag",
    data=json.dumps({"read": True}).encode(),
    headers={"Content-Type": "application/json", "Authorization": f"Bearer {alice_tok}"},
    method="POST",
)
with urllib.request.urlopen(flag_req, timeout=10) as r:
    assert r.status == 200

for _ in range(25):
    ph_msgs = get_msgs(7781)
    ph_hit = [m for m in ph_msgs if m["msg_id"] == target_msg_id]
    if ph_hit and ph_hit[0]["read"] is True:
        print("PASS Multi-device CRDT sync propagated read=true from alice-pc to alice-phone via relay!")
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL CRDT read flag did not sync to alice-phone")
PY

echo "=== 6. Binary PDF MIME Attachment E2E + 256 KiB PADMÉ Blob ZK Audit ==="
PDF_SHA256=$(python3 - <<'PY'
import base64, email, hashlib, imaplib, json, os, smtplib, time, urllib.request
from email.message import EmailMessage

alice_pass = os.environ["ALICE_PASS"]
bob_tok = os.environ["BOB_TOKEN"]
bob_pass = os.environ["BOB_PASS"]

pdf_bytes = b"%PDF-1.4\n%FSMP-ATTACHMENT-E2E-BIN-\x00\xff\x80\xaa\x13\x37\n" + os.urandom(4096) + b"\n%%EOF\n"
expected_sha = hashlib.sha256(pdf_bytes).hexdigest()
subject = f"PDF_E2E_{expected_sha[:12]}"

msg = EmailMessage()
msg["From"] = "alice@celeste-mja2.fsmp"
msg["To"] = "bob@acme.example.fsmp"
msg["Subject"] = subject
msg.set_content("Attached signed PDF inside 256 KiB PADMÉ blind chunks.")
msg.add_attachment(pdf_bytes, maintype="application", subtype="pdf", filename="signed_contract.pdf")

with smtplib.SMTP("127.0.0.1", 1025, timeout=15) as s:
    s.ehlo("thunderbird.local")
    s.login("alice@celeste-mja2.fsmp", alice_pass)
    s.send_message(msg)

target_msg_id = None
for _ in range(25):
    req = urllib.request.Request(
        "http://127.0.0.1:7782/api/messages",
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    msgs = json.loads(urllib.request.urlopen(req).read())
    hit = [m for m in msgs if m.get("subject") == subject]
    if hit:
        atts = hit[0].get("attachments", [])
        assert len(atts) == 1 and atts[0]["filename"] == "signed_contract.pdf", hit[0]
        target_msg_id = hit[0]["msg_id"]
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL Bob did not receive PDF attachment message")

dl_req = urllib.request.Request(
    f"http://127.0.0.1:7782/api/messages/{target_msg_id}/attachments/0",
    headers={"Authorization": f"Bearer {bob_tok}"},
)
dl = urllib.request.urlopen(dl_req).read()
assert hashlib.sha256(dl).hexdigest() == expected_sha, "Web UI attachment SHA-256 mismatch"

M = imaplib.IMAP4("127.0.0.1", 2143)
M.login("bob@acme.example.fsmp", bob_pass)
typ, data = M.select("INBOX")
assert typ == "OK"
total = int(data[0])
typ, bs_data = M.fetch(str(total), "(BODYSTRUCTURE BODY[2] RFC822)")
assert typ == "OK", typ

raw_bs = ""
raw_part2 = b""
raw_rfc822 = b""
for item in bs_data:
    if isinstance(item, tuple):
        hdr_s = item[0].decode("latin1")
        if "BODY[2]" in hdr_s:
            raw_part2 = item[1]
        elif "BODY[]" in hdr_s or "RFC822" in hdr_s:
            raw_rfc822 = item[1]
        raw_bs += hdr_s
    elif isinstance(item, bytes):
        raw_bs += item.decode("latin1")

assert '"MIXED"' in raw_bs and '"APPLICATION" "PDF"' in raw_bs, raw_bs
decoded_part2 = base64.b64decode(raw_part2)
assert hashlib.sha256(decoded_part2).hexdigest() == expected_sha, "IMAP BODY[2] SHA-256 mismatch"

parsed = email.message_from_bytes(raw_rfc822)
att_payloads = [p.get_payload(decode=True) for p in parsed.walk() if p.get_filename() == "signed_contract.pdf"]
assert len(att_payloads) == 1 and hashlib.sha256(att_payloads[0]).hexdigest() == expected_sha, "IMAP RFC822 MIME mismatch"
M.logout()
print(expected_sha)
PY
)
echo "PASS Binary PDF attachment verified end-to-end (Web + IMAP BODYSTRUCTURE + BODY[2] + RFC822, sha256=${PDF_SHA256:0:16}...)"

BIG_SHA256=$(python3 - <<'PY'
import hashlib, json, os, smtplib, time, urllib.request
from email.message import EmailMessage

alice_pass = os.environ["ALICE_PASS"]
bob_tok = os.environ["BOB_TOKEN"]

photo_bytes = os.urandom(11_500_000)
expected_sha = hashlib.sha256(photo_bytes).hexdigest()
subject = f"PHOTO_11MB_{expected_sha[:12]}"

msg = EmailMessage()
msg["From"] = "alice@celeste-mja2.fsmp"
msg["To"] = "bob@acme.example.fsmp"
msg["Subject"] = subject
msg.set_content("High-res mobile photo > 4096B manifest test.")
msg.add_attachment(photo_bytes, maintype="image", subtype="jpeg", filename="camera_photo.jpg")

with smtplib.SMTP("127.0.0.1", 1025, timeout=120) as s:
    s.ehlo("thunderbird.local")
    s.login("alice@celeste-mja2.fsmp", alice_pass)
    s.send_message(msg)

target_msg_id = None
for _ in range(60):
    req = urllib.request.Request(
        "http://127.0.0.1:7782/api/messages",
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    msgs = json.loads(urllib.request.urlopen(req).read())
    hit = [m for m in msgs if m.get("subject") == subject]
    if hit:
        atts = hit[0].get("attachments", [])
        assert len(atts) == 1 and atts[0]["filename"] == "camera_photo.jpg", hit[0]
        target_msg_id = hit[0]["msg_id"]
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL Bob did not receive 11.5 MiB multi-chunk photo message")

dl_req = urllib.request.Request(
    f"http://127.0.0.1:7782/api/messages/{target_msg_id}/attachments/0",
    headers={"Authorization": f"Bearer {bob_tok}"},
)
dl = urllib.request.urlopen(dl_req, timeout=30).read()
assert hashlib.sha256(dl).hexdigest() == expected_sha, "11.5 MiB photo SHA-256 mismatch"
print(expected_sha)
PY
)
echo "PASS 11.5 MiB (45-chunk) OverflowManifest photo delivered & verified (sha256=${BIG_SHA256:0:16}...)"

python3 - <<'PY'
import json, os, urllib.error, urllib.request

relay_url = os.environ["RELAY_URL"]
bob_tok = os.environ["BOB_TOKEN"]
req = urllib.request.Request(
    "http://127.0.0.1:7782/api/messages",
    headers={"Authorization": f"Bearer {bob_tok}"},
)
msgs = json.loads(urllib.request.urlopen(req, timeout=10).read())
locators = []
for target_name in ("signed_contract.pdf", "camera_photo.jpg"):
    for msg in msgs:
        hit = [a for a in msg.get("attachments", []) if a.get("filename") == target_name and a.get("locators")]
        if hit:
            locators.extend(hit[0]["locators"])
            break
locators = list(dict.fromkeys(locators))
assert len(locators) > 0, "No attachment blob locators found on bob-acme"
for loc in locators:
    chunk = urllib.request.urlopen(f"http://127.0.0.1:7792/fsmp/v1/direct-blob/{loc}", timeout=15).read()
    assert len(chunk) == 262144, f"Non-256KiB direct P2P blob {loc} len={len(chunk)}"
    assert b"FSMP-ATTACHMENT-E2E-BIN" not in chunk, f"ZK LEAK in blob {loc}"
    assert b"signed_contract.pdf" not in chunk, f"Filename leak in blob {loc}"
    try:
        urllib.request.urlopen(f"{relay_url}/api/v1/blobs/{loc}", timeout=5)
        raise SystemExit(f"FAIL Attachment blob {loc} bloated public relay despite active Direct P2P!")
    except urllib.error.HTTPError as e:
        assert e.code == 404, f"Expected 404 on relay for direct-p2p blob {loc}, got {e.code}"
print(f"PASS Direct P2P Blob Zero-Knowledge verified across {len(locators)} strict 262144B chunks (0 chunks on public relay)")
PY

python3 - <<'PY'
import email.encoders, email.mime.base, email.mime.multipart, email.mime.text, json, os, smtplib, time, urllib.request

alice_tok = os.environ["ALICE_TOKEN"]
alice_pass = os.environ["ALICE_PASS"]

subj = f"Oversize Test {int(time.time())}"
msg = email.mime.multipart.MIMEMultipart()
msg["From"] = "alice@celeste-mja2.fsmp"
msg["To"] = "bob@acme.example.fsmp"
msg["Subject"] = subj
msg.attach(email.mime.text.MIMEText("Oversize check", "plain"))

part = email.mime.base.MIMEBase("video", "mp4")
part.set_payload(b"Z" * (26 * 1024 * 1024))
email.encoders.encode_base64(part)
part.add_header("Content-Disposition", "attachment", filename="oversized_video.mp4")
msg.attach(part)

try:
    with smtplib.SMTP("127.0.0.1", 1025, timeout=30) as s:
        s.login("alice@celeste-mja2.fsmp", alice_pass)
        s.sendmail("alice@celeste-mja2.fsmp", ["bob@acme.example.fsmp"], msg.as_string())
    raise SystemExit("FAIL Expected 552 SMTPDataError for 26 MiB attachment")
except smtplib.SMTPDataError as e:
    assert e.smtp_code == 552, f"Expected 552, got {e.smtp_code}: {e.smtp_error}"
    err_txt = e.smtp_error.decode("utf-8", errors="replace")
    assert "25 MiB" in err_txt, err_txt

req = urllib.request.Request(
    "http://127.0.0.1:7780/api/messages",
    headers={"Authorization": f"Bearer {alice_tok}"},
)
msgs = json.loads(urllib.request.urlopen(req, timeout=10).read())
expected_subj = f"Undelivered: {subj} (exceeds 25 MiB limit)"
bounce = [
    m for m in msgs
    if m.get("folder") == "Inbox"
    and m.get("read") is False
    and m.get("from") == "postmaster@celeste-mja2.fsmp"
    and m.get("subject") == expected_subj
]
assert bounce, f"Missing postmaster Inbox bounce ({expected_subj})"
print(f"PASS 25 MiB attachment protocol limit enforced (SMTP 552 + Inbox bounce '{expected_subj}')")
PY

echo "=== 7. Multi-Relay Federation Endpoints & Client Key Pinning Cache ==="
python3 - <<'PY'
import json, os, urllib.request

relay_url = os.environ["RELAY_URL"]
alice_tok = os.environ["ALICE_TOKEN"]

peers = json.loads(urllib.request.urlopen(f"{relay_url}/api/v1/peers", timeout=5).read())
assert isinstance(peers.get("peers"), list), peers

exported = json.loads(urllib.request.urlopen(f"{relay_url}/api/v1/cds/export", timeout=5).read())
assert len(exported.get("claims", [])) >= 2, exported

open_doms = json.loads(urllib.request.urlopen(f"{relay_url}/api/v1/cds/domains?mode=open&status=active", timeout=5).read())
assert any(d.get("domain") == "celeste-mja2" for d in open_doms.get("domains", [])), open_doms
conflicts = json.loads(urllib.request.urlopen(f"{relay_url}/api/v1/cds/conflicts", timeout=5).read())
assert isinstance(conflicts.get("conflicts"), list), conflicts

req = urllib.request.Request(
    "http://127.0.0.1:7780/api/status",
    headers={"Authorization": f"Bearer {alice_tok}"},
)
status = json.loads(urllib.request.urlopen(req, timeout=5).read())
assert len(status.get("relays", [])) >= 1, status
assert status.get("cachedContactsCount", 0) >= 1, status
print(f"PASS Federation API & Client Key Pinning Cache verified (pinnedKeys={status['cachedContactsCount']}, claims={len(exported['claims'])}, openDomains={len(open_doms['domains'])})")
PY

echo "=== 8. Domain Root Authority (DomainRootClaim & Mandatory mode=org Delegation) ==="
python3 - <<'PY'
import json, os, urllib.parse, urllib.request

relay_url = os.environ["RELAY_URL"]
org_info = json.loads(urllib.request.urlopen(f"{relay_url}/api/v1/cds/domain/acme.example", timeout=5).read())
assert org_info["domainClaim"]["domain"] == "acme.example", org_info
assert org_info.get("anchorTier") == "dns-verified", org_info
assert org_info.get("status") == "active", org_info
org_pk = org_info["domainClaim"]["domainPkHex"]

bob = json.loads(
    urllib.request.urlopen(
        f"{relay_url}/api/v1/cds/resolve/" + urllib.parse.quote("bob@acme.example.fsmp", safe=""),
        timeout=5,
    ).read()
)
assert bob["claim"].get("domainPkHex") == org_pk, bob
assert bob["claim"].get("orgCertSigHex"), bob
print(f"PASS DomainRootClaim & signed delegation verified for acme.example (rootPk={org_pk[:16]}...)")
PY

echo "=== 9. Milestone 1 Security Hardening & Live Multi-Account Multiplexing ==="
python3 - <<'PY'
import imaplib, json, os, smtplib, time, urllib.error, urllib.request

alice_tok = os.environ["ALICE_TOKEN"]
bob_tok = os.environ["BOB_TOKEN"]

# 9a. Unauthenticated API calls must return 401
for method, path, body in [
    ("GET", "/api/status", None),
    ("POST", "/api/send", json.dumps({"to": "bob@acme.example.fsmp", "subject": "x", "body": "y"}).encode()),
]:
    req = urllib.request.Request(f"http://127.0.0.1:7780{path}", data=body, method=method)
    if body:
        req.add_header("Content-Type", "application/json")
    try:
        urllib.request.urlopen(req, timeout=5)
        raise SystemExit(f"FAIL {path} allowed unauthenticated request")
    except urllib.error.HTTPError as e:
        assert e.code == 401, f"Expected 401 for {path}, got {e.code}"
print("PASS Unauthenticated /api/status and /api/send rejected with 401")

# 9b. DNS-rebinding Host header & cross-site Origin must return 403
for hdrs, label in [
    ({"Host": "evil.rebind.invalid:7780", "Authorization": f"Bearer {alice_tok}"}, "Host rebind"),
    ({"Origin": "https://attacker.invalid", "Authorization": f"Bearer {alice_tok}"}, "Cross-site Origin"),
]:
    req = urllib.request.Request("http://127.0.0.1:7780/api/status", headers=hdrs)
    try:
        urllib.request.urlopen(req, timeout=5)
        raise SystemExit(f"FAIL {label} was not blocked")
    except urllib.error.HTTPError as e:
        assert e.code == 403, f"Expected 403 for {label}, got {e.code}"
print("PASS DNS-rebinding Host and cross-site Origin blocked with 403")

# 9c. Unauthenticated SMTP MAIL FROM -> 530 and wrong IMAP password -> NO
with smtplib.SMTP("127.0.0.1", 1025, timeout=5) as s:
    code, _ = s.mail("alice@celeste-mja2.fsmp")
    assert code == 530, f"Expected 530 unauthenticated MAIL FROM, got {code}"
M_bad = imaplib.IMAP4("127.0.0.1", 1143)
try:
    M_bad.login("alice@celeste-mja2.fsmp", "wrong-password")
    raise SystemExit("FAIL IMAP accepted wrong password")
except imaplib.IMAP4.error:
    pass
print("PASS Unauthenticated SMTP rejected (530) and wrong IMAP password rejected (NO)")

# 9d. Live Multi-Account Multiplexing on alice-pc (same 1143 / 1025 ports)
add_req = urllib.request.Request(
    "http://127.0.0.1:7780/api/accounts",
    data=json.dumps({"address": "alice.second@celeste-mja2.fsmp"}).encode(),
    headers={"Content-Type": "application/json", "Authorization": f"Bearer {alice_tok}"},
    method="POST",
)
acc2 = json.loads(urllib.request.urlopen(add_req, timeout=10).read())
assert acc2["address"] == "alice.second@celeste-mja2.fsmp", acc2
acc2_pw = acc2["localPassword"]
assert len(acc2_pw) >= 32, f"Expected >=128-bit auto password, got len={len(acc2_pw)}"

# Wait for alice.second@celeste-mja2.fsmp claim registration on relay
for _ in range(25):
    st_req = urllib.request.Request(
        "http://127.0.0.1:7780/api/status?account=alice.second@celeste-mja2.fsmp",
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    st_json = json.loads(urllib.request.urlopen(st_req, timeout=5).read())
    assert "modelBTrusteeShares" not in st_json, "modelBTrusteeShares must not be exposed on /api/status"
    if st_json.get("merkleRoot"):
        break
    time.sleep(1)
else:
    raise SystemExit("TIMEOUT waiting for alice.second@celeste-mja2.fsmp merkleRoot")

# Verify unified 3-of-5 Shamir recovery kit & blind verify (never returns recoveredHex)
kit_req = urllib.request.Request(
    "http://127.0.0.1:7780/api/recovery/shamir-kit",
    data=json.dumps({"threshold": 3, "total": 5}).encode(),
    headers={"Content-Type": "application/json", "Authorization": f"Bearer {alice_tok}"},
    method="POST",
)
kit_json = json.loads(urllib.request.urlopen(kit_req, timeout=10).read())
assert kit_json["scope"] == "personal" and len(kit_json["files"]) == 5, kit_json
subset_shares = [kit_json["files"][0]["shareFile"], kit_json["files"][2]["shareFile"], kit_json["files"][4]["shareFile"]]
ver_req = urllib.request.Request(
    "http://127.0.0.1:7780/api/recovery/shamir-verify",
    data=json.dumps({"shares": subset_shares}).encode(),
    headers={"Content-Type": "application/json", "Authorization": f"Bearer {alice_tok}"},
    method="POST",
)
ver_json = json.loads(urllib.request.urlopen(ver_req, timeout=10).read())
assert ver_json["ok"] is True and ver_json["matchesAccountSeed"] is True, ver_json
assert "recoveredHex" not in ver_json, "recoveredHex must never be exposed by API"
print("PASS Unified 3-of-5 Shamir kit & blind verification passed without exposing raw seed")

# Cross-account MAIL FROM spoofing must be rejected with 550
with smtplib.SMTP("127.0.0.1", 1025, timeout=10) as s:
    s.ehlo("thunderbird.local")
    s.login("alice.second@celeste-mja2.fsmp", acc2_pw)
    code, _ = s.mail("alice@celeste-mja2.fsmp")
    assert code == 550, f"Expected 550 for cross-account MAIL FROM, got {code}"

# Send from alice.second@celeste-mja2.fsmp -> bob@acme.example.fsmp
marker_out = f"MULTI_ACC_OUT_{int(time.time())}"
with smtplib.SMTP("127.0.0.1", 1025, timeout=10) as s:
    s.ehlo("thunderbird.local")
    s.login("alice.second@celeste-mja2.fsmp", acc2_pw)
    s.sendmail(
        "alice.second@celeste-mja2.fsmp",
        ["bob@acme.example.fsmp"],
        f"From: alice.second@celeste-mja2.fsmp\r\nTo: bob@acme.example.fsmp\r\nSubject: Multi-Account Out\r\n\r\n{marker_out}\r\n",
    )

# Verify Bob received from alice.second@celeste-mja2.fsmp and replies
for _ in range(25):
    req = urllib.request.Request("http://127.0.0.1:7782/api/messages", headers={"Authorization": f"Bearer {bob_tok}"})
    msgs = json.loads(urllib.request.urlopen(req).read())
    if any(m.get("from") == "alice.second@celeste-mja2.fsmp" and marker_out in m.get("body_markdown", "") for m in msgs):
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL Bob did not receive message from second multiplexed account alice.second@celeste-mja2.fsmp")

marker_in = f"MULTI_ACC_REPLY_{int(time.time())}"
reply_req = urllib.request.Request(
    "http://127.0.0.1:7782/api/send",
    data=json.dumps({"to": "alice.second@celeste-mja2.fsmp", "subject": "Reply to Second", "body": marker_in}).encode(),
    headers={"Content-Type": "application/json", "Authorization": f"Bearer {bob_tok}"},
    method="POST",
)
urllib.request.urlopen(reply_req, timeout=10).read()

# Wait for alice.second@celeste-mja2.fsmp on alice-pc to pull reply, then verify isolated IMAP INBOXes on port 1143
for _ in range(25):
    req = urllib.request.Request(
        "http://127.0.0.1:7780/api/messages?account=alice.second@celeste-mja2.fsmp",
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    msgs2 = json.loads(urllib.request.urlopen(req).read())
    if any(marker_in in m.get("body_markdown", "") for m in msgs2):
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL alice.second@celeste-mja2.fsmp did not receive Bob's reply")

M2 = imaplib.IMAP4("127.0.0.1", 1143)
M2.login("alice.second@celeste-mja2.fsmp", acc2_pw)
typ, data2 = M2.select("INBOX")
assert typ == "OK" and int(data2[0]) == 1, f"Expected isolated 1-msg INBOX for alice.second, got {data2}"
_, fetch2 = M2.fetch("1", "(RFC822)")
raw2 = fetch2[0][1].decode("utf-8", errors="replace")
assert marker_in in raw2, raw2
assert "DENIABLE_REPLY_MULTI_DEVICE_7732" not in raw2, "Mailbox isolation breach!"
M2.logout()

# Confirm primary alice@celeste-mja2.fsmp INBOX does NOT see marker_in
M1 = imaplib.IMAP4("127.0.0.1", 1143)
M1.login("alice@celeste-mja2.fsmp", os.environ["ALICE_PASS"])
M1.select("INBOX")
_, fetch1 = M1.fetch("1:*", "(RFC822)")
raw1 = "\n".join(p[1].decode("utf-8", errors="replace") for p in fetch1 if isinstance(p, tuple))
assert marker_in not in raw1, "Primary account leaked second account's message!"
M1.logout()
print("PASS Multi-account IMAP/SMTP multiplexing & cross-account isolation verified on 127.0.0.1:1143/:1025!")
PY

echo "=== 10. Milestone 2 Cryptographic Core: SignedDeliveryReceipt & 2-DH Deniable Anti-Spoofing ==="
python3 - <<'PY'
import imaplib, json, os, time, urllib.request

alice_tok = os.environ["ALICE_TOKEN"]
phone_tok = os.environ.get("PHONE_TOKEN", alice_tok)
alice_pass = os.environ["ALICE_PASS"]

receipt_subj = f"POD_RECEIPT_TEST_{int(time.time())}"
send_req = urllib.request.Request(
    "http://127.0.0.1:7780/api/send",
    data=json.dumps({
        "to": "bob@acme.example.fsmp",
        "subject": receipt_subj,
        "body": "Requesting recipient-bridge signed proof-of-delivery receipt.",
        "authMode": "signed",
        "requestDeliveryReceipt": True,
    }).encode(),
    headers={"Content-Type": "application/json", "Authorization": f"Bearer {alice_tok}"},
    method="POST",
)
sent_msg = json.loads(urllib.request.urlopen(send_req, timeout=15).read())
sent_id = sent_msg["msg_id"]
assert sent_msg.get("request_delivery_receipt") is True, sent_msg
assert sent_msg.get("content_digest_hex"), "Missing FSMP-ENVELOPE-DIGEST-v2 hex on SentMessage"

# Wait for bob-acme to decrypt and return client-signed DeliveryReceipt -> Alice CRDT Sent
for _ in range(30):
    msgs = json.loads(urllib.request.urlopen(
        urllib.request.Request("http://127.0.0.1:7780/api/messages", headers={"Authorization": f"Bearer {alice_tok}"}),
        timeout=5,
    ).read())
    hit = [m for m in msgs if m.get("msg_id") == sent_id]
    if hit and hit[0].get("delivery_receipt"):
        dr = hit[0]["delivery_receipt"]
        assert dr["recipient_address"] == "bob@acme.example.fsmp", dr
        assert len(dr["sig_hex"]) == 128, dr
        assert dr["content_digest_hex"] == hit[0]["content_digest_hex"], (dr, hit[0])
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL Timed out waiting for recipient-signed DeliveryReceipt on alice-pc")

# Verify DeliveryReceipt propagated across FSMP02 CRDT sync to alice-phone
for _ in range(25):
    pmsgs = json.loads(urllib.request.urlopen(
        urllib.request.Request("http://127.0.0.1:7781/api/messages", headers={"Authorization": f"Bearer {phone_tok}"}),
        timeout=5,
    ).read())
    phit = [m for m in pmsgs if m.get("msg_id") == sent_id]
    if phit and phit[0].get("delivery_receipt"):
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL DeliveryReceipt did not replicate to alice-phone via FSMP02 CRDT")

# Verify IMAP Sent headers include X-FSMP-Content-Digest & X-FSMP-Delivery-Receipt
M = imaplib.IMAP4("127.0.0.1", 1143)
M.login("alice@celeste-mja2.fsmp", alice_pass)
M.select("Sent")
typ, ids = M.search(None, f'SUBJECT "{receipt_subj}"')
assert typ == "OK" and ids[0].strip(), f"Could not find {receipt_subj} in IMAP Sent"
last_seq = ids[0].split()[-1]
_, fetched = M.fetch(last_seq, "(BODY[HEADER])")
hdr_txt = fetched[0][1].decode("utf-8", errors="replace")
assert "X-FSMP-Content-Digest:" in hdr_txt, hdr_txt
assert "X-FSMP-Delivery-Receipt: recipient=bob@acme.example.fsmp;" in hdr_txt, hdr_txt
M.logout()
print("PASS Client-signed SignedDeliveryReceipt E2E + FSMP02 CRDT replication + IMAP headers verified!")
PY

if [ -d "server-node/node_modules/@noble/curves" ] && command -v node >/dev/null 2>&1; then
  RELAY_URL="${RELAY_URL}" node --input-type=module - <<'JS'
import crypto from 'node:crypto';
import { ed25519 } from './server-node/node_modules/@noble/curves/ed25519.js';
import { blake3, bytesToHex, computeClaimHash, deriveMailboxTagHex, hasLeadingZeroBits } from './server-node/src/crypto.js';

const relayUrl = process.env.RELAY_URL;
const health = await (await fetch(`${relayUrl}/health`)).json();
const powBits = health.claimPowBits ?? 14;
const priv = ed25519.utils.randomPrivateKey();
const edPk = ed25519.getPublicKey(priv);
const base = {
  address: 'intruder@acme.example.fsmp',
  ed25519PkHex: bytesToHex(edPk),
  x25519PkHex: bytesToHex(crypto.randomBytes(32)),
  mlkem768PkHex: bytesToHex(crypto.randomBytes(1184)),
  mailboxTagHex: deriveMailboxTagHex(edPk),
  policyTag: 'model-a',
  epoch: 1,
  powNonce: 0,
};
let claim;
for (let nonce = 0; ; nonce++) {
  const cand = { ...base, powNonce: nonce };
  const h = computeClaimHash(cand);
  if (hasLeadingZeroBits(h, powBits)) {
    claim = { ...cand, sigHex: bytesToHex(ed25519.sign(h, priv)) };
    break;
  }
}
const res = await fetch(`${relayUrl}/api/v1/cds/claim`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(claim),
});
if (res.status !== 403) {
  throw new Error(`Expected 403 for unsigned intruder@acme.example.fsmp claim, got ${res.status}`);
}
console.log('PASS Unauthorized intruder@acme.example.fsmp claim rejected with HTTP 403');
JS
fi

if [ -d "android-app/web/node_modules/@noble/post-quantum" ] && command -v node >/dev/null 2>&1; then
  RELAY_URL="${RELAY_URL}" ALICE_TOKEN="${ALICE_TOKEN}" BOB_TOKEN="${BOB_TOKEN}" node --input-type=module - <<'JS'
import {
  bytesToHex,
  deriveIdentityFromSeed,
  randomBytes,
  sealEnvelopeFrame,
} from './android-app/web/src/fsmp-core.js';

const relayUrl = process.env.RELAY_URL;
const bobTok = process.env.BOB_TOKEN;
const health = await (await fetch(`${relayUrl}/health`)).json();
const stampBits = health.stampPowBits ?? 12;
const bob = await (await fetch(`${relayUrl}/api/v1/cds/resolve/` + encodeURIComponent('bob@acme.example.fsmp'))).json();
const alice = await (await fetch(`${relayUrl}/api/v1/cds/resolve/` + encodeURIComponent('alice@celeste-mja2.fsmp'))).json();

const attacker = deriveIdentityFromSeed('alice@celeste-mja2.fsmp', randomBytes(32));
const forgedFrames = [
  sealEnvelopeFrame({
    senderIdentity: attacker,
    recipientClaim: bob.claim,
    subject: 'SPOOFED_SIGNED_ALICE_9991',
    bodyMarkdown: 'Forged SignedNonRepudiable attempt',
    authMode: 'SignedNonRepudiable',
    stampPowBits: stampBits,
  }).frame,
  sealEnvelopeFrame({
    senderIdentity: attacker,
    recipientClaim: bob.claim,
    subject: 'SPOOFED_DENIABLE_OWNKEY_9992',
    bodyMarkdown: 'Forged DeniableConfidential own-key attempt',
    authMode: 'DeniableConfidential',
    stampPowBits: stampBits,
  }).frame,
  sealEnvelopeFrame({
    senderIdentity: attacker,
    recipientClaim: bob.claim,
    subject: 'SPOOFED_DENIABLE_KEYSUB_9993',
    bodyMarkdown: 'Forged DeniableConfidential key-substitution attempt',
    authMode: 'DeniableConfidential',
    stampPowBits: stampBits,
    overrideContentKeys: {
      ed25519PkHex: alice.claim.ed25519PkHex,
      x25519PkHex: alice.claim.x25519PkHex,
    },
  }).frame,
];

for (const frame of forgedFrames) {
  const postRes = await fetch(`${relayUrl}/api/v1/relay/frame`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: frame,
  });
  if (!postRes.ok) {
    throw new Error(`Expected blind relay frame acceptance, got ${postRes.status}`);
  }
}

await new Promise((r) => setTimeout(r, 3500));
const msgs = await (
  await fetch('http://127.0.0.1:7782/api/messages', {
    headers: { Authorization: `Bearer ${bobTok}` },
  })
).json();
for (const badSubj of [
  'SPOOFED_SIGNED_ALICE_9991',
  'SPOOFED_DENIABLE_OWNKEY_9992',
  'SPOOFED_DENIABLE_KEYSUB_9993',
]) {
  if (msgs.some((m) => m.subject === badSubj)) {
    throw new Error(`SECURITY FAIL: Spoofed envelope ${badSubj} was admitted to bob-acme Inbox!`);
  }
}
console.log('PASS FSMP02 anti-spoofing dropped forged SignedNonRepudiable & 2-DH DeniableConfidential envelopes');
JS
fi

echo "=== 11. Milestone 3 Relay SQLite WAL, Zero-Disk Live Cut-Through & Zero Parked Mail Audit ==="
python3 - <<'PY'
import json, os, urllib.request

relay_url = os.environ["RELAY_URL"]
health = json.loads(urllib.request.urlopen(f"{relay_url}/health", timeout=5).read())
assert health.get("storageEngine") == "sqlite-wal", health
assert health.get("liveCutThroughCount", 0) >= 1, f"Expected liveCutThroughCount >= 1, got {health}"
assert health.get("deletedOnAckCount", 0) >= 1, f"Expected deletedOnAckCount >= 1, got {health}"
assert 0 <= health.get("blobCount", 999) <= 12, f"Expected only CRDT overflow ptr blobs (<=12) on relay during online Direct P2P, got {health}"
print(
    f"PASS Relay SQLite WAL verified (liveCutThroughCount={health['liveCutThroughCount']}, "
    f"deletedOnAckCount={health['deletedOnAckCount']}, relayBlobCount={health['blobCount']}, "
    f"totalStoredFrames={health['totalStoredFrames']}, ktTreeSize={health.get('ktTreeSize')})"
)
PY

echo "=== 12. Milestone 4: KT Consistency Pinning, Confusable Guard, PQXDH Prekeys & Multi-Device Revocation ==="
python3 - <<'PY'
import json, os, time, urllib.error, urllib.request

relay_url = os.environ["RELAY_URL"]
alice_tok = os.environ["ALICE_TOKEN"]
phone_tok = os.environ.get("PHONE_TOKEN", alice_tok)
bob_tok = os.environ["BOB_TOKEN"]

# 1. KT STH pinning active on alice-pc and valid prekey pool on bob-acme
st_alice = json.loads(urllib.request.urlopen(
    urllib.request.Request("http://127.0.0.1:7780/api/status", headers={"Authorization": f"Bearer {alice_tok}"}),
    timeout=5,
).read())
assert st_alice.get("ktPinnedRelaysCount", 0) >= 1, st_alice

for _ in range(15):
    st_bob = json.loads(urllib.request.urlopen(
        urllib.request.Request("http://127.0.0.1:7782/api/status", headers={"Authorization": f"Bearer {bob_tok}"}),
        timeout=5,
    ).read())
    if st_bob.get("localOneTimePrekeysCount", 0) >= 1:
        break
    time.sleep(0.5)
before_otk = st_bob.get("localOneTimePrekeysCount", 0)
assert before_otk >= 1, f"Expected bob-acme to publish one-time prekeys, got {st_bob}"

# Send message alice-pc -> bob@acme.example.fsmp and confirm one-time prekey is consumed & deleted on bob-acme
marker = f"PQXDH_M4_{int(time.time())}"
urllib.request.urlopen(
    urllib.request.Request(
        "http://127.0.0.1:7780/api/send",
        data=json.dumps({"to": "bob@acme.example.fsmp", "subject": "PQXDH Forward Secrecy", "body": marker, "authMode": "deniable"}).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {alice_tok}"},
        method="POST",
    ),
    timeout=15,
).read()

for _ in range(25):
    bmsgs = json.loads(urllib.request.urlopen(
        urllib.request.Request("http://127.0.0.1:7782/api/messages", headers={"Authorization": f"Bearer {bob_tok}"}),
        timeout=5,
    ).read())
    if any(marker in m.get("body_markdown", "") for m in bmsgs):
        break
    time.sleep(0.5)
else:
    raise SystemExit("FAIL bob-acme did not decrypt PQXDH prekey message")

st_bob_after = json.loads(urllib.request.urlopen(
    urllib.request.Request("http://127.0.0.1:7782/api/status", headers={"Authorization": f"Bearer {bob_tok}"}),
    timeout=5,
).read())
after_otk = st_bob_after.get("localOneTimePrekeysCount", 0)
assert after_otk < before_otk, f"Expected OTK consumed/deleted (before={before_otk}, after={after_otk})"

# 2. Multi-device CRDT authorizedDevices & RevokeDevice replication alice-pc -> alice-phone
devs_pc = json.loads(urllib.request.urlopen(
    urllib.request.Request("http://127.0.0.1:7780/api/devices", headers={"Authorization": f"Bearer {alice_tok}"}),
    timeout=5,
).read())
assert len(devs_pc.get("authorizedDevices", [])) >= 2, f"Expected both alice-pc & alice-phone authorized: {devs_pc}"

rogue_pk = "aa" * 32
rev_res = json.loads(urllib.request.urlopen(
    urllib.request.Request(
        "http://127.0.0.1:7780/api/devices/revoke",
        data=json.dumps({"devicePkHex": rogue_pk, "reason": "m4-lab-revocation-test"}).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {alice_tok}"},
        method="POST",
    ),
    timeout=10,
).read())
assert rev_res.get("revoked") is True, rev_res

for _ in range(20):
    devs_phone = json.loads(urllib.request.urlopen(
        urllib.request.Request("http://127.0.0.1:7781/api/devices", headers={"Authorization": f"Bearer {phone_tok}"}),
        timeout=5,
    ).read())
    if any(r.get("devicePkHex") == rogue_pk for r in devs_phone.get("revokedDevices", [])):
        break
    time.sleep(0.5)
else:
    raise SystemExit("FAIL DeviceRevocation tombstone did not replicate to alice-phone")

print(f"PASS M4: KT STH pinned ({st_alice['ktPinnedRelaysCount']}), PQXDH OTK deleted on decrypt ({before_otk}->{after_otk}), Multi-device registry & revocation replicated!")
PY

if [ -d "server-node/node_modules/@noble/curves" ] && command -v node >/dev/null 2>&1; then
  RELAY_URL="${RELAY_URL}" node --input-type=module - <<'JS'
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { ed25519 } from './server-node/node_modules/@noble/curves/ed25519.js';
import {
  blake3,
  bytesToHex,
  computeClaimHash,
  hasLeadingZeroBits,
  utf8,
  verifyKtConsistencyProof,
  verifyKtInclusionProof,
  verifyKtSth,
} from './server-node/src/crypto.js';

const relayUrl = process.env.RELAY_URL;
const health = await (await fetch(`${relayUrl}/health`)).json();
const powBits = health.claimPowBits ?? 14;

// 1. Confusable skeleton guard rejects alice_second@celeste-mja2.fsmp (collides with alice.second@celeste-mja2.fsmp)
const priv = ed25519.utils.randomPrivateKey();
const edPk = ed25519.getPublicKey(priv);
const base = {
  address: 'alice_second@celeste-mja2.fsmp',
  ed25519PkHex: bytesToHex(edPk),
  x25519PkHex: bytesToHex(crypto.randomBytes(32)),
  mlkem768PkHex: bytesToHex(crypto.randomBytes(1184)),
  mailboxTagHex: bytesToHex(blake3(Buffer.concat([Buffer.from('FSMP-MBOX-TAG-v1', 'utf8'), Buffer.from(edPk)]))),
  policyTag: 'model-a',
  epoch: 1,
  powNonce: 0,
};
let lookalike;
for (let nonce = 0; ; nonce++) {
  const cand = { ...base, powNonce: nonce };
  const h = computeClaimHash(cand);
  if (hasLeadingZeroBits(h, powBits)) {
    lookalike = { ...cand, sigHex: bytesToHex(ed25519.sign(h, priv)) };
    break;
  }
}
const confRes = await fetch(`${relayUrl}/api/v1/cds/claim`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(lookalike),
});
assert.equal(confRes.status, 409);

// 2. Verify live KT STH, inclusion proof for bob@acme.example.fsmp, and consistency proof 1 -> treeSize
const sth = await (await fetch(`${relayUrl}/api/v1/cds/domain/acme.example/kt/sth`)).json();
verifyKtSth(sth);
const bobResolved = await (await fetch(`${relayUrl}/api/v1/cds/resolve/` + encodeURIComponent('bob@acme.example.fsmp'))).json();
verifyKtInclusionProof(bobResolved.ktProof, bobResolved.sth);
const cons = await (await fetch(`${relayUrl}/api/v1/cds/domain/acme.example/kt/consistency?from=1&to=${sth.treeSize}`)).json();
verifyKtConsistencyProof(1, sth.treeSize, cons.fromRootHex, sth.rootHex, cons.proof);
console.log(`PASS M4 Relay checks: Confusable 409 rejected, KT STH treeSize=${sth.treeSize} & consistency proof 1->${sth.treeSize} verified!`);
JS
fi

echo "=== ALL FSMP LAB E2E CHECKS PASSED ==="
