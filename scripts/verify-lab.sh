#!/usr/bin/env bash
set -euo pipefail

RELAY_URL="${FSMP_RELAY_URL:-https://fsmp.narrasite.com}"

echo "=== 1. Waiting for Raspberry Pi Relay (${RELAY_URL}) and 3 Client Daemons ==="
python3 - <<PY
import json, time, urllib.request

urls = [
    ("relay", "${RELAY_URL}/health"),
    ("alice-pc", "http://127.0.0.1:7780/api/status"),
    ("alice-phone", "http://127.0.0.1:7781/api/status"),
    ("bob-acme", "http://127.0.0.1:7782/api/status"),
]

for name, url in urls:
    for _ in range(45):
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                if r.status == 200:
                    data = json.loads(r.read())
                    if name == "relay":
                        if data.get("claimCount", 0) >= 2:
                            print(f"PASS {name}: claims={data['claimCount']} merkleRoot={data['merkleRoot'][:16]}...")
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

echo "=== 2. Real TCP SMTP Loopback Send (alice@p.fsmp -> bob@acme.o.fsmp via fsmp.lan) ==="
SECRET_PHRASE="SOVEREIGN_PQ_SECRET_PAYLOAD_9941"
python3 - <<PY
import smtplib

msg = (
    "From: alice@p.fsmp\r\n"
    "To: bob@acme.o.fsmp\r\n"
    "Subject: Thunderbird SMTP Loopback Test\r\n"
    "\r\n"
    "Hello Bob, this is ${SECRET_PHRASE} sealed inside X-Wing.\r\n"
)
with smtplib.SMTP("127.0.0.1", 1025, timeout=10) as s:
    code, resp = s.ehlo("thunderbird.local")
    assert code == 250, (code, resp)
    s.sendmail("alice@p.fsmp", ["bob@acme.o.fsmp"], msg)
print("PASS SMTP loopback 127.0.0.1:1025 accepted email -> 250 OK")
PY

echo "=== 3. Real TCP IMAP Fetch on Bob (127.0.0.1:2143) & SignedPecGrade Verification ==="
python3 - <<PY
import imaplib, json, time, urllib.request

for _ in range(25):
    msgs = json.loads(urllib.request.urlopen("http://127.0.0.1:7782/api/messages").read())
    hit = [m for m in msgs if "${SECRET_PHRASE}" in m.get("body_markdown", "")]
    if hit:
        assert hit[0]["auth_mode"] == "SignedPecGrade", hit[0]
        assert hit[0]["from"] == "p:alice", hit[0]
        print(f"PASS Bob decrypted X-Wing frame & verified SignedPecGrade from {hit[0]['from']}")
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL Bob did not receive SMTP-sent FSMP message in time")

M = imaplib.IMAP4("127.0.0.1", 2143)
M.login("bob@acme.o.fsmp", "local")
typ, data = M.select("INBOX")
assert typ == "OK" and int(data[0]) >= 1, (typ, data)
typ, fetch_data = M.fetch("1:*", "(RFC822)")
assert typ == "OK", typ
all_emails = "\n".join(
    part[1].decode("utf-8", errors="replace")
    for part in fetch_data
    if isinstance(part, tuple) and len(part) >= 2
)
assert "${SECRET_PHRASE}" in all_emails, all_emails
assert "alice@p.fsmp" in all_emails, all_emails
M.logout()
print("PASS Bob IMAP loopback 127.0.0.1:2143 returned decrypted RFC822 message")
PY

echo "=== 4. Zero-Knowledge Audit on Relay Storage (Strict 4096B frames, Zero Plaintext) ==="
FRAME_AUDIT_JS='
const fs = require("fs");
const path = require("path");
const base = process.env.FSMP_DATA_DIR || "/data";
const framesDir = path.join(base, "frames");
const files = fs.readdirSync(framesDir);
if (files.length === 0) throw new Error("No frames stored on relay");
for (const f of files) {
  const buf = fs.readFileSync(path.join(framesDir, f));
  if (buf.length !== 4096) throw new Error("Non-4096B frame: " + f + " len=" + buf.length);
  const text = buf.toString("latin1");
  if (text.includes("SOVEREIGN_PQ_SECRET_PAYLOAD_9941") || text.includes("p:alice")) {
    throw new Error("ZK LEAK in frame " + f);
  }
}
const stateRaw = fs.readFileSync(path.join(base, "state.json"), "utf8");
if (stateRaw.includes("SOVEREIGN_PQ_SECRET_PAYLOAD_9941")) {
  throw new Error("ZK LEAK in state.json");
}
console.log("PASS Zero-Knowledge verified across", files.length, "strict 4096B frames");
'
if [[ "${RELAY_URL}" == *"fsmp.narrasite.com"* ]]; then
  ssh -o BatchMode=yes ilsuocero@robertomantega.com "FSMP_DATA_DIR=/home/ilsuocero/fsmp-relay/data node -e '$FRAME_AUDIT_JS'"
else
  ssh -o BatchMode=yes roby@rpi4.local "docker exec fsmp-relay node -e '$FRAME_AUDIT_JS'"
fi

echo "=== 5. DeniableConfidential Reply + Multi-Device CRDT Sync (alice-pc <-> alice-phone) ==="
python3 - <<'PY'
import json, time, urllib.request

reply_body = "DENIABLE_REPLY_MULTI_DEVICE_7732"
req = urllib.request.Request(
    "http://127.0.0.1:7782/api/send",
    data=json.dumps({
        "to": "p:alice",
        "subject": "Confidential Reply",
        "body": reply_body,
        "authMode": "deniable",
    }).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as r:
    assert r.status == 200

target_msg_id = None
for _ in range(25):
    pc_msgs = json.loads(urllib.request.urlopen("http://127.0.0.1:7780/api/messages").read())
    ph_msgs = json.loads(urllib.request.urlopen("http://127.0.0.1:7781/api/messages").read())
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

# Mark read on alice-pc -> verify CRDT propagation to alice-phone
flag_req = urllib.request.Request(
    f"http://127.0.0.1:7780/api/messages/{target_msg_id}/flag",
    data=json.dumps({"read": True}).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(flag_req, timeout=10) as r:
    assert r.status == 200

for _ in range(25):
    ph_msgs = json.loads(urllib.request.urlopen("http://127.0.0.1:7781/api/messages").read())
    ph_hit = [m for m in ph_msgs if m["msg_id"] == target_msg_id]
    if ph_hit and ph_hit[0]["read"] is True:
        print("PASS Multi-device CRDT sync propagated read=true from alice-pc to alice-phone via rpi4.local!")
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL CRDT read flag did not sync to alice-phone")
PY

echo "=== 6. Binary PDF MIME Attachment E2E + 256 KiB PADMÉ Blob ZK Audit ==="
PDF_SHA256=$(python3 - <<'PY'
import base64, email, hashlib, imaplib, json, os, smtplib, time, urllib.request
from email.message import EmailMessage

pdf_bytes = b"%PDF-1.4\n%FSMP-ATTACHMENT-E2E-BIN-\x00\xff\x80\xaa\x13\x37\n" + os.urandom(4096) + b"\n%%EOF\n"
expected_sha = hashlib.sha256(pdf_bytes).hexdigest()
subject = f"PDF_E2E_{expected_sha[:12]}"

msg = EmailMessage()
msg["From"] = "alice@p.fsmp"
msg["To"] = "bob@acme.o.fsmp"
msg["Subject"] = subject
msg.set_content("Attached signed PDF inside 256 KiB PADMÉ blind chunks.")
msg.add_attachment(pdf_bytes, maintype="application", subtype="pdf", filename="signed_contract.pdf")

with smtplib.SMTP("127.0.0.1", 1025, timeout=15) as s:
    s.ehlo("thunderbird.local")
    s.send_message(msg)

target_msg_id = None
for _ in range(25):
    msgs = json.loads(urllib.request.urlopen("http://127.0.0.1:7782/api/messages").read())
    hit = [m for m in msgs if m.get("subject") == subject]
    if hit:
        atts = hit[0].get("attachments", [])
        assert len(atts) == 1 and atts[0]["filename"] == "signed_contract.pdf", hit[0]
        target_msg_id = hit[0]["msg_id"]
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL Bob did not receive PDF attachment message")

dl = urllib.request.urlopen(f"http://127.0.0.1:7782/api/messages/{target_msg_id}/attachments/0").read()
assert hashlib.sha256(dl).hexdigest() == expected_sha, "Web UI attachment SHA-256 mismatch"

M = imaplib.IMAP4("127.0.0.1", 2143)
M.login("bob@acme.o.fsmp", "local")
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

# 11.5 MiB photo (~45 chunks of 256 KiB -> forces OverflowManifest + CrdtOverflowPtr)
photo_bytes = os.urandom(11_500_000)
expected_sha = hashlib.sha256(photo_bytes).hexdigest()
subject = f"PHOTO_11MB_{expected_sha[:12]}"

msg = EmailMessage()
msg["From"] = "alice@p.fsmp"
msg["To"] = "bob@acme.o.fsmp"
msg["Subject"] = subject
msg.set_content("High-res mobile photo > 4096B manifest test.")
msg.add_attachment(photo_bytes, maintype="image", subtype="jpeg", filename="camera_photo.jpg")

with smtplib.SMTP("127.0.0.1", 1025, timeout=120) as s:
    s.ehlo("thunderbird.local")
    s.send_message(msg)

target_msg_id = None
for _ in range(60):
    msgs = json.loads(urllib.request.urlopen("http://127.0.0.1:7782/api/messages").read())
    hit = [m for m in msgs if m.get("subject") == subject]
    if hit:
        atts = hit[0].get("attachments", [])
        assert len(atts) == 1 and atts[0]["filename"] == "camera_photo.jpg", hit[0]
        target_msg_id = hit[0]["msg_id"]
        break
    time.sleep(1)
else:
    raise SystemExit("FAIL Bob did not receive 11.5 MiB multi-chunk photo message")

dl = urllib.request.urlopen(f"http://127.0.0.1:7782/api/messages/{target_msg_id}/attachments/0", timeout=30).read()
assert hashlib.sha256(dl).hexdigest() == expected_sha, "11.5 MiB photo SHA-256 mismatch"
print(expected_sha)
PY
)
echo "PASS 11.5 MiB (45-chunk) OverflowManifest photo delivered & verified (sha256=${BIG_SHA256:0:16}...)"

BLOB_AUDIT_JS='
const fs = require("fs");
const path = require("path");
const base = process.env.FSMP_DATA_DIR || "/data";
const blobsDir = path.join(base, "blobs");
const files = fs.readdirSync(blobsDir).filter(f => f.endsWith(".bin"));
if (files.length === 0) throw new Error("No blobs stored on relay");
for (const f of files) {
  const buf = fs.readFileSync(path.join(blobsDir, f));
  if (buf.length !== 262144) throw new Error("Non-256KiB blob: " + f + " len=" + buf.length);
  const text = buf.toString("latin1");
  if (text.includes("FSMP-ATTACHMENT-E2E-BIN") || text.includes("signed_contract.pdf")) {
    throw new Error("ZK LEAK in blob " + f);
  }
}
console.log("PASS Blob Zero-Knowledge verified across", files.length, "strict 262144B chunks");
'
if [[ "${RELAY_URL}" == *"fsmp.narrasite.com"* ]]; then
  ssh -o BatchMode=yes ilsuocero@robertomantega.com "FSMP_DATA_DIR=/home/ilsuocero/fsmp-relay/data node -e '$BLOB_AUDIT_JS'"
else
  ssh -o BatchMode=yes roby@rpi4.local "docker exec fsmp-relay node -e '$BLOB_AUDIT_JS'"
fi

echo "=== 7. Multi-Relay Federation Endpoints & Client Key Pinning Cache ==="
python3 - <<PY
import json, urllib.request

peers = json.loads(urllib.request.urlopen("${RELAY_URL}/api/v1/peers", timeout=5).read())
assert "merkleRoot" in peers and isinstance(peers["peers"], list), peers

exported = json.loads(urllib.request.urlopen("${RELAY_URL}/api/v1/ledger/export", timeout=5).read())
assert len(exported.get("claims", [])) >= 2, exported

status = json.loads(urllib.request.urlopen("http://127.0.0.1:7780/api/status", timeout=5).read())
assert len(status.get("relays", [])) >= 1, status
assert status.get("cachedContactsCount", 0) >= 1, status
print(f"PASS Federation API & Client Key Pinning Cache verified (pinnedKeys={status['cachedContactsCount']}, claims={len(exported['claims'])})")
PY

echo "=== ALL FSMP LAB E2E CHECKS PASSED ==="
