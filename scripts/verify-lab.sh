#!/usr/bin/env bash
set -euo pipefail

RELAY_URL="${FSMP_RELAY_URL:-http://fsmp.lan}"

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

echo "=== 4. Zero-Knowledge Audit on Raspberry Pi Relay Storage (Strict 4096B frames, Zero Plaintext) ==="
ssh -o BatchMode=yes roby@rpi4.local "docker exec fsmp-relay node -e '
const fs = require(\"fs\");
const path = require(\"path\");
const framesDir = \"/data/frames\";
const files = fs.readdirSync(framesDir);
if (files.length === 0) throw new Error(\"No frames stored on relay\");
for (const f of files) {
  const buf = fs.readFileSync(path.join(framesDir, f));
  if (buf.length !== 4096) throw new Error(\"Non-4096B frame: \" + f + \" len=\" + buf.length);
  const text = buf.toString(\"latin1\");
  if (text.includes(\"SOVEREIGN_PQ_SECRET_PAYLOAD_9941\") || text.includes(\"p:alice\")) {
    throw new Error(\"ZK LEAK in frame \" + f);
  }
}
const stateRaw = fs.readFileSync(\"/data/state.json\", \"utf8\");
if (stateRaw.includes(\"SOVEREIGN_PQ_SECRET_PAYLOAD_9941\")) {
  throw new Error(\"ZK LEAK in state.json\");
}
console.log(\"PASS Zero-Knowledge verified across\", files.length, \"strict 4096B frames on rpi4.local\");
'"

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

echo "=== ALL FSMP LAB E2E CHECKS PASSED ==="
