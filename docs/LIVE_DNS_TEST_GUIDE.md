# Live DNS & Cross-Domain Federation Test Guide (`v0.11.0`)

Opt-in runbook for verifying two live FSMP `v0.11.0` domains end-to-end:
- **Public Community Node (`open_provider`):** `example.org`
- **Organization Server (`org_only`):** `acme.com`

---

## 1. Deploy Both Nodes
Follow [docs/INSTALL.md](INSTALL.md) Part 2 for each domain:
- Deploy `example.org` with policy **`open_provider`**.
- Deploy `acme.com` with policy **`org_only`**.

## 2. Verify DNS & TLS Endpoints
```bash
for d in example.org acme.com; do
  echo "=== DNS: $d ==="
  dig +short A dir.$d w.$d dbx.$d ohttp.$d
  dig +short TXT _fsmp.$d
  for h in dir w dbx ohttp; do
    curl -fsS "https://${h}.${d}/v1/health" && echo
  done
done
```
Expected:
- `dir.example.org` reports `"policy":"open_provider"`, `"version":"0.11.0"`.
- `dir.acme.com` reports `"policy":"org_only"`, `"version":"0.11.0"`.

## 3. Verify Blind `open_provider` Lockdown
Confirm operator user-control routes are permanently blocked on `example.org`:
```bash
curl -s -o /dev/null -w "%{http_code}\n" \
  -H "Authorization: Bearer <EXAMPLE_ORG_ADMIN_TOKEN>" \
  "https://dir.example.org/v1/invites/list"
# Expected: 403
```

## 4. Connect Both Nodes in `FSMP Domain Admin`
1. Connect `example.org` → confirm **Blind Public Node** banner appears, **Users, Revocation & QR Invites** is hidden, and **Refresh Telemetry & Logs** shows `4/4 REACHABLE`.
2. Test **Run Dropbox GC + Vacuum** and **Apply Live Tuning** (e.g., verify PoW updates on `https://dbx.example.org/v1/health`).
3. Switch to **Setup & Connect**, connect `acme.com`, and verify **Managed Domains** shows the domain dropdown with both nodes.
4. Generate a one-time QR invite for `john.doe@acme.com.fsmp.alt` (entering your 6-digit TOTP code if enabled).

## 5. End-to-End Cross-Domain Mail & Thunderbird Test
1. In **FSMP Mail**, create `alice@example.org.fsmp.alt` (Public Account) and redeem `john.doe@acme.com.fsmp.alt` (Organization Invite).
2. Send a message with a multi-MB attachment from `john.doe@acme.com.fsmp.alt` to `alice@example.org.fsmp.alt` — confirm immediate Outbox release → `Sent`.
3. Confirm receipt on `alice@example.org.fsmp.alt`, verify attachment download button feedback (`Downloading...` → `Saved`), and reply back.
4. Optionally add **both** accounts inside Mozilla Thunderbird (`127.0.0.1:1143` IMAP / `:1025` SMTP, Security `None`, full `.fsmp.alt` usernames) and verify isolation, `IDLE` arrival, and MIME attachment round-trip.
