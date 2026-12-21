// FSMP Mail 0.11.0 — Collapsible Compose, Outbox Queuing, Reply/Forward & 25 MiB Attachments.
// ZERO cryptography in JavaScript: files are staged as raw bytes and encrypted in Rust.
(function () {
  const App = window.FsmpApp;
  if (!App) return;

  const MAX_BYTES = 25 * 1024 * 1024;
  const $ = (id) => document.getElementById(id);
  const { api, toast, esc, shell } = App;

  let isSending = false;
  let pendingInReplyTo = null;
  let pendingRefs = [];
  let stagedAtts = [];
  let fwdAtts = [];
  let replacingOutbox = null; // { account, uid }

  function fmtSize(bytes) {
    const b = Number(bytes || 0);
    if (b < 1024) return b + " B";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
    return (b / (1024 * 1024)).toFixed(2) + " MB";
  }

  function sanitizeAddresses(raw) {
    return String(raw || "")
      .split(/[,;]/)
      .map((s) => s.replace(/\s+/g, "").toLowerCase())
      .filter(Boolean)
      .join(", ");
  }

  function totalSelectedBytes() {
    return (
      stagedAtts.reduce((s, a) => s + a.size, 0) +
      fwdAtts.reduce((s, a) => s + Number(a.plain_size || 0), 0)
    );
  }

  function renderComposeAttachments() {
    const quota = $("cmpAttQuota");
    if (quota) quota.textContent = `${fmtSize(totalSelectedBytes())} / 25.00 MB max`;
    const list = $("cmpAttList");
    if (!list) return;
    list.innerHTML = [
      ...fwdAtts.map((a, i) => `<span class="share-chip">📎 ${esc(a.filename)} (${fmtSize(a.plain_size)}) <button type="button" class="chip-x" data-rm-fwd="${i}">✕</button></span>`),
      ...stagedAtts.map((a) => `<span class="share-chip">📎 ${esc(a.filename)} (${fmtSize(a.size)}) <button type="button" class="chip-x" data-rm-stage="${esc(a.stage_id)}">✕</button></span>`),
    ].join("");
    list.querySelectorAll("[data-rm-fwd]").forEach((b) => {
      b.onclick = () => { fwdAtts.splice(Number(b.dataset.rmFwd), 1); renderComposeAttachments(); };
    });
    list.querySelectorAll("[data-rm-stage]").forEach((b) => {
      b.onclick = async () => {
        const id = b.dataset.rmStage;
        stagedAtts = stagedAtts.filter((x) => x.stage_id !== id);
        renderComposeAttachments();
        await api("/api/messages/attachments/unstage", "POST", { stage_id: id }).catch(() => {});
      };
    });
  }

  function resetComposeState() {
    pendingInReplyTo = null;
    pendingRefs = [];
    stagedAtts = [];
    fwdAtts = [];
    replacingOutbox = null;
    renderComposeAttachments();
  }

  function populateFromSelect(preferred) {
    const sel = $("cmpFrom");
    const accounts = App.getState().accounts || [];
    sel.innerHTML = accounts
      .map((a) => `<option value="${esc(a.address)}">${esc(a.address)}</option>`)
      .join("");
    if (preferred && accounts.some((a) => a.address === preferred)) sel.value = preferred;
    else if (App.getActiveAccount() && accounts.some((a) => a.address === App.getActiveAccount())) {
      sel.value = App.getActiveAccount();
    }
  }

  async function loadQuickRecipientChips() {
    const box = $("cmpContactChips");
    const acc = $("cmpFrom").value;
    if (!box || !acc) return;
    try {
      const data = await api(`/api/contacts?account=${encodeURIComponent(acc)}`);
      const seen = new Set();
      const peers = [];
      for (const a of [...(data.recent_peers || []), ...(data.contacts || []).map((c) => c.address)]) {
        if (a && !seen.has(a)) { seen.add(a); peers.push(a); }
      }
      if (!peers.length) { box.innerHTML = ""; return; }
      box.innerHTML = `<span class="muted" style="margin:0">Quick:</span>` +
        peers.slice(0, 8).map((addr) =>
          `<button class="chip" type="button" data-quick-to="${esc(addr)}">${esc(addr.replace(/\.fsmp\.alt$/, ""))}</button>`
        ).join("");
      box.querySelectorAll("[data-quick-to]").forEach((b) => {
        b.onclick = () => {
          const cur = sanitizeAddresses($("cmpTo").value);
          const list = cur ? cur.split(", ") : [];
          if (!list.includes(b.dataset.quickTo)) list.push(b.dataset.quickTo);
          $("cmpTo").value = list.join(", ");
        };
      });
    } catch (_) { box.innerHTML = ""; }
  }

  function openCompose(preferredAccount) {
    App.switchView("mail");
    populateFromSelect(preferredAccount);
    $("composeCard").classList.remove("hidden");
    loadQuickRecipientChips();
    $("composeCard").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function closeCompose() {
    $("composeCard").classList.add("hidden");
  }

  function quoteBody(msg, label) {
    const dt = new Date((msg.sent_at_s || 0) * 1000).toLocaleString();
    const quoted = String(msg.body_text || "").split("\n").map((l) => "> " + l).join("\n");
    return `\n\n--- ${label} ---\nFrom: ${msg.from}\nDate: ${dt}\nSubject: ${msg.subject || "(no subject)"}\n\n${quoted}`;
  }

  function replyToMessage(msg, replyAll) {
    if (!msg) return;
    resetComposeState();
    const me = (msg.account || App.getActiveAccount()).toLowerCase();
    const subj = String(msg.subject || "");
    const toSet = new Set();
    if (msg.from) toSet.add(msg.from);
    if (replyAll) (msg.to || []).forEach((a) => a && a.toLowerCase() !== me && toSet.add(a));
    const ccList = replyAll ? (msg.cc || []).filter((a) => a && a.toLowerCase() !== me && !toSet.has(a)) : [];
    pendingInReplyTo = msg.msg_id_hex || null;
    pendingRefs = msg.msg_id_hex ? [msg.msg_id_hex] : [];
    openCompose(msg.account);
    $("cmpTo").value = Array.from(toSet).join(", ");
    $("cmpCc").value = ccList.join(", ");
    $("cmpSubject").value = /^re:/i.test(subj) ? subj : "Re: " + subj;
    $("cmpBody").value = quoteBody(msg, "Original message");
    $("cmpBody").focus();
    $("cmpBody").setSelectionRange(0, 0);
  }

  function forwardMessage(msg) {
    if (!msg) return;
    resetComposeState();
    const subj = String(msg.subject || "");
    const acc = msg.account || App.getActiveAccount();
    fwdAtts = (msg.attachments || []).map((a) => ({
      account: acc, uid: msg.imap_uid, blob_id_hex: a.blob_id_hex,
      filename: a.filename, mime_type: a.mime_type, plain_size: a.plain_size,
    }));
    openCompose(acc);
    $("cmpTo").value = "";
    $("cmpCc").value = "";
    $("cmpSubject").value = /^fwd:/i.test(subj) ? subj : "Fwd: " + subj;
    $("cmpBody").value = quoteBody(msg, "Forwarded message");
    renderComposeAttachments();
    $("cmpTo").focus();
  }

  function editOutboxMessage(msg) {
    if (!msg) return;
    resetComposeState();
    replacingOutbox = { account: msg.account, uid: msg.imap_uid };
    openCompose(msg.account);
    $("cmpTo").value = (msg.to || []).join(", ");
    $("cmpCc").value = (msg.cc || []).join(", ");
    $("cmpSubject").value = msg.subject || "";
    $("cmpBody").value = msg.body_text || "";
    $("cmpTo").focus();
  }

  async function stageSelectedFiles(fileList) {
    const files = Array.from(fileList || []);
    const btn = $("btnSendMail");
    for (const file of files) {
      if (totalSelectedBytes() + file.size > MAX_BYTES) {
        toast(`Cannot attach '${file.name}': exceeds 25 MB total limit.`, true);
        continue;
      }
      if (btn) btn.disabled = true;
      toast(`Staging '${file.name}' (${fmtSize(file.size)})...`);
      try {
        const mime = file.type || "application/octet-stream";
        const url = `/api/messages/attachments/stage?filename=${encodeURIComponent(file.name)}&mime=${encodeURIComponent(mime)}`;
        const res = await fetch(url, {
          method: "POST",
          headers: { Authorization: "Bearer " + App.getToken() },
          body: file,
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || "HTTP " + res.status);
        stagedAtts.push({ stage_id: data.stage_id, filename: data.filename, mime_type: data.mime_type, size: data.size });
        renderComposeAttachments();
        toast(`Attached '${data.filename}'`);
      } catch (e) {
        toast(`Attachment error: ${e.message}`, true);
      } finally {
        if (btn && !isSending) btn.disabled = false;
      }
    }
  }

  async function sendCurrentMessage() {
    if (isSending) return;
    const to = sanitizeAddresses($("cmpTo").value);
    const cc = sanitizeAddresses($("cmpCc").value);
    $("cmpTo").value = to;
    $("cmpCc").value = cc;
    if (!to) { toast("Enter at least one recipient (.fsmp.alt).", true); return; }
    const btn = $("btnSendMail");
    isSending = true;
    if (btn) btn.disabled = true;
    try {
      await api("/api/messages/send", "POST", {
        account: $("cmpFrom").value || App.getActiveAccount(),
        to, cc,
        subject: $("cmpSubject").value,
        body: $("cmpBody").value,
        in_reply_to: pendingInReplyTo,
        references: pendingRefs,
        staged_attachment_ids: stagedAtts.map((a) => a.stage_id),
        forward_attachments: fwdAtts.map((a) => ({ account: a.account, uid: a.uid, blob_id_hex: a.blob_id_hex })),
      });
      const oldOutbox = replacingOutbox;
      $("cmpTo").value = "";
      $("cmpCc").value = "";
      $("cmpSubject").value = "";
      $("cmpBody").value = "";
      resetComposeState();
      closeCompose();
      if (oldOutbox) {
        await api("/api/messages/delete", "POST", oldOutbox).catch(() => {});
      }
      toast("⏳ Sending in Outbox...", false, true);
      App.refreshStatus(false);
      setTimeout(() => App.refreshStatus(true), 600);
      setTimeout(() => App.refreshStatus(true), 1800);
      setTimeout(() => App.refreshStatus(true), 4000);
    } catch (e) {
      toast("Send failed: " + e.message, true);
    } finally {
      isSending = false;
      if (btn) btn.disabled = false;
    }
  }

  function renderReaderAttachments(msg) {
    const box = $("rdAttachments");
    if (!box) return;
    const atts = msg?.attachments || [];
    if (!atts.length) { box.classList.add("hidden"); box.innerHTML = ""; return; }
    box.classList.remove("hidden");
    const account = msg.account || App.getActiveAccount();
    box.innerHTML = `<div class="muted"><strong>Attachments (${atts.length})</strong></div>` +
      atts.map((a) =>
        `<div class="att-row"><span>📎 ${esc(a.filename)} <span class="muted">(${fmtSize(a.plain_size)})</span></span><button type="button" class="btn btn-ghost btn-sm" data-dl-blob="${esc(a.blob_id_hex)}" data-dl-name="${esc(a.filename)}" data-dl-mime="${esc(a.mime_type)}">⬇ Download</button></div>`
      ).join("");
    box.querySelectorAll("[data-dl-blob]").forEach((btn) => {
      btn.onclick = async () => {
        if (btn.disabled) return;
        const origLabel = btn.textContent;
        btn.disabled = true;
        btn.textContent = "⏳ Downloading...";
        toast("⏳ Downloading " + btn.dataset.dlName + "...", false, true);
        let saved = false;
        try {
          if (shell === "android" && window.FsmpBridgeCtl?.saveAttachmentFromUrl) {
            await new Promise((res) => setTimeout(res, 30));
            const urlPath = `/api/messages/attachment/raw?account=${encodeURIComponent(account)}&uid=${encodeURIComponent(msg.imap_uid)}&blob_id=${encodeURIComponent(btn.dataset.dlBlob)}`;
            const r = JSON.parse(window.FsmpBridgeCtl.saveAttachmentFromUrl(urlPath, btn.dataset.dlName, btn.dataset.dlMime));
            saved = Boolean(r.ok);
            toast(r.ok ? "Saved: " + (r.path || btn.dataset.dlName) : "Download error: " + (r.error || "failed"), !r.ok);
          } else {
            const r = await api("/api/messages/attachment/save", "POST", { account, uid: msg.imap_uid, blob_id_hex: btn.dataset.dlBlob });
            saved = true;
            toast("Saved: " + (r.saved_path || r.filename));
          }
        } catch (e) { toast("Download error: " + e.message, true); }
        finally {
          if (saved) {
            btn.textContent = "✓ Saved";
            setTimeout(() => { btn.textContent = origLabel; btn.disabled = false; }, 2500);
          } else {
            btn.textContent = origLabel;
            btn.disabled = false;
          }
        }
      };
    });
  }

  $("btnCompose").onclick = () => {
    const accounts = App.getState().accounts || [];
    if (!accounts.length) { toast("Create an account first.", true); App.switchView("accounts"); return; }
    resetComposeState();
    $("cmpTo").value = ""; $("cmpCc").value = ""; $("cmpSubject").value = ""; $("cmpBody").value = "";
    const mb = window.FsmpMail?.getSelectedMailbox();
    openCompose(mb && mb !== "*" ? mb : App.getActiveAccount());
    $("cmpTo").focus();
  };
  $("btnCancelCompose").onclick = closeCompose;
  $("btnSendMail").onclick = sendCurrentMessage;
  $("cmpFrom").onchange = loadQuickRecipientChips;
  $("cmpAttFiles").onchange = async (e) => { await stageSelectedFiles(e.target.files); e.target.value = ""; };
  renderComposeAttachments();

  window.FsmpCompose = {
    openCompose, closeCompose, replyToMessage, forwardMessage, editOutboxMessage,
    sendCurrentMessage, renderReaderAttachments, resetComposeState,
  };
})();
