// FSMP Mail 0.10.0 — Compose Send Lock, Reply/Reply All/Forward, and 25 MiB Attachments UI.
// ZERO cryptography in JavaScript: files are staged as raw binary bytes and encrypted in Rust.
(function () {
  const App = window.FsmpApp;
  if (!App) return;

  const MAX_BYTES = 25 * 1024 * 1024;
  const $ = (id) => document.getElementById(id);
  const { api, toast, esc, shell } = App;

  let isSending = false;
  let pendingInReplyTo = null;
  let pendingRefs = [];
  let stagedAtts = []; // [{ stage_id, filename, mime_type, size }]
  let fwdAtts = [];    // [{ account, uid, blob_id_hex, filename, mime_type, plain_size }]

  function fmtSize(bytes) {
    const b = Number(bytes || 0);
    if (b < 1024) return b + " B";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
    return (b / (1024 * 1024)).toFixed(2) + " MB";
  }

  function totalSelectedBytes() {
    return (
      stagedAtts.reduce((s, a) => s + a.size, 0) +
      fwdAtts.reduce((s, a) => s + Number(a.plain_size || 0), 0)
    );
  }

  function renderComposeAttachments() {
    const quota = $("cmpAttQuota");
    if (quota) {
      quota.textContent = `${fmtSize(totalSelectedBytes())} / 25.00 MB max`;
    }
    const list = $("cmpAttList");
    if (!list) return;
    const chips = [
      ...fwdAtts.map(
        (a, i) =>
          `<span class="share-chip">📎 ${esc(a.filename)} (${fmtSize(a.plain_size)}) <button type="button" class="chip-x" data-rm-fwd="${i}">✕</button></span>`
      ),
      ...stagedAtts.map(
        (a) =>
          `<span class="share-chip">📎 ${esc(a.filename)} (${fmtSize(a.size)}) <button type="button" class="chip-x" data-rm-stage="${esc(a.stage_id)}">✕</button></span>`
      ),
    ];
    list.innerHTML = chips.join("");
    list.querySelectorAll("[data-rm-fwd]").forEach((b) => {
      b.onclick = () => {
        fwdAtts.splice(Number(b.dataset.rmFwd), 1);
        renderComposeAttachments();
      };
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
    renderComposeAttachments();
  }

  function quoteBody(msg, headerLabel) {
    const dt = new Date((msg.sent_at_s || 0) * 1000).toLocaleString();
    const quoted = String(msg.body_text || "")
      .split("\n")
      .map((line) => "> " + line)
      .join("\n");
    return `\n\n--- ${headerLabel} ---\nFrom: ${msg.from}\nDate: ${dt}\nSubject: ${msg.subject || "(no subject)"}\n\n${quoted}`;
  }

  function replyToMessage(msg, replyAll) {
    if (!msg) return;
    resetComposeState();
    const me = App.getActiveAccount().toLowerCase();
    const subj = String(msg.subject || "");
    const toSet = new Set();
    if (msg.from) toSet.add(msg.from);
    if (replyAll) {
      (msg.to || []).forEach((addr) => {
        if (addr && addr.toLowerCase() !== me) toSet.add(addr);
      });
    }
    const ccList = replyAll
      ? (msg.cc || []).filter((addr) => addr && addr.toLowerCase() !== me && !toSet.has(addr))
      : [];

    pendingInReplyTo = msg.msg_id_hex || null;
    pendingRefs = msg.msg_id_hex ? [msg.msg_id_hex] : [];

    App.switchView("compose");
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
    const me = App.getActiveAccount();
    fwdAtts = (msg.attachments || []).map((a) => ({
      account: me,
      uid: msg.imap_uid,
      blob_id_hex: a.blob_id_hex,
      filename: a.filename,
      mime_type: a.mime_type,
      plain_size: a.plain_size,
    }));

    App.switchView("compose");
    $("cmpTo").value = "";
    $("cmpCc").value = "";
    $("cmpSubject").value = /^fwd:/i.test(subj) ? subj : "Fwd: " + subj;
    $("cmpBody").value = quoteBody(msg, "Forwarded message");
    renderComposeAttachments();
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
        stagedAtts.push({
          stage_id: data.stage_id,
          filename: data.filename,
          mime_type: data.mime_type,
          size: data.size,
        });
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
    const to = $("cmpTo").value.trim();
    if (!to) {
      toast("Enter at least one recipient (.fsmp.alt).", true);
      return;
    }
    const btn = $("btnSendMail");
    const origLabel = btn ? btn.textContent : "";
    isSending = true;
    if (btn) {
      btn.disabled = true;
      btn.textContent = "⏳ Encrypting, uploading & solving PoW...";
    }
    try {
      await api("/api/messages/send", "POST", {
        account: App.getActiveAccount(),
        to,
        cc: $("cmpCc").value,
        subject: $("cmpSubject").value,
        body: $("cmpBody").value,
        in_reply_to: pendingInReplyTo,
        references: pendingRefs,
        staged_attachment_ids: stagedAtts.map((a) => a.stage_id),
        forward_attachments: fwdAtts.map((a) => ({
          account: a.account,
          uid: a.uid,
          blob_id_hex: a.blob_id_hex,
        })),
      });
      toast("Message encrypted and sent via OHTTP!");
      $("cmpTo").value = "";
      $("cmpCc").value = "";
      $("cmpSubject").value = "";
      $("cmpBody").value = "";
      resetComposeState();
      App.switchView("sent");
    } catch (e) {
      toast("Send failed: " + e.message, true);
    } finally {
      isSending = false;
      if (btn) {
        btn.disabled = false;
        btn.textContent = origLabel || "🔒 Encrypt & Send";
      }
    }
  }

  function renderReaderAttachments(msg) {
    const box = $("rdAttachments");
    if (!box) return;
    const atts = msg?.attachments || [];
    if (!atts.length) {
      box.classList.add("hidden");
      box.innerHTML = "";
      return;
    }
    box.classList.remove("hidden");
    const account = App.getActiveAccount();
    box.innerHTML =
      `<div class="muted" style="margin-bottom:4px"><strong>Attachments (${atts.length})</strong></div>` +
      atts
        .map(
          (a) =>
            `<div class="att-row"><span>📎 ${esc(a.filename)} <span class="muted">(${fmtSize(a.plain_size)})</span></span><button type="button" class="btn btn-ghost btn-sm" data-dl-blob="${esc(a.blob_id_hex)}" data-dl-name="${esc(a.filename)}" data-dl-mime="${esc(a.mime_type)}">⬇ Download</button></div>`
        )
        .join("");

    box.querySelectorAll("[data-dl-blob]").forEach((btn) => {
      btn.onclick = async () => {
        const blobId = btn.dataset.dlBlob;
        const filename = btn.dataset.dlName;
        const mime = btn.dataset.dlMime;
        btn.disabled = true;
        try {
          if (shell === "android" && window.FsmpBridgeCtl?.saveAttachmentFromUrl) {
            const urlPath = `/api/messages/attachment/raw?account=${encodeURIComponent(account)}&uid=${encodeURIComponent(msg.imap_uid)}&blob_id=${encodeURIComponent(blobId)}`;
            const r = JSON.parse(window.FsmpBridgeCtl.saveAttachmentFromUrl(urlPath, filename, mime));
            if (r.ok) toast("Saved: " + (r.path || filename));
            else toast("Download error: " + (r.error || "failed"), true);
          } else {
            const r = await api("/api/messages/attachment/save", "POST", {
              account,
              uid: msg.imap_uid,
              blob_id_hex: blobId,
            });
            toast("Saved: " + (r.saved_path || r.filename));
          }
        } catch (e) {
          toast("Download error: " + e.message, true);
        } finally {
          btn.disabled = false;
        }
      };
    });
  }

  async function deleteMessage(uid, fromReader) {
    if (uid == null || !App.getActiveAccount()) return;
    try {
      await api("/api/messages/delete", "POST", {
        account: App.getActiveAccount(),
        uid: Number(uid),
      });
      if (fromReader) {
        $("msgReader").classList.add("hidden");
        $("msgList").classList.remove("hidden");
      }
      toast("Message deleted");
      await App.refreshStatus();
    } catch (e) {
      toast("Delete failed: " + e.message, true);
    }
  }

  const fileInput = $("cmpAttFiles");
  if (fileInput) {
    fileInput.onchange = async (e) => {
      await stageSelectedFiles(e.target.files);
      e.target.value = "";
    };
  }
  renderComposeAttachments();

  window.FsmpCompose = {
    replyToMessage,
    forwardMessage,
    deleteMessage,
    sendCurrentMessage,
    renderReaderAttachments,
    resetComposeState,
  };
})();
