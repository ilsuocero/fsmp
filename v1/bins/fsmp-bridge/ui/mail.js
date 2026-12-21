// FSMP Mail 0.11.0 — Unified Mail List, Folder Navigation, Search & Split-Pane Reader.
(function () {
  const App = window.FsmpApp;
  if (!App) return;

  const $ = (id) => document.getElementById(id);
  const { api, toast, esc, trustBadge } = App;

  let selectedMailbox = "*";
  let selectedFolder = "INBOX";
  let searchQuery = "";
  let selectedKey = ""; // "<account>::<uid>"
  let currentMsg = null;
  let lastMessages = [];
  let lastDigest = "";

  const FOLDERS = [
    ["INBOX", "Inbox"],
    ["Outbox", "Outbox"],
    ["Sent", "Sent"],
    ["Archive", "Archive"],
    ["Trash", "Trash"],
  ];

  function renderChips() {
    const accounts = App.getState().accounts || [];
    const totalUnread = accounts.reduce((s, a) => s + (a.unread_count || 0), 0);
    const mbBox = $("mailboxChips");
    if (mbBox) {
      const chips = [
        `<button class="chip ${selectedMailbox === "*" ? "active" : ""}" data-mb="*" type="button">All Mailboxes${totalUnread > 0 ? `<span class="badge-ct">${totalUnread}</span>` : ""}</button>`,
        ...accounts.map((a) => {
          const u = a.unread_count || 0;
          const short = a.address.replace(/\.fsmp\.alt$/, "");
          return `<button class="chip ${selectedMailbox === a.address ? "active" : ""}" data-mb="${esc(a.address)}" type="button">${esc(short)}${u > 0 ? `<span class="badge-ct">${u}</span>` : ""}</button>`;
        }),
      ];
      mbBox.innerHTML = chips.join("");
      mbBox.querySelectorAll("[data-mb]").forEach((b) => {
        b.onclick = () => setMailbox(b.dataset.mb);
      });
    }

    const filtered = selectedMailbox === "*" ? accounts : accounts.filter((a) => a.address === selectedMailbox);
    const counts = {
      INBOX: filtered.reduce((s, a) => s + (a.unread_count || 0), 0),
      Outbox: filtered.reduce((s, a) => s + (a.outbox_count || 0), 0),
      Sent: filtered.reduce((s, a) => s + (a.sent_count || 0), 0),
      Archive: filtered.reduce((s, a) => s + (a.archive_count || 0), 0),
      Trash: filtered.reduce((s, a) => s + (a.trash_count || 0), 0),
    };
    const outboxFailed = filtered.reduce((s, a) => s + (a.outbox_failed_count || 0), 0);
    const fBox = $("folderChips");
    if (fBox) {
      fBox.innerHTML = FOLDERS.map(([id, label]) => {
        const ct = counts[id] || 0;
        const cls = id === "Outbox" && ct > 0 ? (outboxFailed > 0 ? "danger" : "warn") : "";
        return `<button class="chip ${selectedFolder === id ? "active" : ""}" data-folder="${id}" type="button">${label}${ct > 0 ? `<span class="badge-ct ${cls}">${ct}</span>` : ""}</button>`;
      }).join("");
      fBox.querySelectorAll("[data-folder]").forEach((b) => {
        b.onclick = () => setFolder(b.dataset.folder, true);
      });
    }
  }

  function renderReader(msg) {
    currentMsg = msg;
    const layout = $("mailLayout");
    const placeholder = $("rdPlaceholder");
    const content = $("rdContent");
    if (!msg) {
      placeholder.classList.remove("hidden");
      content.classList.add("hidden");
      layout.classList.remove("mobile-reading");
      return;
    }
    placeholder.classList.add("hidden");
    content.classList.remove("hidden");
    $("rdSubject").textContent = msg.subject || "(no subject)";
    $("rdFrom").textContent = msg.from;
    $("rdTo").textContent = (msg.to || []).join(", ") + ((msg.cc || []).length ? " | CC: " + msg.cc.join(", ") : "");
    $("rdDate").textContent = new Date((msg.sent_at_s || 0) * 1000).toLocaleString();
    $("rdAccount").textContent = msg.account || App.getActiveAccount();
    $("rdTrustWrap").innerHTML = trustBadge(msg.trust_header) + ` <span class="muted">${esc(msg.trust_header)}</span>`;
    $("rdBody").textContent = msg.body_text || "";
    window.FsmpCompose?.renderReaderAttachments(msg);

    const isOutbox = msg.folder === "Outbox";
    const isFailed = String(msg.trust_header || "").includes("outbox-failed");
    const isTrash = msg.folder === "Trash";
    const isArchive = msg.folder === "Archive";

    $("btnReplyMsg").classList.toggle("hidden", isOutbox);
    $("btnReplyAllMsg").classList.toggle("hidden", isOutbox);
    $("btnForwardMsg").classList.toggle("hidden", isOutbox);
    $("btnToggleReadMsg").classList.toggle("hidden", isOutbox);
    $("btnToggleReadMsg").textContent = msg.read ? "Mark Unread" : "Mark Read";
    $("btnArchiveMsg").classList.toggle("hidden", isOutbox);
    $("btnArchiveMsg").textContent = isArchive || isTrash ? "Move to Inbox" : "Archive";
    $("btnTrashMsg").classList.toggle("hidden", isOutbox || isTrash);
    $("btnRetryOutboxMsg").classList.toggle("hidden", !(isOutbox && isFailed));
    $("btnEditOutboxMsg").classList.toggle("hidden", !isOutbox);
    const errBox = $("rdOutboxErr");
    if (errBox) {
      if (isOutbox && isFailed) {
        const reason = String(msg.trust_header || "").replace(/^.*outbox-failed:\s*/i, "");
        errBox.textContent = "Delivery failed: " + reason;
        errBox.classList.remove("hidden");
      } else {
        errBox.textContent = "";
        errBox.classList.add("hidden");
      }
    }
  }

  function renderList(messages) {
    const list = $("msgList");
    const accounts = App.getState().accounts || [];
    if (!accounts.length) {
      list.innerHTML = `<div class="muted empty-reader">No account configured yet. Open <strong>Accounts</strong> to create a public mailbox, activate an org invite, or generate a QR identity.</div>`;
      renderReader(null);
      return;
    }
    const q = searchQuery.trim().toLowerCase();
    const visible = q
      ? messages.filter((m) =>
          `${m.subject} ${m.from} ${(m.to || []).join(" ")} ${m.body_text}`.toLowerCase().includes(q)
        )
      : messages;
    if (!visible.length) {
      list.innerHTML = `<div class="muted empty-reader">No messages in ${esc(selectedFolder)}.</div>`;
      if (!selectedKey) renderReader(null);
      return;
    }
    list.innerHTML = visible
      .map((m) => {
        const key = `${m.account}::${m.imap_uid}`;
        const peer = selectedFolder === "Sent" || selectedFolder === "Outbox"
          ? `To: ${(m.to || []).join(", ")}`
          : m.from;
        const dt = new Date((m.sent_at_s || 0) * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
        const attCount = (m.attachments || []).length;
        const attBadge = attCount ? `<span class="pill">📎 ${attCount}</span>` : "";
        const mbBadge = selectedMailbox === "*" ? `<span class="pill accent">${esc(String(m.account || "").replace(/\.fsmp\.alt$/, ""))}</span>` : "";
        const preview = String(m.body_text || "").replace(/\s+/g, " ").trim().slice(0, 110);
        return `
          <div class="mail-row ${m.read ? "" : "unread"} ${selectedKey === key ? "selected" : ""}" data-key="${esc(key)}">
            <div class="mail-row-top">
              <span class="mail-peer">${esc(peer)}</span>
              <span>${esc(dt)}</span>
            </div>
            <div class="mail-subj">${esc(m.subject || "(no subject)")}</div>
            <div class="mail-prev">${esc(preview || "(empty message)")}</div>
            <div class="mail-row-foot">${trustBadge(m.trust_header)}${attBadge}${mbBadge}<button type="button" class="btn btn-danger msg-del-btn" data-del-acc="${esc(m.account)}" data-del-uid="${m.imap_uid}" title="Delete permanently">🗑</button></div>
          </div>`;
      })
      .join("");

    list.querySelectorAll("[data-del-uid]").forEach((b) => {
      b.onclick = (e) => {
        e.stopPropagation();
        deleteMessage(b.dataset.delAcc, Number(b.dataset.delUid), false);
      };
    });
    list.querySelectorAll(".mail-row").forEach((row) => {
      row.onclick = () => {
        const key = row.dataset.key;
        const msg = visible.find((x) => `${x.account}::${x.imap_uid}` === key);
        if (msg) openMessage(msg);
      };
    });

    const active = visible.find((x) => `${x.account}::${x.imap_uid}` === selectedKey) || null;
    if (active) renderReader(active);
    else if (!currentMsg || !messages.some((x) => `${x.account}::${x.imap_uid}` === selectedKey)) {
      selectedKey = "";
      renderReader(null);
    }
  }

  async function openMessage(msg) {
    selectedKey = `${msg.account}::${msg.imap_uid}`;
    App.setActiveAccount(msg.account);
    renderReader(msg);
    $("mailLayout").classList.add("mobile-reading");
    document.querySelectorAll(".mail-row").forEach((el) => {
      el.classList.toggle("selected", el.dataset.key === selectedKey);
    });
    if (!msg.read && msg.folder === "INBOX") {
      await api("/api/messages/read", "POST", { account: msg.account, uid: msg.imap_uid, read: true }).catch(() => {});
      msg.read = true;
      App.refreshStatus(true);
    }
  }

  async function refreshMessages(silent = false) {
    renderChips();
    const accounts = App.getState().accounts || [];
    if (!accounts.length) {
      renderList([]);
      return;
    }
    try {
      const target = selectedMailbox === "*" ? "*" : selectedMailbox;
      const data = await api(`/api/messages?account=${encodeURIComponent(target)}&folder=${encodeURIComponent(selectedFolder)}`);
      const msgs = data.messages || [];
      const digest = `${selectedMailbox}|${selectedFolder}|${searchQuery}|${selectedKey}|${JSON.stringify(msgs)}`;
      if (silent && digest === lastDigest) return;
      lastDigest = digest;
      lastMessages = msgs;
      renderList(msgs);
    } catch (e) {
      if (!silent) toast("Message load error: " + e.message, true);
    }
  }

  async function deleteMessage(account, uid, fromReader) {
    if (!account || uid == null) return;
    try {
      await api("/api/messages/delete", "POST", { account, uid: Number(uid) });
      if (fromReader || selectedKey === `${account}::${uid}`) {
        selectedKey = "";
        renderReader(null);
      }
      lastDigest = "";
      toast("Message deleted");
      await App.refreshStatus(false);
    } catch (e) { toast("Delete failed: " + e.message, true); }
  }

  async function moveCurrent(folder, label) {
    if (!currentMsg) return;
    try {
      await api("/api/messages/move", "POST", { account: currentMsg.account, uid: currentMsg.imap_uid, folder });
      selectedKey = "";
      renderReader(null);
      lastDigest = "";
      toast(label);
      await App.refreshStatus(false);
    } catch (e) { toast("Move failed: " + e.message, true); }
  }

  function setMailbox(mb) {
    selectedMailbox = mb;
    if (mb !== "*") App.setActiveAccount(mb);
    selectedKey = "";
    lastDigest = "";
    refreshMessages(false);
  }

  function setFolder(folder, refresh = true) {
    selectedFolder = folder;
    selectedKey = "";
    lastDigest = "";
    $("mailLayout")?.classList.remove("mobile-reading");
    if (refresh) refreshMessages(false);
  }

  $("mailSearch").oninput = (e) => {
    searchQuery = e.target.value || "";
    renderList(lastMessages);
  };
  $("btnCloseReader").onclick = () => $("mailLayout").classList.remove("mobile-reading");
  $("btnReplyMsg").onclick = () => window.FsmpCompose?.replyToMessage(currentMsg, false);
  $("btnReplyAllMsg").onclick = () => window.FsmpCompose?.replyToMessage(currentMsg, true);
  $("btnForwardMsg").onclick = () => window.FsmpCompose?.forwardMessage(currentMsg);
  $("btnDeleteMsg").onclick = () => currentMsg && deleteMessage(currentMsg.account, currentMsg.imap_uid, true);
  $("btnToggleReadMsg").onclick = async () => {
    if (!currentMsg) return;
    const next = !currentMsg.read;
    await api("/api/messages/read", "POST", { account: currentMsg.account, uid: currentMsg.imap_uid, read: next }).catch((e) => toast(e.message, true));
    currentMsg.read = next;
    lastDigest = "";
    App.refreshStatus(false);
  };
  $("btnArchiveMsg").onclick = () => {
    if (!currentMsg) return;
    const target = currentMsg.folder === "Archive" || currentMsg.folder === "Trash" ? "INBOX" : "Archive";
    moveCurrent(target, target === "INBOX" ? "Moved to Inbox" : "Archived");
  };
  $("btnTrashMsg").onclick = () => moveCurrent("Trash", "Moved to Trash");
  $("btnRetryOutboxMsg").onclick = async () => {
    if (!currentMsg) return;
    try {
      await api("/api/messages/retry", "POST", { account: currentMsg.account, uid: currentMsg.imap_uid });
      lastDigest = "";
      toast("⏳ Retrying delivery in background...", false, true);
      App.refreshStatus(false);
    } catch (e) { toast("Retry failed: " + e.message, true); }
  };
  $("btnEditOutboxMsg").onclick = () => window.FsmpCompose?.editOutboxMessage(currentMsg);

  window.FsmpMail = {
    refreshMessages,
    setFolder,
    setMailbox,
    openMessage,
    deleteMessage,
    getSelectedMailbox: () => selectedMailbox,
  };
})();
