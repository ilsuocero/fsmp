// FSMP Mail 0.11.0 — Bidirectional QR Device Pairing & Sovereign Backup/Recovery UI.
// ZERO cryptography in JavaScript: all Argon2id, XChaCha20-Poly1305, VSS, Ed25519,
// X-Wing, OHTTP, and QR SVG generation execute strictly in Rust.
(function () {
  const App = window.FsmpApp;
  if (!App) return;

  const $ = (id) => document.getElementById(id);
  const { api, toast, esc, shell, bindCombo, readCombo } = App;

  let rxPollTimer = null;
  let camStream = null;
  let camTimer = null;
  let fulfillAddress = "";
  let preferredBackupAddr = "";
  let loadedShares = []; // [{ filename, index, content }]
  let lastExportedShares = [];

  bindCombo("rxDbxSel", "rxDbxCustom");
  bindCombo("rxOhttpSel", "rxOhttpCustom");

  function stopCamera() {
    if (camTimer) { clearInterval(camTimer); camTimer = null; }
    if (camStream) { camStream.getTracks().forEach((t) => t.stop()); camStream = null; }
    ["impQrVideo", "fulfillQrVideo"].forEach((id) => $(id)?.classList.add("hidden"));
    ["btnStopImpQr", "btnStopFulfillQr"].forEach((id) => $(id)?.classList.add("hidden"));
  }

  async function startCamera(videoId, stopBtnId, statusId, onDetected) {
    stopCamera();
    const video = $(videoId);
    const status = $(statusId);
    const stopBtn = $(stopBtnId);
    if (!status || !video) return;
    status.classList.remove("hidden");
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      status.textContent = "Camera unavailable in this WebView. Paste the pairing URI below instead.";
      return;
    }
    try {
      camStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
      video.srcObject = camStream;
      await video.play();
      video.classList.remove("hidden");
      stopBtn?.classList.remove("hidden");
      if (typeof window.BarcodeDetector === "undefined") {
        status.textContent = "Camera active, but BarcodeDetector is unavailable — copy & paste the pairing URI below.";
        return;
      }
      const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
      status.textContent = "Point your camera at the Desktop QR code...";
      camTimer = setInterval(async () => {
        try {
          const codes = await detector.detect(video);
          if (codes && codes.length > 0 && codes[0].rawValue) {
            const val = codes[0].rawValue.trim();
            stopCamera();
            status.textContent = "QR code captured! Enter the 6-digit PIN and confirm.";
            onDetected(val);
          }
        } catch (_) {}
      }, 350);
    } catch (e) {
      status.textContent = "Camera permission denied or unavailable (" + e.message + "). Paste the pairing URI below.";
    }
  }

  function stopRxPoll() {
    if (rxPollTimer) { clearInterval(rxPollTimer); rxPollTimer = null; }
  }

  // --- Direction 1 (Desktop -> Phone) ---
  async function openExportPairing(address) {
    stopCamera();
    $("pairModal").classList.remove("hidden");
    $("pairModalTitle").textContent = "📱 Link Phone — " + address;
    $("pairFulfillPanel").classList.add("hidden");
    $("pairExportPanel").classList.remove("hidden");
    $("pairExportQr").innerHTML = "";
    $("pairExportPin").textContent = "......";
    $("pairExportUri").value = "Generating device grant & uploading via OHTTP...";
    try {
      const r = await api("/api/pairing/export-start", "POST", { address });
      $("pairExportQr").innerHTML = r.qr_svg || "";
      $("pairExportPin").textContent = r.pin;
      $("pairExportUri").value = r.pairing_uri;
      toast("Pairing QR ready for " + address);
    } catch (e) {
      $("pairExportUri").value = "Error: " + e.message;
      toast("Pairing error: " + e.message, true);
    }
  }

  async function importPairingUri(uri, pin) {
    try {
      const r = await api("/api/pairing/import", "POST", { pairing_uri: uri, pin });
      App.setActiveAccount(r.address);
      toast("Account linked: " + r.address);
      await App.refreshStatus();
      App.switchView("inbox");
    } catch (e) {
      toast("Link failed: " + e.message, true);
    }
  }

  // --- Direction 2 (Phone -> Desktop: Desktop ALWAYS emits QR) ---
  async function startReceiveDesktop() {
    stopRxPoll();
    $("rxDesktopOut").classList.remove("hidden");
    $("btnCancelReceiveDesktop").classList.remove("hidden");
    $("rxDesktopQr").innerHTML = "";
    $("rxDesktopPin").textContent = "......";
    $("rxDesktopStatus").textContent = "Uploading desktop request via OHTTP...";
    try {
      const r = await api("/api/pairing/receive-start", "POST", {
        dropbox_url: readCombo("rxDbxSel", "rxDbxCustom"),
        ohttp_url: readCombo("rxOhttpSel", "rxOhttpCustom"),
      });
      $("rxDesktopQr").innerHTML = r.qr_svg || "";
      $("rxDesktopPin").textContent = r.pin;
      $("rxDesktopUri").value = r.pairing_uri;
      $("rxDesktopStatus").textContent = "Waiting for phone to scan (expires in " + r.expires_in_s + "s)...";
      rxPollTimer = setInterval(async () => {
        try {
          const p = await api("/api/pairing/receive-poll", "POST");
          if (p.status === "waiting") {
            $("rxDesktopStatus").textContent = "Waiting for phone to scan (" + p.remaining_s + "s left)...";
          } else if (p.status === "completed") {
            stopRxPoll();
            $("rxDesktopOut").classList.add("hidden");
            $("btnCancelReceiveDesktop").classList.add("hidden");
            App.setActiveAccount(p.address);
            toast("Account linked on Desktop: " + p.address);
            await App.refreshStatus();
            App.switchView("inbox");
          } else if (p.status === "expired" || p.status === "idle") {
            stopRxPoll();
            $("rxDesktopStatus").textContent = "Pairing session expired. Click Generate again.";
          }
        } catch (e) {
          $("rxDesktopStatus").textContent = "Poll error: " + e.message;
        }
      }, 3000);
    } catch (e) {
      $("rxDesktopStatus").textContent = "Error: " + e.message;
      toast("Receive QR error: " + e.message, true);
    }
  }

  async function cancelReceiveDesktop() {
    stopRxPoll();
    await api("/api/pairing/receive-cancel", "POST").catch(() => {});
    $("rxDesktopOut").classList.add("hidden");
    $("btnCancelReceiveDesktop").classList.add("hidden");
    toast("Pairing cancelled");
  }

  function openFulfillDesktop(address) {
    stopCamera();
    fulfillAddress = address;
    $("pairModal").classList.remove("hidden");
    $("pairModalTitle").textContent = "🖥️ Link Desktop — " + address;
    $("pairExportPanel").classList.add("hidden");
    $("pairFulfillPanel").classList.remove("hidden");
    $("fulfillPairUri").value = "";
    $("fulfillPairPin").value = "";
    $("fulfillQrStatus").classList.add("hidden");
  }

  // --- Backup & Recovery Helpers ---
  function saveFile(filename, content) {
    if (shell === "android" && window.FsmpBridgeCtl?.saveBackupFile) {
      try {
        const res = JSON.parse(window.FsmpBridgeCtl.saveBackupFile(filename, content));
        if (res.ok) {
          toast("Saved: " + (res.path || filename));
          return;
        }
        toast("Save error: " + (res.error || "failed"), true);
      } catch (e) {
        toast("Save error: " + e.message, true);
      }
      return;
    }
    const blob = new Blob([content], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast("Downloaded: " + filename);
  }

  function shareFile(filename, content) {
    if (shell === "android" && window.FsmpBridgeCtl?.shareBackupFile) {
      window.FsmpBridgeCtl.shareBackupFile(filename, content);
      return;
    }
    saveFile(filename, content);
  }

  function refreshBackupView() {
    const sel = $("bkAccountSelect");
    const accounts = App.getState().accounts || [];
    const prev = preferredBackupAddr || sel.value || App.getActiveAccount();
    sel.innerHTML = "";
    if (!accounts.length) {
      const o = document.createElement("option");
      o.value = "";
      o.textContent = "(no account on this device)";
      sel.appendChild(o);
      return;
    }
    accounts.forEach((a) => {
      const o = document.createElement("option");
      o.value = a.address;
      o.textContent = `${a.address} (${a.policy})`;
      sel.appendChild(o);
    });
    sel.value = accounts.some((a) => a.address === prev) ? prev : accounts[0].address;
    preferredBackupAddr = "";
  }

  function renderLoadedShares() {
    const box = $("rsSharesList");
    if (!loadedShares.length) {
      box.innerHTML = `<span class="muted">No .fsmp-share files loaded yet (need at least 3 of 5).</span>`;
      return;
    }
    box.innerHTML = loadedShares
      .sort((a, b) => a.index - b.index)
      .map((s) => `<span class="share-chip">Share #${s.index} • ${esc(s.filename)}</span>`)
      .join("");
  }

  // --- Event Bindings ---
  $("btnClosePairModal").onclick = () => {
    stopCamera();
    $("pairModal").classList.add("hidden");
  };
  $("btnCopyExportUri").onclick = () => {
    navigator.clipboard?.writeText($("pairExportUri").value);
    toast("Pairing URI copied");
  };
  $("btnCopyRxUri").onclick = () => {
    navigator.clipboard?.writeText($("rxDesktopUri").value);
    toast("Desktop pairing URI copied");
  };
  $("btnStartReceiveDesktop").onclick = startReceiveDesktop;
  $("btnCancelReceiveDesktop").onclick = cancelReceiveDesktop;
  $("btnDeskImportPairing").onclick = () =>
    importPairingUri($("deskImpUri").value, $("deskImpPin").value);
  $("btnImportPairing").onclick = () => {
    const uri = $("impPairUri").value.trim();
    const pin = $("impPairPin").value.trim();
    if (uri.startsWith("fsmp1://pair-desktop/")) {
      toast("That is a Desktop QR — use 'Link Desktop (Scan QR)' on your account row below.", true);
      return;
    }
    importPairingUri(uri, pin);
  };
  $("btnScanImpQr").onclick = () =>
    startCamera("impQrVideo", "btnStopImpQr", "impQrStatus", (val) => {
      $("impPairUri").value = val;
      $("impPairPin").focus();
    });
  $("btnStopImpQr").onclick = stopCamera;
  $("btnScanFulfillQr").onclick = () =>
    startCamera("fulfillQrVideo", "btnStopFulfillQr", "fulfillQrStatus", (val) => {
      $("fulfillPairUri").value = val;
      $("fulfillPairPin").focus();
    });
  $("btnStopFulfillQr").onclick = stopCamera;
  $("btnSubmitFulfill").onclick = async () => {
    try {
      const r = await api("/api/pairing/fulfill-desktop", "POST", {
        address: fulfillAddress,
        pairing_uri: $("fulfillPairUri").value.trim(),
        pin: $("fulfillPairPin").value.trim(),
      });
      $("pairModal").classList.add("hidden");
      stopCamera();
      toast("Desktop authorized for " + r.address + "! Check your Desktop screen.");
    } catch (e) {
      toast("Authorize error: " + e.message, true);
    }
  };

  $("btnExportPw").onclick = async () => {
    const address = $("bkAccountSelect").value;
    const p1 = $("bkPw1").value;
    const p2 = $("bkPw2").value;
    if (!address) return toast("Create or select an account first.", true);
    if (p1.length < 8) return toast("Passphrase must be at least 8 characters.", true);
    if (p1 !== p2) return toast("Passphrases do not match.", true);
    try {
      const r = await api("/api/recovery/export-password", "POST", { address, passphrase: p1 });
      $("bkPw1").value = "";
      $("bkPw2").value = "";
      const out = $("bkPwOut");
      out.classList.remove("hidden");
      const savedMsg = r.saved_path ? `<div class="muted">Saved locally: <code>${esc(r.saved_path)}</code></div>` : "";
      const shareBtn = shell === "android" ? `<button class="btn btn-ghost btn-sm" id="btnSharePwBk">Share</button>` : "";
      out.innerHTML = `${savedMsg}<div class="row-gap"><button class="btn btn-ghost btn-sm" id="btnSavePwBk">Save / Download</button>${shareBtn}</div>`;
      $("btnSavePwBk").onclick = () => saveFile(r.filename, r.content);
      if ($("btnSharePwBk")) $("btnSharePwBk").onclick = () => shareFile(r.filename, r.content);
      toast("Password backup ready!");
    } catch (e) {
      toast("Backup error: " + e.message, true);
    }
  };

  $("btnExportShares").onclick = async () => {
    const address = $("bkAccountSelect").value;
    if (!address) return toast("Create or select an account first.", true);
    try {
      const r = await api("/api/recovery/export-shares", "POST", { address });
      lastExportedShares = r.files || [];
      const out = $("bkSharesOut");
      out.classList.remove("hidden");
      const savedMsg = r.saved_dir ? `<div class="muted">Saved all 5 shares in: <code>${esc(r.saved_dir)}</code></div>` : "";
      const rows = lastExportedShares
        .map((f) => {
          const sb = shell === "android" ? `<button class="btn btn-ghost btn-sm" data-sh-share="${f.index}">Share</button>` : "";
          return `<div class="kv-row"><code>Share #${f.index}/5</code><div class="row-gap"><button class="btn btn-ghost btn-sm" data-sh-save="${f.index}">Save</button>${sb}</div></div>`;
        })
        .join("");
      out.innerHTML = `${savedMsg}<button class="btn btn-ghost btn-sm" id="btnSaveAllShares" style="margin-bottom:6px">Save All 5 Files</button>${rows}`;
      $("btnSaveAllShares").onclick = () => lastExportedShares.forEach((f) => saveFile(f.filename, f.content));
      out.querySelectorAll("[data-sh-save]").forEach((b) => {
        b.onclick = () => {
          const f = lastExportedShares.find((x) => x.index === Number(b.dataset.shSave));
          if (f) saveFile(f.filename, f.content);
        };
      });
      out.querySelectorAll("[data-sh-share]").forEach((b) => {
        b.onclick = () => {
          const f = lastExportedShares.find((x) => x.index === Number(b.dataset.shShare));
          if (f) shareFile(f.filename, f.content);
        };
      });
      toast("5 passwordless recovery shares generated (3-of-5)!");
    } catch (e) {
      toast("Shares error: " + e.message, true);
    }
  };

  $("btnRestorePw").onclick = async () => {
    const file = $("rsPwFile").files?.[0];
    if (!file) return toast("Select a .fsmp-backup file first.", true);
    try {
      const content = await file.text();
      const r = await api("/api/recovery/restore-password", "POST", {
        content,
        passphrase: $("rsPwPass").value,
      });
      $("rsPwPass").value = "";
      $("rsPwFile").value = "";
      App.setActiveAccount(r.address);
      toast("Account resurrected: " + r.address);
      await App.refreshStatus();
      App.switchView("inbox");
    } catch (e) {
      toast("Restore failed: " + e.message, true);
    }
  };

  $("rsSharesFiles").onchange = async (e) => {
    const files = Array.from(e.target.files || []);
    for (const file of files) {
      try {
        const content = await file.text();
        const obj = JSON.parse(content);
        const idx = obj?.share?.index;
        if (typeof idx !== "number") {
          toast("Skipped invalid file: " + file.name, true);
          continue;
        }
        loadedShares = loadedShares.filter((x) => x.index !== idx);
        loadedShares.push({ filename: file.name, index: idx, content });
      } catch (_) {
        toast("Could not parse: " + file.name, true);
      }
    }
    e.target.value = "";
    renderLoadedShares();
  };

  $("btnClearShares").onclick = () => {
    loadedShares = [];
    renderLoadedShares();
  };

  $("btnRestoreShares").onclick = async () => {
    if (loadedShares.length < 3) {
      return toast("Load at least 3 of 5 .fsmp-share files first.", true);
    }
    try {
      const r = await api("/api/recovery/restore-shares", "POST", {
        shares_json: loadedShares.map((s) => s.content),
      });
      loadedShares = [];
      renderLoadedShares();
      App.setActiveAccount(r.address);
      toast("Account resurrected from 3-of-5 shares: " + r.address);
      await App.refreshStatus();
      App.switchView("inbox");
    } catch (e) {
      toast("Share restore failed: " + e.message, true);
    }
  };

  renderLoadedShares();
  window.FsmpPairing = {
    openExportPairing,
    openFulfillDesktop,
    refreshBackupView,
    selectBackupAccount: (addr) => { preferredBackupAddr = addr; },
  };
})();
