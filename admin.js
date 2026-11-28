(function () {
  "use strict";

  const LOCK_STORAGE_KEY = "dsp_admin_lock_v1";
  const GH_CONFIG_KEY = "dsp_gh_encrypted_cfg_v1";
  const MAX_ATTEMPTS = 5;
  const LOCK_DURATION_MS = 60 * 1000;

  let mode = "static"; // "server" | "static"
  let currentPassword = ""; // Kept only in memory during active admin session
  let currentSubjectId = "physics";
  let workingData = null;

  // ---------- Utility & Crypto Helpers ----------
  function b64ToBytes(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function bytesToB64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function utf8ToB64(str) {
    const bytes = new TextEncoder().encode(str);
    return bytesToB64(bytes);
  }

  function constantTimeEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff === 0;
  }

  async function verifyPasswordStatic(password) {
    const cfg = window.__DSP_AUTH_CONFIG__;
    if (!cfg || !window.crypto || !window.crypto.subtle) {
      throw new Error("เบราว์เซอร์ไม่รองรับ Web Crypto API (กรุณาเปิดผ่าน HTTPS หรือ localhost)");
    }
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      enc.encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    const saltBytes = b64ToBytes(cfg.salt);
    const derived = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations: cfg.iterations,
        hash: "SHA-256"
      },
      keyMaterial,
      256
    );
    const expected = b64ToBytes(cfg.hash);
    return constantTimeEqual(new Uint8Array(derived), expected);
  }

  async function deriveAesKey(password, saltBytes) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      enc.encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations: 310000,
        hash: "SHA-256"
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptSecretObject(obj, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveAesKey(password, salt);
    const plainBytes = new TextEncoder().encode(JSON.stringify(obj));
    const cipherBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plainBytes);
    return {
      v: 1,
      salt: bytesToB64(salt),
      iv: bytesToB64(iv),
      ct: bytesToB64(new Uint8Array(cipherBuf))
    };
  }

  async function decryptSecretObject(payload, password) {
    const salt = b64ToBytes(payload.salt);
    const iv = b64ToBytes(payload.iv);
    const ct = b64ToBytes(payload.ct);
    const key = await deriveAesKey(password, salt);
    const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
    return JSON.parse(new TextDecoder().decode(plainBuf));
  }

  // ---------- Lockout State ----------
  function getLockState() {
    try {
      const raw = localStorage.getItem(LOCK_STORAGE_KEY);
      return raw ? JSON.parse(raw) : { failures: 0, lockedUntil: 0 };
    } catch {
      return { failures: 0, lockedUntil: 0 };
    }
  }

  function setLockState(st) {
    try {
      localStorage.setItem(LOCK_STORAGE_KEY, JSON.stringify(st));
    } catch {
      // Ignore storage errors
    }
  }

  function clearLockState() {
    setLockState({ failures: 0, lockedUntil: 0 });
  }

  // ---------- UI Alerts ----------
  function showAlert(id, type, message) {
    const box = document.getElementById(id);
    box.className = "alert alert-" + type;
    box.textContent = message;
    box.classList.remove("hidden");
  }

  function hideAlert(id) {
    document.getElementById(id).classList.add("hidden");
  }

  // ---------- Data Validation & Sanitization ----------
  function cleanText(val, maxLen) {
    return String(val || "")
      .replace(/[\u0000-\u001F\u007F]/g, " ")
      .trim()
      .slice(0, maxLen || 120);
  }

  function cloneData(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function normalizeDataset(raw) {
    const fallback = cloneData(window.__DSP_FALLBACK_DATA__);
    const data = raw && typeof raw === "object" ? cloneData(raw) : fallback;
    data.meta = data.meta || fallback.meta;
    if (!Array.isArray(data.subjects) || data.subjects.length === 0) {
      data.subjects = fallback.subjects;
    }
    data.subjects.forEach((subj) => {
      subj.status = subj.status === "announced" ? "announced" : "pending";
      if (!Array.isArray(subj.teams)) subj.teams = [];
      subj.teams = subj.teams.map((t, idx) => {
        const members = Array.isArray(t.members) ? t.members.slice(0, 2) : [];
        while (members.length < 2) {
          members.push({ firstName: "", lastName: "", grade: "", room: "" });
        }
        return {
          teamLabel: cleanText(t.teamLabel || ("ทีมที่ " + (idx + 1)), 40),
          members: members.map((m) => ({
            firstName: cleanText(m.firstName, 80),
            lastName: cleanText(m.lastName, 80),
            grade: cleanText(m.grade, 20),
            room: cleanText(m.room, 20)
          }))
        };
      });
    });
    return data;
  }

  // ---------- Detect Server vs GitHub Pages ----------
  async function detectMode() {
    if (window.location.protocol === "file:") {
      mode = "static";
      return;
    }
    try {
      const res = await fetch("/api/health", { cache: "no-store" });
      if (res.ok) {
        const j = await res.json();
        if (j && j.ok && j.mode === "server") {
          mode = "server";
          return;
        }
      }
    } catch {
      // Not running server.js
    }
    mode = "static";
  }

  function guessGitHubRepoFromLocation() {
    const host = window.location.hostname || "";
    const pathParts = (window.location.pathname || "/").split("/").filter(Boolean);
    if (host.endsWith(".github.io")) {
      const owner = host.replace(".github.io", "");
      if (pathParts.length > 0 && pathParts[0] !== "admin.html" && pathParts[0] !== "index.html") {
        return owner + "/" + pathParts[0];
      }
      return owner + "/" + owner + ".github.io";
    }
    return "";
  }

  // ---------- Load Initial Results ----------
  async function loadResultsForEditor() {
    let loaded = null;
    try {
      const res = await fetch("data/results.json?t=" + Date.now(), { cache: "no-store" });
      if (res.ok) loaded = await res.json();
    } catch {
      // Fallback
    }
    if (!loaded && window.__DSP_FALLBACK_DATA__) {
      loaded = window.__DSP_FALLBACK_DATA__;
    }
    workingData = normalizeDataset(loaded);
  }

  // ---------- GitHub Config Management ----------
  async function loadGitHubConfigUI() {
    const panel = document.getElementById("githubConfigPanel");
    if (mode === "server") {
      panel.classList.add("hidden");
      return;
    }
    panel.classList.remove("hidden");

    const badge = document.getElementById("ghConnectionBadge");
    const repoInput = document.getElementById("ghRepo");
    const branchInput = document.getElementById("ghBranch");

    const raw = localStorage.getItem(GH_CONFIG_KEY);
    if (!raw) {
      badge.className = "status-badge status-pending";
      badge.textContent = "ยังไม่เชื่อมต่อ Token";
      const guessed = guessGitHubRepoFromLocation();
      if (guessed && !repoInput.value) repoInput.value = guessed;
      return;
    }

    try {
      const cfg = await decryptSecretObject(JSON.parse(raw), currentPassword);
      repoInput.value = cfg.repo || "";
      branchInput.value = cfg.branch || "main";
      badge.className = "status-badge status-announced";
      badge.textContent = "เชื่อมต่อแล้ว (" + (cfg.repo || "-") + ")";
    } catch {
      badge.className = "status-badge status-pending";
      badge.textContent = "ไม่สามารถถอดรหัส Token เดิมได้";
    }
  }

  async function getDecryptedGitHubConfig() {
    const raw = localStorage.getItem(GH_CONFIG_KEY);
    if (!raw) return null;
    return decryptSecretObject(JSON.parse(raw), currentPassword);
  }

  async function saveGitHubConfig() {
    const repo = cleanText(document.getElementById("ghRepo").value, 120);
    const branch = cleanText(document.getElementById("ghBranch").value || "main", 60);
    let token = cleanText(document.getElementById("ghToken").value, 240);

    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
      showAlert("statusAlert", "danger", "รูปแบบชื่อ Repository ไม่ถูกต้อง (ต้องเป็น ชื่อผู้ใช้/ชื่อโปรเจกต์ เช่น kru/dsp-exam)");
      return;
    }

    if (!token) {
      try {
        const existing = await getDecryptedGitHubConfig();
        if (existing && existing.token) token = existing.token;
      } catch {
        // Ignore
      }
    }

    if (!token) {
      showAlert("statusAlert", "danger", "กรุณาวาง GitHub Personal Access Token");
      return;
    }

    const encrypted = await encryptSecretObject({ repo, branch, token }, currentPassword);
    localStorage.setItem(GH_CONFIG_KEY, JSON.stringify(encrypted));
    document.getElementById("ghToken").value = "";
    await loadGitHubConfigUI();
    showAlert("statusAlert", "success", "เข้ารหัสและบันทึกการเชื่อมต่อ GitHub ในเครื่องนี้เรียบร้อยแล้ว");
  }

  function clearGitHubConfig() {
    localStorage.removeItem(GH_CONFIG_KEY);
    document.getElementById("ghToken").value = "";
    loadGitHubConfigUI();
    showAlert("statusAlert", "info", "ล้าง Token ออกจากเบราว์เซอร์เครื่องนี้แล้ว");
  }

  // ---------- Render Editor ----------
  function syncMetaInputs() {
    document.getElementById("metaTitle").value = workingData.meta.eventTitle || "";
    document.getElementById("metaSchool").value = workingData.meta.schoolName || "";
    document.getElementById("metaSubtitle").value = workingData.meta.eventSubtitle || "";
    document.getElementById("metaNote").value = workingData.meta.announcementNote || "";
  }

  function readMetaInputs() {
    workingData.meta.eventTitle = cleanText(document.getElementById("metaTitle").value, 140);
    workingData.meta.schoolName = cleanText(document.getElementById("metaSchool").value, 140);
    workingData.meta.eventSubtitle = cleanText(document.getElementById("metaSubtitle").value, 220);
    workingData.meta.announcementNote = cleanText(document.getElementById("metaNote").value, 220);
  }

  function getActiveSubject() {
    return workingData.subjects.find((s) => s.id === currentSubjectId) || workingData.subjects[0];
  }

  function createField(labelText, value, placeholder, maxLen, onChange) {
    const wrap = document.createElement("div");
    const label = document.createElement("label");
    label.style.fontSize = "0.78rem";
    label.style.fontWeight = "600";
    label.style.color = "var(--text-muted)";
    label.style.display = "block";
    label.style.marginBottom = "4px";
    label.textContent = labelText;

    const input = document.createElement("input");
    input.type = "text";
    input.className = "form-control";
    input.value = value || "";
    input.placeholder = placeholder || "";
    input.maxLength = maxLen || 80;
    input.addEventListener("input", () => onChange(input.value));

    wrap.appendChild(label);
    wrap.appendChild(input);
    return wrap;
  }

  function renderSubjectEditor() {
    const subj = getActiveSubject();
    if (!subj) return;

    document.getElementById("subjectStatusSelect").value = subj.status;

    const list = document.getElementById("teamsEditorList");
    list.textContent = "";

    subj.teams.forEach((team, tIdx) => {
      const card = document.createElement("div");
      card.className = "team-editor-card";

      const head = document.createElement("div");
      head.className = "team-editor-head";

      const labelWrap = document.createElement("div");
      labelWrap.style.display = "flex";
      labelWrap.style.alignItems = "center";
      labelWrap.style.gap = "10px";

      const labelInput = document.createElement("input");
      labelInput.type = "text";
      labelInput.className = "form-control";
      labelInput.style.width = "180px";
      labelInput.style.fontWeight = "700";
      labelInput.maxLength = 40;
      labelInput.value = team.teamLabel || ("ทีมที่ " + (tIdx + 1));
      labelInput.addEventListener("input", () => {
        team.teamLabel = labelInput.value;
      });
      labelWrap.appendChild(labelInput);

      const hint = document.createElement("span");
      hint.className = "team-order-hint";
      hint.textContent = "ลำดับที่ " + (tIdx + 1) + " ตามการสมัคร";
      labelWrap.appendChild(hint);
      head.appendChild(labelWrap);

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger-outline";
      delBtn.style.padding = "5px 12px";
      delBtn.style.fontSize = "0.82rem";
      delBtn.textContent = "ลบทีมนี้";
      delBtn.addEventListener("click", () => {
        if (subj.teams.length <= 1) {
          showAlert("statusAlert", "warning", "ควรมีอย่างน้อย 1 ทีม (หากยังไม่ประกาศผล ให้เปลี่ยนสถานะเป็น รอประกาศผล)");
          return;
        }
        subj.teams.splice(tIdx, 1);
        renderSubjectEditor();
      });
      head.appendChild(delBtn);
      card.appendChild(head);

      team.members.forEach((member, mIdx) => {
        const mRow = document.createElement("div");
        mRow.className = "member-editor-row";

        const mTitle = document.createElement("div");
        mTitle.className = "member-editor-title";
        mTitle.textContent = "สมาชิกคนที่ " + (mIdx + 1);
        mRow.appendChild(mTitle);

        const grid = document.createElement("div");
        grid.className = "form-grid-4";

        grid.appendChild(
          createField("ชื่อ", member.firstName, "เช่น กิตติพงษ์", 80, (v) => {
            member.firstName = v;
          })
        );
        grid.appendChild(
          createField("นามสกุล", member.lastName, "เช่น ใจดี", 80, (v) => {
            member.lastName = v;
          })
        );
        grid.appendChild(
          createField("ชั้น", member.grade, "เช่น ม.5", 20, (v) => {
            member.grade = v;
          })
        );
        grid.appendChild(
          createField("ห้อง", member.room, "เช่น 1", 20, (v) => {
            member.room = v;
          })
        );

        mRow.appendChild(grid);
        card.appendChild(mRow);
      });

      list.appendChild(card);
    });
  }

  function preparePayloadForSave() {
    readMetaInputs();
    const cleaned = normalizeDataset(workingData);
    cleaned.meta.updatedAt = new Date().toISOString();
    return cleaned;
  }

  // ---------- Save Handlers ----------
  async function publishToGitHub(payload) {
    const cfg = await getDecryptedGitHubConfig();
    if (!cfg || !cfg.repo || !cfg.token) {
      throw new Error("กรุณาใส่ข้อมูลและบันทึกการเชื่อมต่อ GitHub (Token) ในกล่องด้านบนก่อนกดเผยแพร่");
    }

    const branch = cfg.branch || "main";
    const apiBase = "https://api.github.com/repos/" + cfg.repo + "/contents/";

    async function commitFile(path, contentStr, message) {
      const headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + cfg.token,
        "X-GitHub-Api-Version": "2022-11-28"
      };

      let sha = undefined;
      const getRes = await fetch(apiBase + path + "?ref=" + encodeURIComponent(branch), { headers });
      if (getRes.ok) {
        const existing = await getRes.json();
        sha = existing.sha;
      } else if (getRes.status !== 404) {
        const errBody = await getRes.json().catch(() => ({}));
        throw new Error("อ่านไฟล์เดิมบน GitHub ไม่สำเร็จ (" + getRes.status + "): " + (errBody.message || ""));
      }

      const body = {
        message,
        content: utf8ToB64(contentStr),
        branch
      };
      if (sha) body.sha = sha;

      const putRes = await fetch(apiBase + path, {
        method: "PUT",
        headers: Object.assign({ "Content-Type": "application/json" }, headers),
        body: JSON.stringify(body)
      });

      if (!putRes.ok) {
        const errBody = await putRes.json().catch(() => ({}));
        if (putRes.status === 401 || putRes.status === 403) {
          throw new Error("Token ไม่มีสิทธิ์แก้ไข Repository นี้ (401/403) กรุณาตรวจสอบสิทธิ์ Contents: Read and write");
        }
        throw new Error("บันทึกขึ้น GitHub ไม่สำเร็จ (" + putRes.status + "): " + (errBody.message || ""));
      }
    }

    const jsonText = JSON.stringify(payload, null, 2) + "\n";
    await commitFile("data/results.json", jsonText, "Update exam results via Admin Console");
  }

  async function publishToServer(payload) {
    const res = await fetch("/api/results", {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        "X-Requested-With": "DSP-Admin"
      },
      body: JSON.stringify(payload)
    });
    if (res.status === 401) {
      throw new Error("เซสชันหมดอายุ กรุณาเข้าสู่ระบบใหม่อีกครั้ง");
    }
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || "บันทึกข้อมูลไม่สำเร็จ");
    }
  }

  async function handleSavePublish() {
    const btn = document.getElementById("savePublishBtn");
    btn.disabled = true;
    btn.textContent = "กำลังบันทึก...";
    hideAlert("statusAlert");

    try {
      const payload = preparePayloadForSave();
      if (mode === "server") {
        await publishToServer(payload);
        workingData = payload;
        showAlert("statusAlert", "success", "บันทึกข้อมูลลงเซิร์ฟเวอร์เรียบร้อยแล้ว หน้าประกาศผลอัปเดตทันที!");
      } else {
        await publishToGitHub(payload);
        workingData = payload;
        showAlert("statusAlert", "success", "อัปเดตข้อมูลขึ้น GitHub เรียบร้อย! GitHub Pages จะแสดงผลใหม่ภายในประมาณ 30–60 วินาที");
      }
    } catch (err) {
      showAlert("statusAlert", "danger", err.message || "เกิดข้อผิดพลาดในการบันทึก");
    } finally {
      btn.disabled = false;
      btn.textContent = "💾 บันทึกและเผยแพร่";
    }
  }

  function handleDownloadJson() {
    const payload = preparePayloadForSave();
    const blob = new Blob([JSON.stringify(payload, null, 2) + "\n"], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "results.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showAlert("statusAlert", "info", "ดาวน์โหลดไฟล์ results.json แล้ว สามารถนำไปอัปโหลดทับในโฟลเดอร์ data/ บน GitHub ได้เลย");
  }

  function handlePreviewDraft() {
    const payload = preparePayloadForSave();
    try {
      localStorage.setItem("dsp_draft_preview", JSON.stringify(payload));
      window.open("index.html?preview=draft", "_blank", "noopener");
    } catch {
      showAlert("statusAlert", "danger", "ไม่สามารถเปิดหน้าตัวอย่างได้");
    }
  }

  // ---------- Auth Flow ----------
  async function enterDashboard() {
    document.getElementById("loginView").classList.add("hidden");
    document.getElementById("dashboardView").classList.remove("hidden");

    const badge = document.getElementById("modeBadge");
    badge.textContent = mode === "server"
      ? "โหมด: Node.js Server (บันทึกตรงลงเซิร์ฟเวอร์)"
      : "โหมด: GitHub Pages (ปลอดภัยด้วย GitHub Token)";

    await loadResultsForEditor();
    syncMetaInputs();
    renderSubjectEditor();
    await loadGitHubConfigUI();
  }

  async function handleLoginSubmit(e) {
    e.preventDefault();
    hideAlert("loginAlert");

    const lock = getLockState();
    const now = Date.now();
    if (lock.lockedUntil && now < lock.lockedUntil) {
      const secs = Math.ceil((lock.lockedUntil - now) / 1000);
      showAlert("loginAlert", "danger", "กรอกรหัสผิดเกินกำหนด กรุณารออีก " + secs + " วินาที");
      return;
    }

    const password = document.getElementById("adminPassword").value;
    const btn = document.getElementById("loginBtn");
    btn.disabled = true;
    btn.textContent = "กำลังตรวจสอบความปลอดภัย...";

    try {
      let ok = false;
      if (mode === "server") {
        const res = await fetch("/api/login", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Requested-With": "DSP-Admin"
          },
          body: JSON.stringify({ password })
        });
        if (res.status === 429) {
          const err = await res.json().catch(() => ({}));
          throw new Error(err.error || "พยายามเข้าสู่ระบบบ่อยเกินไป กรุณารอสักครู่");
        }
        ok = res.ok;
      } else {
        ok = await verifyPasswordStatic(password);
      }

      if (!ok) {
        const failures = (lock.failures || 0) + 1;
        if (failures >= MAX_ATTEMPTS) {
          setLockState({ failures: 0, lockedUntil: Date.now() + LOCK_DURATION_MS });
          showAlert("loginAlert", "danger", "รหัสผ่านไม่ถูกต้องครบ 5 ครั้ง ระบบล็อกชั่วคราว 60 วินาที");
        } else {
          setLockState({ failures, lockedUntil: 0 });
          showAlert("loginAlert", "danger", "รหัสผ่านไม่ถูกต้อง (เหลือโอกาสอีก " + (MAX_ATTEMPTS - failures) + " ครั้ง)");
        }
        return;
      }

      clearLockState();
      currentPassword = password;
      document.getElementById("adminPassword").value = "";
      await enterDashboard();
    } catch (err) {
      showAlert("loginAlert", "danger", err.message || "ไม่สามารถเข้าสู่ระบบได้");
    } finally {
      btn.disabled = false;
      btn.textContent = "🔓 เข้าสู่ระบบ";
    }
  }

  async function handleLogout() {
    currentPassword = "";
    if (mode === "server") {
      await fetch("/api/logout", { method: "POST" }).catch(() => {});
    }
    document.getElementById("dashboardView").classList.add("hidden");
    document.getElementById("loginView").classList.remove("hidden");
    hideAlert("statusAlert");
    hideAlert("loginAlert");
  }

  function bindDashboardEvents() {
    document.getElementById("loginForm").addEventListener("submit", handleLoginSubmit);
    document.getElementById("logoutBtn").addEventListener("click", handleLogout);
    document.getElementById("savePublishBtn").addEventListener("click", handleSavePublish);
    document.getElementById("downloadJsonBtn").addEventListener("click", handleDownloadJson);
    document.getElementById("previewDraftBtn").addEventListener("click", handlePreviewDraft);
    document.getElementById("saveGhConfigBtn").addEventListener("click", saveGitHubConfig);
    document.getElementById("clearGhConfigBtn").addEventListener("click", clearGitHubConfig);

    const tabs = document.querySelectorAll("#adminSubjectTabs .tab-btn");
    tabs.forEach((btn) => {
      btn.addEventListener("click", () => {
        tabs.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        currentSubjectId = btn.getAttribute("data-subject") || "physics";
        renderSubjectEditor();
      });
    });

    document.getElementById("subjectStatusSelect").addEventListener("change", (e) => {
      const subj = getActiveSubject();
      if (subj) subj.status = e.target.value === "announced" ? "announced" : "pending";
    });

    document.getElementById("addTeamBtn").addEventListener("click", () => {
      const subj = getActiveSubject();
      if (!subj) return;
      if (subj.teams.length >= 20) {
        showAlert("statusAlert", "warning", "เพิ่มได้สูงสุด 20 ทีมต่อรายวิชา");
        return;
      }
      subj.teams.push({
        teamLabel: "ทีมที่ " + (subj.teams.length + 1),
        members: [
          { firstName: "", lastName: "", grade: "", room: "" },
          { firstName: "", lastName: "", grade: "", room: "" }
        ]
      });
      renderSubjectEditor();
    });
  }

  document.addEventListener("DOMContentLoaded", async () => {
    bindDashboardEvents();
    await detectMode();
    if (mode === "server") {
      try {
        const res = await fetch("/api/session", { cache: "no-store" });
        if (res.ok) {
          const data = await res.json();
          if (data && data.authenticated) {
            await enterDashboard();
          }
        }
      } catch {
        // Stay on login view
      }
    }
  });
})();
