(function () {
  "use strict";

  const SUBJECT_ICONS = {
    physics: "⚛",
    math: "∑",
    chemistry: "⚗"
  };

  let state = {
    data: null,
    filter: "all",
    search: ""
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof text === "string") node.textContent = text;
    return node;
  }

  function formatThaiDateTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "-";
    try {
      return d.toLocaleString("th-TH", {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit"
      }) + " น.";
    } catch {
      return iso;
    }
  }

  function formatClassRoom(grade, room) {
    const g = (grade || "").trim();
    const r = (room || "").trim();
    if (!g && !r) return "ชั้น - ห้อง -";
    if (g && r) return g + " ห้อง " + r;
    if (g) return g;
    return "ห้อง " + r;
  }

  function matchesSearch(team, query) {
    if (!query) return true;
    const q = query.toLowerCase();
    const labelMatch = (team.teamLabel || "").toLowerCase().includes(q);
    if (labelMatch) return true;
    return (team.members || []).some((m) => {
      const full = [m.firstName, m.lastName, m.grade, m.room, (m.grade || "") + "/" + (m.room || "")]
        .join(" ")
        .toLowerCase();
      return full.includes(q);
    });
  }

  function renderMeta(meta) {
    if (!meta) return;
    document.getElementById("eventTitle").textContent = meta.eventTitle || "DSP Real-World Challenge 2569";
    document.getElementById("eventSubtitle").textContent = meta.eventSubtitle || "";
    document.getElementById("schoolName").textContent = meta.schoolName || "";
    document.getElementById("announcementNote").textContent =
      meta.announcementNote || "หมายเหตุ: ประกาศผลตามลำดับการสมัคร (ไม่เรียงลำดับคะแนน)";
    document.getElementById("updatedAtLabel").textContent = "อัปเดตล่าสุด: " + formatThaiDateTime(meta.updatedAt);
  }

  function renderMemberRow(member, index) {
    const row = el("div", "member-row");

    const top = el("div", "member-top");
    top.appendChild(el("span", "member-index", "สมาชิกคนที่ " + (index + 1)));
    top.appendChild(el("span", "member-class-badge", formatClassRoom(member.grade, member.room)));
    row.appendChild(top);

    const hasName = (member.firstName || "").trim() || (member.lastName || "").trim();
    const fullName = hasName
      ? ((member.firstName || "").trim() + " " + (member.lastName || "").trim()).trim()
      : "ยังไม่ได้ระบุรายชื่อ";

    const nameEl = el("div", hasName ? "member-name" : "member-name member-empty", fullName);
    row.appendChild(nameEl);

    return row;
  }

  function renderSubjectCard(subject, searchQuery) {
    const card = el("article", "subject-card");
    card.setAttribute("data-subject", subject.id || "physics");

    const header = el("div", "subject-header");
    const titleWrap = el("div", "subject-title-wrap");
    const icon = el("div", "subject-icon", SUBJECT_ICONS[subject.id] || "★");
    titleWrap.appendChild(icon);

    const textWrap = el("div");
    textWrap.appendChild(el("h2", "subject-name", "รายวิชา " + (subject.nameTh || "")));
    textWrap.appendChild(el("p", "subject-level", subject.level || "ระดับชั้นมัธยมศึกษาตอนปลาย"));
    titleWrap.appendChild(textWrap);
    header.appendChild(titleWrap);

    const isAnnounced = subject.status === "announced";
    const badge = el(
      "span",
      "status-badge " + (isAnnounced ? "status-announced" : "status-pending"),
      isAnnounced ? "ประกาศผลแล้ว (" + (subject.teams || []).length + " ทีม)" : "รอประกาศผลอย่างเป็นทางการ"
    );
    header.appendChild(badge);
    card.appendChild(header);

    const body = el("div", "subject-body");

    if (!isAnnounced) {
      const pending = el("div", "pending-state");
      pending.appendChild(el("strong", "", "ยังไม่มีการประกาศรายชื่อในรายวิชา" + (subject.nameTh || "")));
      pending.appendChild(el("span", "", "กรุณาติดตามประกาศจากกลุ่มสาระการเรียนรู้วิทยาศาสตร์และเทคโนโลยี"));
      body.appendChild(pending);
      card.appendChild(body);
      return card;
    }

    const filteredTeams = (subject.teams || []).filter((t) => matchesSearch(t, searchQuery));
    if (filteredTeams.length === 0) {
      const empty = el("div", "pending-state");
      empty.appendChild(el("strong", "", "ไม่พบรายชื่อที่ตรงกับคำค้นหาในรายวิชานี้"));
      body.appendChild(empty);
      card.appendChild(body);
      return card;
    }

    const grid = el("div", "teams-grid");
    filteredTeams.forEach((team, idx) => {
      const box = el("div", "team-box");
      const boxHead = el("div", "team-box-header");
      boxHead.appendChild(el("span", "team-pill", team.teamLabel || "ทีมที่ " + (idx + 1)));
      boxHead.appendChild(el("span", "team-order-hint", "ตามลำดับการสมัคร"));
      box.appendChild(boxHead);

      const list = el("div", "members-list");
      const members = Array.isArray(team.members) ? team.members : [];
      members.forEach((member, mIdx) => {
        list.appendChild(renderMemberRow(member, mIdx));
      });
      box.appendChild(list);
      grid.appendChild(box);
    });

    body.appendChild(grid);
    card.appendChild(body);
    return card;
  }

  function render() {
    if (!state.data) return;
    renderMeta(state.data.meta);

    const container = document.getElementById("resultsContainer");
    container.textContent = "";

    const subjects = (state.data.subjects || []).filter((s) =>
      state.filter === "all" ? true : s.id === state.filter
    );

    if (subjects.length === 0) {
      const empty = el("div", "empty-search", "ไม่พบรายวิชาที่เลือก");
      container.appendChild(empty);
      return;
    }

    subjects.forEach((subj) => {
      container.appendChild(renderSubjectCard(subj, state.search.trim()));
    });
  }

  async function loadResults() {
    let loaded = null;
    try {
      const res = await fetch("data/results.json?t=" + Date.now(), { cache: "no-store" });
      if (res.ok) {
        loaded = await res.json();
      }
    } catch {
      // Fall back to window.__DSP_FALLBACK_DATA__ when opened via file://
    }

    if (!loaded && window.__DSP_FALLBACK_DATA__) {
      loaded = window.__DSP_FALLBACK_DATA__;
    }

    // Optional local draft preview if admin clicked "Preview Draft" on same browser
    try {
      const params = new URLSearchParams(window.location.search);
      if (params.get("preview") === "draft") {
        const draftRaw = localStorage.getItem("dsp_draft_preview");
        if (draftRaw) {
          loaded = JSON.parse(draftRaw);
          document.getElementById("previewBanner").classList.remove("hidden");
        }
      }
    } catch {
      // Ignore storage errors
    }

    state.data = loaded;
    render();
  }

  function bindEvents() {
    const tabBtns = document.querySelectorAll(".tab-btn");
    tabBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        tabBtns.forEach((b) => {
          b.classList.remove("active");
          b.setAttribute("aria-selected", "false");
        });
        btn.classList.add("active");
        btn.setAttribute("aria-selected", "true");
        state.filter = btn.getAttribute("data-filter") || "all";
        render();
      });
    });

    const searchInput = document.getElementById("searchInput");
    searchInput.addEventListener("input", (e) => {
      state.search = e.target.value || "";
      render();
    });

    document.getElementById("printBtn").addEventListener("click", () => {
      window.print();
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    loadResults();
  });
})();
