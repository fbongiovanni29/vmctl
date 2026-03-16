const checklistItems = [
  {
    id: "scope-frozen",
    title: "Scope frozen for release",
    detail: "CLI + Registry only; platform matrix and backends unchanged during QA."
  },
  {
    id: "qa-gates",
    title: "All QA commands passed",
    detail: "fmt, clippy, tests, build, full-flow, and coverage checks are green."
  },
  {
    id: "matrix-green",
    title: "CI matrix green",
    detail: "Linux, macOS, and Windows runs pass with no required-job failures."
  },
  {
    id: "token-rotation-tested",
    title: "Token rotation drill completed",
    detail: "Dual-token window, revoke old token, and verify denied access."
  },
  {
    id: "backup-restore",
    title: "Backup/restore drill passed",
    detail: "Backup created and restore validated with list-tags and metrics checks."
  },
  {
    id: "canary",
    title: "Canary release validated",
    detail: "Push/pull and runtime smoke checks successful in canary."
  },
  {
    id: "rollback-ready",
    title: "Rollback dry run completed",
    detail: "Route back to previous stable release and verify key endpoints."
  },
  {
    id: "security-scan",
    title: "Security scan accepted",
    detail: "`cargo audit` has no unaccepted critical findings."
  }
];

const storageKey = "microvm-prod-qa-checklist-v1";

const checklistNode = document.getElementById("checklist");
const readinessNode = document.getElementById("readinessPercent");
const verdictNode = document.getElementById("verdict");
const blockersNode = document.getElementById("openBlockers");
const goNoGoTextNode = document.getElementById("goNoGoText");
const goNoGoDetailsNode = document.getElementById("goNoGoDetails");
const resetBtn = document.getElementById("resetBtn");

function loadState() {
  const raw = localStorage.getItem(storageKey);
  if (!raw) {
    return {};
  }
  try {
    return JSON.parse(raw);
  } catch (_) {
    return {};
  }
}

function saveState(state) {
  localStorage.setItem(storageKey, JSON.stringify(state));
}

function renderChecklist(state) {
  checklistNode.innerHTML = "";
  for (const item of checklistItems) {
    const wrapper = document.createElement("article");
    wrapper.className = "check-item";

    const row = document.createElement("label");
    row.className = "check-row";

    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = Boolean(state[item.id]);
    box.addEventListener("change", () => {
      state[item.id] = box.checked;
      saveState(state);
      updateStatus(state);
    });

    const title = document.createElement("span");
    title.className = "title";
    title.textContent = item.title;

    const detail = document.createElement("p");
    detail.className = "detail";
    detail.textContent = item.detail;

    row.append(box, title);
    wrapper.append(row, detail);
    checklistNode.append(wrapper);
  }
}

function updateStatus(state) {
  const checked = checklistItems.filter((item) => state[item.id]).length;
  const total = checklistItems.length;
  const pct = Math.round((checked / total) * 100);
  const blockers = total - checked;

  readinessNode.textContent = `${pct}%`;
  blockersNode.textContent = String(blockers);

  if (blockers === 0) {
    verdictNode.textContent = "READY";
    verdictNode.classList.remove("blocked");
    verdictNode.classList.add("ready");
    goNoGoTextNode.textContent = "GO: all required production QA controls are satisfied.";
    goNoGoDetailsNode.textContent =
      "Proceed with release tag and production promotion.";
    return;
  }

  verdictNode.textContent = "BLOCKED";
  verdictNode.classList.remove("ready");
  verdictNode.classList.add("blocked");
  goNoGoTextNode.textContent = "NO-GO: required checks are still incomplete.";
  goNoGoDetailsNode.textContent = `${blockers} blocker(s) remain. Release should not proceed.`;
}

function installCopyButtons() {
  const buttons = document.querySelectorAll("[data-copy]");
  for (const btn of buttons) {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-copy");
      const src = document.getElementById(id);
      if (!src) {
        return;
      }
      try {
        await navigator.clipboard.writeText(src.textContent);
        const prev = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => {
          btn.textContent = prev;
        }, 900);
      } catch (_) {
        btn.textContent = "Copy failed";
        setTimeout(() => {
          btn.textContent = "Copy";
        }, 1200);
      }
    });
  }
}

function installReset(state) {
  resetBtn.addEventListener("click", () => {
    for (const item of checklistItems) {
      delete state[item.id];
    }
    saveState(state);
    renderChecklist(state);
    updateStatus(state);
  });
}

const state = loadState();
renderChecklist(state);
updateStatus(state);
installCopyButtons();
installReset(state);
