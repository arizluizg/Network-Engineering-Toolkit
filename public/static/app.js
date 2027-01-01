/* Shared app shell: tab switching, sidebar toggle, theme switcher, toasts & CSV export */
window.NetKit = (() => {
  const sidebar = document.getElementById("sidebar");
  const collapseBtn = document.getElementById("collapseSidebarBtn");
  const mobileMenuBtn = document.getElementById("mobileMenuBtn");
  const navItems = document.querySelectorAll(".nav-item");
  const tabPanels = document.querySelectorAll(".tab-panel");
  const pageTitle = document.getElementById("pageTitle");
  const pageSubtitle = document.getElementById("pageSubtitle");
  const themeToggleBtn = document.getElementById("themeToggleBtn");
  const themeIcon = document.getElementById("themeIcon");
  const themeLabel = document.getElementById("themeLabel");
  const toastContainer = document.getElementById("toastContainer");

  function showToast(message) {
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = message;
    toastContainer.appendChild(el);
    window.setTimeout(() => {
      el.remove();
    }, 2400);
  }

  function switchTab(tabName) {
    navItems.forEach((btn) => {
      const isMatch = btn.dataset.tab === tabName;
      btn.classList.toggle("active", isMatch);
      if (isMatch) {
        pageTitle.textContent = btn.dataset.title || "";
        pageSubtitle.textContent = btn.dataset.subtitle || "";
      }
    });
    tabPanels.forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });
    sidebar.classList.remove("mobile-open");
    document.dispatchEvent(new CustomEvent("netkit:tab-change", { detail: { tab: tabName } }));
  }

  navItems.forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  if (collapseBtn) {
    collapseBtn.addEventListener("click", () => {
      sidebar.classList.toggle("collapsed");
      collapseBtn.textContent = sidebar.classList.contains("collapsed") ? "⟩" : "⟨";
    });
  }

  if (mobileMenuBtn) {
    mobileMenuBtn.addEventListener("click", () => {
      sidebar.classList.toggle("mobile-open");
    });
  }

  document.addEventListener("click", (event) => {
    if (
      sidebar.classList.contains("mobile-open") &&
      !sidebar.contains(event.target) &&
      event.target !== mobileMenuBtn
    ) {
      sidebar.classList.remove("mobile-open");
    }
  });

  // Theme management
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("netkit-theme", theme);
    if (theme === "light") {
      themeIcon.textContent = "🌙";
      themeLabel.textContent = "Dark";
    } else {
      themeIcon.textContent = "☀️";
      themeLabel.textContent = "Light";
    }
  }

  applyTheme(localStorage.getItem("netkit-theme") || "dark");
  themeToggleBtn.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme") || "dark";
    applyTheme(current === "dark" ? "light" : "dark");
  });

  // Copy buttons
  document.addEventListener("click", async (event) => {
    const btn = event.target.closest("[data-copy-target]");
    if (!btn) return;
    const targetEl = document.getElementById(btn.dataset.copyTarget);
    if (!targetEl) return;
    try {
      await navigator.clipboard.writeText(targetEl.textContent.trim());
      showToast(`Copied: ${targetEl.textContent.trim()}`);
    } catch {
      showToast("Copy unavailable in this browser context");
    }
  });

  async function postJson(url, payload) {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || `Request failed (${response.status})`);
    }
    return data;
  }

  function downloadCsv(filename, headers, rows) {
    const escapeCell = (val) => {
      const text = String(val ?? "");
      return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
    };
    const lines = [
      headers.map(escapeCell).join(","),
      ...rows.map((row) => row.map(escapeCell).join(",")),
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    showToast(`Exported ${filename}`);
  }

  return {
    switchTab,
    showToast,
    postJson,
    downloadCsv,
  };
})();
