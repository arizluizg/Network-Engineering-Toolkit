/* Shared workbench shell: top module rail, Blueprint/Rack theme switcher, toasts & CSV export */
window.NetKit = (() => {
  const moduleTabs = document.querySelectorAll(".module-tab");
  const tabPanels = document.querySelectorAll(".tab-panel");
  const moduleIndex = document.getElementById("moduleIndex");
  const pageTitle = document.getElementById("pageTitle");
  const pageSubtitle = document.getElementById("pageSubtitle");
  const themeToggleBtn = document.getElementById("themeToggleBtn");
  const themeIcon = document.getElementById("themeIcon");
  const themeLabel = document.getElementById("themeLabel");
  const footerCliBtn = document.getElementById("footerCliBtn");
  const footerCliText = document.getElementById("footerCliText");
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
    moduleTabs.forEach((btn) => {
      const isMatch = btn.dataset.tab === tabName;
      btn.classList.toggle("active", isMatch);
      if (isMatch) {
        if (moduleIndex) moduleIndex.textContent = btn.dataset.code || "";
        if (pageTitle) pageTitle.textContent = btn.dataset.title || "";
        if (pageSubtitle) pageSubtitle.textContent = btn.dataset.subtitle || "";
        if (footerCliText && btn.dataset.cli) footerCliText.textContent = btn.dataset.cli;
      }
    });
    tabPanels.forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });
    document.dispatchEvent(new CustomEvent("netkit:tab-change", { detail: { tab: tabName } }));
  }

  moduleTabs.forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // Theme management (Default: Blueprint Light)
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("netkit-theme-v2", theme);
    if (theme === "dark") {
      themeIcon.textContent = "☀";
      themeLabel.textContent = "BLUEPRINT";
    } else {
      themeIcon.textContent = "◑";
      themeLabel.textContent = "RACK DARK";
    }
  }

  applyTheme(localStorage.getItem("netkit-theme-v2") || "light");
  themeToggleBtn.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme") || "light";
    applyTheme(current === "light" ? "dark" : "light");
  });

  // Copy buttons
  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`COPIED // ${text}`);
    } catch {
      showToast("Clipboard unavailable in this browser context");
    }
  }

  document.addEventListener("click", (event) => {
    const btn = event.target.closest("[data-copy-target]");
    if (!btn) return;
    const targetEl = document.getElementById(btn.dataset.copyTarget);
    if (!targetEl) return;
    copyText(targetEl.textContent.trim());
  });

  if (footerCliBtn && footerCliText) {
    footerCliBtn.addEventListener("click", () => {
      copyText(footerCliText.textContent.trim());
    });
  }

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
    showToast(`EXPORTED // ${filename}`);
  }

  return {
    switchTab,
    showToast,
    postJson,
    downloadCsv,
  };
})();
