/* Module 04 — IPv4 CIDR Reference Matrix (/0 - /32) */
(() => {
  const searchInput = document.getElementById("refSearchInput");
  const tableBody = document.getElementById("refTableBody");
  let allRows = [];
  let loaded = false;

  function renderRows(rows) {
    tableBody.innerHTML = "";
    rows.forEach((row) => {
      const tr = document.createElement("tr");
      tr.title = `Click to inspect ${row.prefix} in Module 01`;
      tr.addEventListener("click", () => {
        window.NetKit.loadPrefixIntoCalculator(row.prefix_num);
        window.NetKit.showToast(`LOADED // ${row.prefix} (${row.subnet_mask})`);
      });

      // CIDR badge cell
      const tdPrefix = document.createElement("td");
      tdPrefix.className = "mono";
      tdPrefix.style.fontWeight = "700";
      tdPrefix.textContent = row.prefix;
      tr.appendChild(tdPrefix);

      // Visual 32-bit split micro-bar cell
      const tdBar = document.createElement("td");
      const bar = document.createElement("div");
      bar.className = "split-bar";
      bar.title = `${row.prefix_num} network bits / ${row.host_bits} host bits`;
      const netFill = document.createElement("div");
      netFill.className = "split-bar-net";
      netFill.style.width = `${(row.prefix_num / 32) * 100}%`;
      bar.appendChild(netFill);
      tdBar.appendChild(bar);
      tr.appendChild(tdBar);

      [
        [row.subnet_mask, "mono"],
        [row.wildcard_mask, "mono"],
        [String(row.host_bits), "mono"],
        [row.total_addresses.toLocaleString(), "mono"],
        [row.usable_hosts.toLocaleString(), "mono"],
        [row.use_case || "—", ""],
      ].forEach(([text, cls]) => {
        const td = document.createElement("td");
        if (cls) td.className = cls;
        td.textContent = text;
        tr.appendChild(td);
      });
      tableBody.appendChild(tr);
    });
  }

  async function ensureLoaded() {
    if (loaded) return;
    try {
      const response = await fetch("/api/reference");
      const data = await response.json();
      allRows = data.rows || [];
      loaded = true;
      renderRows(allRows);
    } catch {
      tableBody.innerHTML = "<tr><td colspan='8'>Failed to load CIDR reference.</td></tr>";
    }
  }

  searchInput.addEventListener("input", () => {
    const query = searchInput.value.trim().toLowerCase();
    if (!query) {
      renderRows(allRows);
      return;
    }
    const filtered = allRows.filter((row) => {
      const haystack = `${row.prefix} ${row.subnet_mask} ${row.wildcard_mask} ${row.use_case}`.toLowerCase();
      return haystack.includes(query);
    });
    renderRows(filtered);
  });

  document.addEventListener("netkit:tab-change", (event) => {
    if (event.detail.tab === "reference") {
      ensureLoaded();
    }
  });
})();
