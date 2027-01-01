/* CIDR Quick Reference (/0 - /32) tab */
(() => {
  const searchInput = document.getElementById("refSearchInput");
  const tableBody = document.getElementById("refTableBody");
  let allRows = [];
  let loaded = false;

  function renderRows(rows) {
    tableBody.innerHTML = "";
    rows.forEach((row) => {
      const tr = document.createElement("tr");
      tr.title = `Click to load ${row.prefix} in Subnet Calculator`;
      tr.addEventListener("click", () => {
        window.NetKit.loadPrefixIntoCalculator(row.prefix_num);
        window.NetKit.showToast(`Loaded ${row.prefix} (${row.subnet_mask}) into Subnet Calculator`);
      });

      const cells = [
        [row.prefix, "mono"],
        [row.subnet_mask, "mono"],
        [row.wildcard_mask, "mono"],
        [String(row.host_bits), "mono"],
        [row.total_addresses.toLocaleString(), "mono"],
        [row.usable_hosts.toLocaleString(), "mono"],
        [row.use_case || "—", ""],
      ];
      cells.forEach(([text, cls]) => {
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
      tableBody.innerHTML = "<tr><td colspan='7'>Failed to load CIDR reference.</td></tr>";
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
