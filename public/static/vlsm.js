/* Module 02 — VLSM Allocator & Equal Subnet Splitter */
(() => {
  const modeBtns = document.querySelectorAll("[data-vlsm-mode]");
  const modePanels = {
    vlsm: document.getElementById("mode-vlsm"),
    split: document.getElementById("mode-split"),
  };

  modeBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetMode = btn.dataset.vlsmMode;
      modeBtns.forEach((b) => b.classList.toggle("active", b === btn));
      Object.entries(modePanels).forEach(([key, panel]) => {
        panel.classList.toggle("active", key === targetMode);
      });
    });
  });

  const vlsmForm = document.getElementById("vlsmForm");
  const vlsmBaseCidr = document.getElementById("vlsmBaseCidr");
  const vlsmRfc3021 = document.getElementById("vlsmRfc3021");
  const vlsmRowsContainer = document.getElementById("vlsmRows");
  const addVlsmRowBtn = document.getElementById("addVlsmRowBtn");
  const loadVlsmPresetBtn = document.getElementById("loadVlsmPresetBtn");
  const vlsmError = document.getElementById("vlsmError");
  const vlsmResults = document.getElementById("vlsmResults");
  const vlsmSummaryText = document.getElementById("vlsmSummaryText");
  const vlsmBar = document.getElementById("vlsmBar");
  const vlsmFreeBlocks = document.getElementById("vlsmFreeBlocks");
  const vlsmTableBody = document.getElementById("vlsmTableBody");
  const exportVlsmCsvBtn = document.getElementById("exportVlsmCsvBtn");

  // High-contrast architectural block colors paired with readable text color
  const BLOCK_THEMES = [
    { bg: "#11387f", fg: "#ffffff" },
    { bg: "#f5c400", fg: "#111827" },
    { bg: "#0b8a58", fg: "#ffffff" },
    { bg: "#2b6cb0", fg: "#ffffff" },
    { bg: "#d97706", fg: "#ffffff" },
    { bg: "#475569", fg: "#ffffff" },
  ];

  let lastVlsmData = null;

  function addVlsmRow(name = "", hosts = "") {
    const row = document.createElement("div");
    row.className = "vlsm-row";

    const nameInput = document.createElement("input");
    nameInput.type = "text";
    nameInput.className = "mono vlsm-name";
    nameInput.placeholder = "Subnet name (e.g. Engineering)";
    nameInput.value = name;
    nameInput.required = true;

    const hostsInput = document.createElement("input");
    hostsInput.type = "number";
    hostsInput.min = "1";
    hostsInput.className = "mono vlsm-hosts";
    hostsInput.placeholder = "Hosts";
    hostsInput.value = hosts;
    hostsInput.required = true;

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "btn-remove";
    removeBtn.title = "Remove subnet row";
    removeBtn.textContent = "✕";
    removeBtn.addEventListener("click", () => {
      if (vlsmRowsContainer.children.length > 1) {
        row.remove();
      } else {
        window.NetKit.showToast("At least one subnet row is required");
      }
    });

    row.appendChild(nameInput);
    row.appendChild(hostsInput);
    row.appendChild(removeBtn);
    vlsmRowsContainer.appendChild(row);
  }

  function loadOfficePreset() {
    vlsmBaseCidr.value = "192.168.10.0/24";
    vlsmRowsContainer.innerHTML = "";
    const preset = [
      ["Engineering", 60],
      ["Sales & Ops", 28],
      ["Guest Wi-Fi", 14],
      ["Server DMZ", 6],
      ["WAN Link", 2],
    ];
    preset.forEach(([name, hosts]) => addVlsmRow(name, hosts));
  }

  addVlsmRowBtn.addEventListener("click", () => addVlsmRow("", 10));
  loadVlsmPresetBtn.addEventListener("click", () => {
    loadOfficePreset();
    runVlsm();
  });

  function renderVlsm(data) {
    lastVlsmData = data;
    vlsmError.classList.add("hidden");
    vlsmResults.classList.remove("hidden");

    vlsmSummaryText.textContent =
      `${data.base_cidr} // ALLOCATED ${data.allocated_addresses.toLocaleString()} / ` +
      `${data.base_total_addresses.toLocaleString()} ADDRESSES (${data.space_used_pct}%) · ` +
      `${data.remaining_addresses.toLocaleString()} FREE`;

    // Partition map
    vlsmBar.innerHTML = "";
    data.allocations.forEach((alloc, idx) => {
      const pct = (alloc.total_addresses / data.base_total_addresses) * 100;
      const theme = BLOCK_THEMES[idx % BLOCK_THEMES.length];
      const seg = document.createElement("div");
      seg.className = "part-block";
      seg.style.width = `${pct}%`;
      seg.style.background = theme.bg;
      seg.style.color = theme.fg;
      seg.title = `${alloc.name}: ${alloc.allocated_cidr} (${alloc.total_addresses} IPs)`;
      if (pct >= 10) {
        seg.textContent = `${alloc.name} /${alloc.prefix}`;
      }
      vlsmBar.appendChild(seg);
    });

    if (data.remaining_addresses > 0) {
      const freePct = (data.remaining_addresses / data.base_total_addresses) * 100;
      const freeSeg = document.createElement("div");
      freeSeg.className = "part-block part-free";
      freeSeg.style.width = `${freePct}%`;
      freeSeg.title = `Unallocated space: ${data.remaining_addresses} addresses`;
      if (freePct >= 10) {
        freeSeg.textContent = "FREE";
      }
      vlsmBar.appendChild(freeSeg);
    }

    // Free CIDR pills
    vlsmFreeBlocks.innerHTML = "";
    if (data.free_blocks.length > 0) {
      const label = document.createElement("span");
      label.textContent = "UNALLOCATED CIDR BLOCKS:";
      vlsmFreeBlocks.appendChild(label);
      data.free_blocks.forEach((block) => {
        const tag = document.createElement("span");
        tag.className = "tag tag-outline";
        tag.textContent = `${block.cidr} (${block.total_addresses.toLocaleString()})`;
        vlsmFreeBlocks.appendChild(tag);
      });
    } else {
      vlsmFreeBlocks.textContent = "100% OF ADDRESS SPACE ALLOCATED (0 FREE BLOCKS)";
    }

    // Allocation ledger table with inline utilization micro-bars
    vlsmTableBody.innerHTML = "";
    data.allocations.forEach((alloc) => {
      const tr = document.createElement("tr");
      const textCells = [
        [alloc.name, ""],
        [alloc.required_hosts.toLocaleString(), "mono"],
        [alloc.usable_hosts.toLocaleString(), "mono"],
        [alloc.allocated_cidr, "mono"],
        [alloc.subnet_mask, "mono"],
        [alloc.usable_range, "mono"],
        [alloc.broadcast_address, "mono"],
      ];
      textCells.forEach(([text, cls]) => {
        const td = document.createElement("td");
        if (cls) td.className = cls;
        td.textContent = text;
        tr.appendChild(td);
      });

      const utilTd = document.createElement("td");
      utilTd.className = "mono";
      const wrap = document.createElement("div");
      wrap.className = "util-cell";
      const bar = document.createElement("div");
      bar.className = "micro-bar";
      const fill = document.createElement("div");
      fill.className = `micro-fill ${alloc.utilization_pct >= 75 ? "" : "micro-fill-gold"}`;
      fill.style.width = `${Math.min(100, alloc.utilization_pct)}%`;
      bar.appendChild(fill);
      const pctText = document.createElement("span");
      pctText.textContent = `${alloc.utilization_pct}%`;
      wrap.appendChild(bar);
      wrap.appendChild(pctText);
      utilTd.appendChild(wrap);
      tr.appendChild(utilTd);

      vlsmTableBody.appendChild(tr);
    });
  }

  async function runVlsm() {
    const requirements = [];
    vlsmRowsContainer.querySelectorAll(".vlsm-row").forEach((row) => {
      const name = row.querySelector(".vlsm-name").value.trim();
      const hosts = parseInt(row.querySelector(".vlsm-hosts").value, 10);
      requirements.push({ name, hosts });
    });

    try {
      const data = await window.NetKit.postJson("/api/subnet/vlsm", {
        cidr: vlsmBaseCidr.value.trim(),
        requirements,
        allow_rfc3021: vlsmRfc3021.checked,
      });
      renderVlsm(data);
    } catch (err) {
      vlsmError.textContent = err.message;
      vlsmError.classList.remove("hidden");
      vlsmResults.classList.add("hidden");
    }
  }

  vlsmForm.addEventListener("submit", (event) => {
    event.preventDefault();
    runVlsm();
  });

  exportVlsmCsvBtn.addEventListener("click", () => {
    if (!lastVlsmData) return;
    window.NetKit.downloadCsv(
      "vlsm-plan.csv",
      ["Subnet", "Required Hosts", "Usable Hosts", "Allocated CIDR", "Subnet Mask", "Usable Range", "Broadcast", "Utilization %"],
      lastVlsmData.allocations.map((a) => [
        a.name,
        a.required_hosts,
        a.usable_hosts,
        a.allocated_cidr,
        a.subnet_mask,
        a.usable_range,
        a.broadcast_address,
        a.utilization_pct,
      ])
    );
  });

  // Equal Subnet Splitter
  const splitForm = document.getElementById("splitForm");
  const splitBaseCidr = document.getElementById("splitBaseCidr");
  const splitNewPrefix = document.getElementById("splitNewPrefix");
  const splitError = document.getElementById("splitError");
  const splitResults = document.getElementById("splitResults");
  const splitSummaryTitle = document.getElementById("splitSummaryTitle");
  const splitSummaryMeta = document.getElementById("splitSummaryMeta");
  const splitTruncatedNote = document.getElementById("splitTruncatedNote");
  const splitTableBody = document.getElementById("splitTableBody");
  const exportSplitCsvBtn = document.getElementById("exportSplitCsvBtn");

  let lastSplitData = null;

  async function runSplit() {
    try {
      const data = await window.NetKit.postJson("/api/subnet/split", {
        cidr: splitBaseCidr.value.trim(),
        new_prefix: parseInt(splitNewPrefix.value, 10),
      });
      lastSplitData = data;
      splitError.classList.add("hidden");
      splitResults.classList.remove("hidden");

      splitSummaryTitle.textContent = `${data.parent_cidr} → ${data.total_subnets.toLocaleString()} × /${data.new_prefix}`;
      splitSummaryMeta.textContent =
        `MASK ${data.subnet_mask} · WILDCARD ${data.wildcard_mask} · ` +
        `${data.usable_hosts_per_subnet.toLocaleString()} USABLE/SUBNET (${data.borrowed_bits} BORROWED BITS)`;

      if (data.truncated) {
        splitTruncatedNote.textContent =
          `Displaying the first ${data.returned_subnets} of ${data.total_subnets.toLocaleString()} child subnets.`;
        splitTruncatedNote.classList.remove("hidden");
      } else {
        splitTruncatedNote.classList.add("hidden");
      }

      splitTableBody.innerHTML = "";
      data.subnets.forEach((s) => {
        const tr = document.createElement("tr");
        [
          [String(s.index), "mono"],
          [s.cidr, "mono"],
          [s.network_address, "mono"],
          [s.usable_range, "mono"],
          [s.broadcast_address, "mono"],
          [s.usable_hosts.toLocaleString(), "mono"],
        ].forEach(([text, cls]) => {
          const td = document.createElement("td");
          td.className = cls;
          td.textContent = text;
          tr.appendChild(td);
        });
        splitTableBody.appendChild(tr);
      });
    } catch (err) {
      splitError.textContent = err.message;
      splitError.classList.remove("hidden");
      splitResults.classList.add("hidden");
    }
  }

  splitForm.addEventListener("submit", (event) => {
    event.preventDefault();
    runSplit();
  });

  exportSplitCsvBtn.addEventListener("click", () => {
    if (!lastSplitData) return;
    window.NetKit.downloadCsv(
      "subnet-split.csv",
      ["#", "CIDR", "Network", "Usable Range", "Broadcast", "Usable Hosts"],
      lastSplitData.subnets.map((s) => [
        s.index,
        s.cidr,
        s.network_address,
        s.usable_range,
        s.broadcast_address,
        s.usable_hosts,
      ])
    );
  });

  loadOfficePreset();
})();
