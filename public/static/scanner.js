/* Module 03 — Multi-Threaded TCP Connect Port Scanner */
(() => {
  const form = document.getElementById("scannerForm");
  const targetInput = document.getElementById("scanTarget");
  const portsInput = document.getElementById("scanPorts");
  const timeoutInput = document.getElementById("scanTimeout");
  const bannerCheckbox = document.getElementById("scanBanner");
  const includeClosedCheckbox = document.getElementById("scanIncludeClosed");
  const submitBtn = document.getElementById("scanSubmitBtn");

  const errorBox = document.getElementById("scanError");
  const loadingBox = document.getElementById("scanLoading");
  const resultsBox = document.getElementById("scanResults");

  const kpiIp = document.getElementById("scanKpiIp");
  const kpiHost = document.getElementById("scanKpiHost");
  const kpiOpen = document.getElementById("scanKpiOpen");
  const kpiClosed = document.getElementById("scanKpiClosed");
  const kpiTotal = document.getElementById("scanKpiTotal");
  const kpiTimeout = document.getElementById("scanKpiTimeout");
  const kpiDuration = document.getElementById("scanKpiDuration");

  const emptyState = document.getElementById("scanEmptyState");
  const tableWrap = document.getElementById("scanTableWrap");
  const tableBody = document.getElementById("scanTableBody");
  const exportBtn = document.getElementById("exportScanCsvBtn");

  let lastScanData = null;

  document.querySelectorAll("[data-port-preset]").forEach((chip) => {
    chip.addEventListener("click", () => {
      portsInput.value = chip.dataset.portPreset;
    });
  });

  function renderResults(data, showClosed) {
    lastScanData = data;
    resultsBox.classList.remove("hidden");

    kpiIp.textContent = data.resolved_ip;
    kpiHost.textContent = `Host: ${data.target}`;
    kpiOpen.textContent = String(data.open_count);
    kpiClosed.textContent = `Closed: ${data.closed_count} · Filtered: ${data.filtered_count}`;
    kpiTotal.textContent = String(data.total_scanned);
    kpiTimeout.textContent = `Timeout: ${data.timeout_seconds}s`;
    kpiDuration.textContent = `${data.duration_seconds}s`;

    const rows = showClosed && data.results ? data.results : data.open_ports;
    tableBody.innerHTML = "";

    if (!rows || rows.length === 0) {
      emptyState.classList.remove("hidden");
      tableWrap.classList.add("hidden");
      return;
    }

    emptyState.classList.add("hidden");
    tableWrap.classList.remove("hidden");

    rows.forEach((item) => {
      const tr = document.createElement("tr");

      const tdPort = document.createElement("td");
      tdPort.className = "mono";
      tdPort.style.fontWeight = "700";
      tdPort.textContent = `${item.port}/tcp`;

      const tdState = document.createElement("td");
      const badge = document.createElement("span");
      const stateClass =
        item.state === "open"
          ? "state-open"
          : item.state === "filtered"
          ? "state-filtered"
          : "state-closed";
      const led = item.state === "open" ? "●" : item.state === "filtered" ? "◐" : "○";
      badge.className = `state-pill ${stateClass}`;
      badge.textContent = `${led} ${item.state.toUpperCase()}`;
      tdState.appendChild(badge);

      const tdService = document.createElement("td");
      tdService.className = "mono";
      tdService.textContent = item.service;

      const tdLatency = document.createElement("td");
      tdLatency.className = "mono";
      tdLatency.textContent = `${item.latency_ms.toFixed(2)} ms`;

      const tdDetails = document.createElement("td");
      tdDetails.textContent = item.banner || item.description;

      tr.appendChild(tdPort);
      tr.appendChild(tdState);
      tr.appendChild(tdService);
      tr.appendChild(tdLatency);
      tr.appendChild(tdDetails);
      tableBody.appendChild(tr);
    });
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    errorBox.classList.add("hidden");
    resultsBox.classList.add("hidden");
    loadingBox.classList.remove("hidden");
    submitBtn.disabled = true;

    const showClosed = includeClosedCheckbox.checked;
    try {
      const data = await window.NetKit.postJson("/api/scan", {
        target: targetInput.value.trim(),
        ports: portsInput.value.trim(),
        timeout: parseFloat(timeoutInput.value) || 0.4,
        grab_banner: bannerCheckbox.checked,
        include_closed: showClosed,
      });
      renderResults(data, showClosed);
    } catch (err) {
      errorBox.textContent = err.message;
      errorBox.classList.remove("hidden");
    } finally {
      loadingBox.classList.add("hidden");
      submitBtn.disabled = false;
    }
  });

  exportBtn.addEventListener("click", () => {
    if (!lastScanData) return;
    const rows =
      includeClosedCheckbox.checked && lastScanData.results
        ? lastScanData.results
        : lastScanData.open_ports;
    window.NetKit.downloadCsv(
      `port-scan-${lastScanData.resolved_ip}.csv`,
      ["Port", "State", "Service", "Latency (ms)", "Details"],
      rows.map((r) => [r.port, r.state, r.service, r.latency_ms, r.banner || r.description])
    );
  });
})();
