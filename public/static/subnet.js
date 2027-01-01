/* IPv4 Subnet Calculator & IP Membership Check tab */
(() => {
  const form = document.getElementById("subnetForm");
  const targetInput = document.getElementById("subnetInput");
  const maskInput = document.getElementById("subnetMaskInput");
  const prefixSlider = document.getElementById("prefixSlider");
  const prefixBadge = document.getElementById("prefixBadge");
  const errorBox = document.getElementById("subnetError");
  const noteBox = document.getElementById("subnetNote");
  const resultsBox = document.getElementById("subnetResults");

  const kpiNetwork = document.getElementById("kpiNetwork");
  const kpiCidr = document.getElementById("kpiCidr");
  const kpiBroadcast = document.getElementById("kpiBroadcast");
  const kpiWildcard = document.getElementById("kpiWildcard");
  const kpiRange = document.getElementById("kpiRange");
  const kpiMask = document.getElementById("kpiMask");
  const kpiUsableHosts = document.getElementById("kpiUsableHosts");
  const kpiTotalHosts = document.getElementById("kpiTotalHosts");

  const metaList = document.getElementById("subnetMetaList");
  const mathStepsList = document.getElementById("subnetMathSteps");
  const binaryGrid = document.getElementById("binaryGrid");
  const legendNetBits = document.getElementById("legendNetBits");
  const legendHostBits = document.getElementById("legendHostBits");

  const activeCidrLabel = document.getElementById("activeCidrLabel");
  const containsForm = document.getElementById("containsForm");
  const containsIpInput = document.getElementById("containsIpInput");
  const containsResult = document.getElementById("containsResult");

  let activeCidr = "192.168.1.0/24";

  function setError(message) {
    if (!message) {
      errorBox.classList.add("hidden");
      errorBox.textContent = "";
      return;
    }
    errorBox.textContent = message;
    errorBox.classList.remove("hidden");
  }

  function renderBinaryRow(label, bitString, decimalText, prefix) {
    const row = document.createElement("div");
    row.className = "binary-row";

    const labelEl = document.createElement("span");
    labelEl.className = "binary-row-label";
    labelEl.textContent = label;
    row.appendChild(labelEl);

    const octetsWrap = document.createElement("div");
    octetsWrap.className = "octets-wrap";

    for (let octetIdx = 0; octetIdx < 4; octetIdx += 1) {
      if (octetIdx > 0) {
        const dot = document.createElement("span");
        dot.className = "octet-dot";
        dot.textContent = ".";
        octetsWrap.appendChild(dot);
      }
      const group = document.createElement("div");
      group.className = "octet-group";
      for (let bitInOctet = 0; bitInOctet < 8; bitInOctet += 1) {
        const globalBit = octetIdx * 8 + bitInOctet;
        const cell = document.createElement("span");
        const isNetBit = globalBit < prefix;
        cell.className = `bit-cell ${isNetBit ? "bit-net" : "bit-host"}`;
        if (globalBit + 1 === prefix && prefix > 0 && prefix < 32 && bitInOctet !== 7) {
          cell.classList.add("bit-boundary");
        }
        cell.textContent = bitString[globalBit] || "0";
        group.appendChild(cell);
      }
      octetsWrap.appendChild(group);
    }
    row.appendChild(octetsWrap);

    const decEl = document.createElement("span");
    decEl.className = "binary-row-dec";
    decEl.textContent = decimalText;
    row.appendChild(decEl);

    return row;
  }

  function renderSubnet(data) {
    setError("");
    resultsBox.classList.remove("hidden");
    activeCidr = data.cidr;
    activeCidrLabel.textContent = data.cidr;

    prefixSlider.value = String(data.prefix);
    prefixBadge.textContent = `/${data.prefix} · ${data.subnet_mask}`;

    if (data.special_note) {
      noteBox.textContent = data.special_note;
      noteBox.classList.remove("hidden");
    } else {
      noteBox.classList.add("hidden");
    }

    kpiNetwork.textContent = data.network_address;
    kpiCidr.textContent = `CIDR: ${data.cidr}`;
    kpiBroadcast.textContent = data.broadcast_address;
    kpiWildcard.textContent = `Wildcard: ${data.wildcard_mask}`;
    kpiRange.textContent = data.usable_range;
    kpiMask.textContent = `Mask: ${data.subnet_mask}`;
    kpiUsableHosts.textContent = data.usable_hosts.toLocaleString();
    kpiTotalHosts.textContent = `Total IPs: ${data.total_addresses.toLocaleString()}`;

    // Technical properties list
    metaList.innerHTML = "";
    const metaEntries = [
      ["Input IP", data.input_ip],
      ["Normalized CIDR", data.cidr],
      ["Subnet Mask", `${data.subnet_mask} (/${data.prefix})`],
      ["Wildcard Mask", data.wildcard_mask],
      ["First Usable Host", data.first_usable],
      ["Last Usable Host", data.last_usable],
      ["IP Class", data.ip_class],
      ["Address Scope", data.scope],
      ["Network / Host Bits", `${data.prefix} net / ${data.host_bits} host`],
      ["Hex (IP / Network)", `${data.ip_hex} / ${data.network_hex}`],
      ["32-bit Integer", data.ip_integer.toLocaleString()],
    ];
    metaEntries.forEach(([key, value]) => {
      const dt = document.createElement("dt");
      dt.textContent = key;
      const dd = document.createElement("dd");
      dd.textContent = value;
      metaList.appendChild(dt);
      metaList.appendChild(dd);
    });

    // Math breakdown
    mathStepsList.innerHTML = "";
    data.math_steps.forEach((step) => {
      const li = document.createElement("li");
      li.className = "math-step";

      const title = document.createElement("span");
      title.className = "math-step-title";
      title.textContent = step.step;

      const formula = document.createElement("span");
      formula.className = "math-step-formula";
      formula.textContent = step.formula;

      const result = document.createElement("span");
      result.className = "math-step-result";
      result.textContent = `= ${step.result}`;

      li.appendChild(title);
      li.appendChild(formula);
      li.appendChild(result);
      mathStepsList.appendChild(li);
    });

    // Binary bit visualizer
    legendNetBits.textContent = String(data.prefix);
    legendHostBits.textContent = String(data.host_bits);
    binaryGrid.innerHTML = "";
    const bin = data.binary;
    const rows = [
      ["IP Address", bin.ip_bits, data.input_ip],
      ["Subnet Mask", bin.mask_bits, data.subnet_mask],
      ["Wildcard Mask", bin.wildcard_bits, data.wildcard_mask],
      ["Network ID", bin.network_bits, data.network_address],
      ["Broadcast", bin.broadcast_bits, data.broadcast_address],
    ];
    rows.forEach(([label, bits, dec]) => {
      binaryGrid.appendChild(renderBinaryRow(label, bits, dec, data.prefix));
    });

    containsResult.classList.add("hidden");
  }

  async function runCalculation() {
    try {
      const payload = {
        target: targetInput.value.trim(),
        mask: maskInput.value.trim() || null,
      };
      const data = await window.NetKit.postJson("/api/subnet", payload);
      renderSubnet(data);
    } catch (err) {
      setError(err.message);
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    runCalculation();
  });

  // Live slider sync
  prefixSlider.addEventListener("input", () => {
    const newPrefix = prefixSlider.value;
    const raw = targetInput.value.trim();
    const baseIp = raw.split("/")[0].split(/\s+/)[0] || "192.168.1.10";
    targetInput.value = `${baseIp}/${newPrefix}`;
    maskInput.value = "";
    runCalculation();
  });

  // Preset buttons
  document.querySelectorAll("[data-subnet-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      targetInput.value = btn.dataset.subnetPreset;
      maskInput.value = "";
      runCalculation();
    });
  });

  // IP Membership check
  containsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const data = await window.NetKit.postJson("/api/subnet/contains", {
        cidr: activeCidr,
        ip: containsIpInput.value.trim(),
      });
      containsResult.className = `contains-result ${data.belongs ? "contains-yes" : "contains-no"}`;
      containsResult.innerHTML = "";
      const verdict = document.createElement("strong");
      verdict.textContent = data.belongs
        ? `✓ ${data.candidate_ip} belongs to ${data.cidr}`
        : `✕ ${data.candidate_ip} is outside ${data.cidr}`;
      const role = document.createElement("span");
      role.className = "mono";
      role.textContent = data.role;
      containsResult.appendChild(verdict);
      containsResult.appendChild(role);
    } catch (err) {
      containsResult.className = "contains-result contains-no";
      containsResult.textContent = err.message;
    }
  });

  // Allow Reference tab to load a prefix into Subnet Calculator
  window.NetKit.loadPrefixIntoCalculator = (prefixNum) => {
    const raw = targetInput.value.trim();
    const baseIp = raw.split("/")[0].split(/\s+/)[0] || "192.168.1.10";
    targetInput.value = `${baseIp}/${prefixNum}`;
    maskInput.value = "";
    window.NetKit.switchTab("subnet");
    runCalculation();
  };

  // Initial calculation on load
  runCalculation();
})();
