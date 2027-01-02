/* Module 01 — IPv4 Subnet Analyzer, Topology Rail & RFC 32-Bit Register Diagram */
(() => {
  const form = document.getElementById("subnetForm");
  const targetInput = document.getElementById("subnetInput");
  const maskInput = document.getElementById("subnetMaskInput");
  const prefixSlider = document.getElementById("prefixSlider");
  const prefixBadge = document.getElementById("prefixBadge");
  const hostCountBadge = document.getElementById("hostCountBadge");
  const errorBox = document.getElementById("subnetError");
  const noteBox = document.getElementById("subnetNote");
  const resultsBox = document.getElementById("subnetResults");

  const kpiNetwork = document.getElementById("kpiNetwork");
  const kpiCidr = document.getElementById("kpiCidr");
  const kpiScope = document.getElementById("kpiScope");
  const kpiBroadcast = document.getElementById("kpiBroadcast");
  const kpiWildcard = document.getElementById("kpiWildcard");
  const kpiFirstHost = document.getElementById("kpiFirstHost");
  const kpiLastHost = document.getElementById("kpiLastHost");
  const kpiRange = document.getElementById("kpiRange");
  const kpiMask = document.getElementById("kpiMask");
  const kpiUsableHosts = document.getElementById("kpiUsableHosts");
  const kpiTotalHosts = document.getElementById("kpiTotalHosts");
  const kpiBitSplit = document.getElementById("kpiBitSplit");

  const metaList = document.getElementById("subnetMetaList");
  const mathStepsList = document.getElementById("subnetMathSteps");
  const binaryGrid = document.getElementById("binaryGrid");
  const legendNetBits = document.getElementById("legendNetBits");
  const legendHostBits = document.getElementById("legendHostBits");

  const activeCidrLabel = document.getElementById("activeCidrLabel");
  const containsForm = document.getElementById("containsForm");
  const containsIpInput = document.getElementById("containsIpInput");
  const containsResult = document.getElementById("containsResult");
  const footerCliText = document.getElementById("footerCliText");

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

  function renderRegisterHeader() {
    const headerRow = document.createElement("div");
    headerRow.className = "reg-row reg-header-row";

    const lbl = document.createElement("span");
    lbl.className = "reg-label";
    lbl.textContent = "REGISTER";
    headerRow.appendChild(lbl);

    const octets = document.createElement("div");
    octets.className = "reg-octets";
    for (let o = 0; o < 4; o += 1) {
      const startBit = String(o * 8).padStart(2, "0");
      const endBit = String(o * 8 + 7).padStart(2, "0");
      const cell = document.createElement("div");
      cell.className = "reg-octet-head";
      const left = document.createElement("span");
      left.textContent = `OCTET ${o + 1}`;
      const right = document.createElement("span");
      right.textContent = `b${startBit}..b${endBit}`;
      cell.appendChild(left);
      cell.appendChild(right);
      octets.appendChild(cell);
    }
    headerRow.appendChild(octets);

    const decHead = document.createElement("span");
    decHead.className = "reg-label";
    decHead.style.textAlign = "right";
    decHead.textContent = "DOTTED DEC";
    headerRow.appendChild(decHead);

    return headerRow;
  }

  function renderRegisterRow(label, bitString, decimalText, prefix) {
    const row = document.createElement("div");
    row.className = "reg-row";

    const labelEl = document.createElement("span");
    labelEl.className = "reg-label";
    labelEl.textContent = label;
    row.appendChild(labelEl);

    const octetsWrap = document.createElement("div");
    octetsWrap.className = "reg-octets";

    for (let octetIdx = 0; octetIdx < 4; octetIdx += 1) {
      const octetEl = document.createElement("div");
      octetEl.className = "reg-octet";
      for (let bitInOctet = 0; bitInOctet < 8; bitInOctet += 1) {
        const globalBit = octetIdx * 8 + bitInOctet;
        const box = document.createElement("span");
        const isNetBit = globalBit < prefix;
        box.className = `bit-box ${isNetBit ? "bit-net" : "bit-host"}`;
        if (globalBit + 1 === prefix && prefix > 0 && prefix < 32) {
          box.classList.add("bit-cut");
        }
        box.title = `Bit ${globalBit} (${isNetBit ? "Network" : "Host"})`;
        box.textContent = bitString[globalBit] || "0";
        octetEl.appendChild(box);
      }
      octetsWrap.appendChild(octetEl);
    }
    row.appendChild(octetsWrap);

    const decEl = document.createElement("span");
    decEl.className = "reg-dec";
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
    hostCountBadge.textContent = `${data.usable_hosts.toLocaleString()} USABLE HOSTS`;

    if (footerCliText) {
      footerCliText.textContent = `python cli.py subnet ${data.input_ip}/${data.prefix} --binary`;
    }

    if (data.special_note) {
      noteBox.textContent = data.special_note;
      noteBox.classList.remove("hidden");
    } else {
      noteBox.classList.add("hidden");
    }

    // Topology diagram & telemetry strip
    kpiCidr.textContent = data.cidr;
    kpiScope.textContent = data.scope;
    kpiNetwork.textContent = data.network_address;
    kpiBroadcast.textContent = data.broadcast_address;
    kpiFirstHost.textContent = data.first_usable;
    kpiLastHost.textContent = data.last_usable;
    kpiRange.textContent = data.usable_range;
    kpiUsableHosts.textContent = data.usable_hosts.toLocaleString();
    kpiMask.textContent = `${data.subnet_mask} (/${data.prefix})`;
    kpiWildcard.textContent = data.wildcard_mask;
    kpiTotalHosts.textContent = data.total_addresses.toLocaleString();
    kpiBitSplit.textContent = `${data.prefix} NET / ${data.host_bits} HOST`;

    // Technical spec sheet
    metaList.innerHTML = "";
    const metaEntries = [
      ["Input IPv4", data.input_ip],
      ["Normalized CIDR", data.cidr],
      ["IP Class", data.ip_class],
      ["RFC Scope", data.scope],
      ["Subnet Mask", data.subnet_mask],
      ["Wildcard Mask", data.wildcard_mask],
      ["Hex (IP)", data.ip_hex],
      ["Hex (Network)", data.network_hex],
      ["32-Bit Unsigned Int", data.ip_integer.toLocaleString()],
    ];
    metaEntries.forEach(([key, value]) => {
      const dt = document.createElement("dt");
      dt.textContent = key;
      const dd = document.createElement("dd");
      dd.textContent = value;
      metaList.appendChild(dt);
      metaList.appendChild(dd);
    });

    // Bitwise derivation ledger
    mathStepsList.innerHTML = "";
    data.math_steps.forEach((step) => {
      const li = document.createElement("li");
      li.className = "math-row";

      const name = document.createElement("span");
      name.className = "math-step-name";
      name.textContent = step.step;

      const eq = document.createElement("span");
      eq.className = "math-step-eq";
      eq.textContent = step.formula;

      const out = document.createElement("span");
      out.className = "math-step-out";
      out.textContent = step.result;

      li.appendChild(name);
      li.appendChild(eq);
      li.appendChild(out);
      mathStepsList.appendChild(li);
    });

    // RFC 32-Bit Register Matrix
    legendNetBits.textContent = String(data.prefix);
    legendHostBits.textContent = String(data.host_bits);
    binaryGrid.innerHTML = "";
    binaryGrid.appendChild(renderRegisterHeader());

    const bin = data.binary;
    const rows = [
      ["IPv4 Input", bin.ip_bits, data.input_ip],
      ["Subnet Mask", bin.mask_bits, data.subnet_mask],
      ["Wildcard", bin.wildcard_bits, data.wildcard_mask],
      ["Network ID", bin.network_bits, data.network_address],
      ["Broadcast", bin.broadcast_bits, data.broadcast_address],
    ];
    rows.forEach(([label, bits, dec]) => {
      binaryGrid.appendChild(renderRegisterRow(label, bits, dec, data.prefix));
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

  prefixSlider.addEventListener("input", () => {
    const newPrefix = prefixSlider.value;
    const raw = targetInput.value.trim();
    const baseIp = raw.split("/")[0].split(/\s+/)[0] || "192.168.1.10";
    targetInput.value = `${baseIp}/${newPrefix}`;
    maskInput.value = "";
    runCalculation();
  });

  document.querySelectorAll("[data-subnet-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      targetInput.value = btn.dataset.subnetPreset;
      maskInput.value = "";
      runCalculation();
    });
  });

  containsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const data = await window.NetKit.postJson("/api/subnet/contains", {
        cidr: activeCidr,
        ip: containsIpInput.value.trim(),
      });
      containsResult.className = `probe-output ${data.belongs ? "probe-yes" : "probe-no"}`;
      containsResult.innerHTML = "";
      const verdict = document.createElement("strong");
      verdict.textContent = data.belongs
        ? `MATCH // ${data.candidate_ip} ∈ ${data.cidr}`
        : `OUTSIDE // ${data.candidate_ip} ∉ ${data.cidr}`;
      const role = document.createElement("span");
      role.textContent = data.role;
      containsResult.appendChild(verdict);
      containsResult.appendChild(role);
    } catch (err) {
      containsResult.className = "probe-output probe-no";
      containsResult.textContent = err.message;
    }
  });

  window.NetKit.loadPrefixIntoCalculator = (prefixNum) => {
    const raw = targetInput.value.trim();
    const baseIp = raw.split("/")[0].split(/\s+/)[0] || "192.168.1.10";
    targetInput.value = `${baseIp}/${prefixNum}`;
    maskInput.value = "";
    window.NetKit.switchTab("subnet");
    runCalculation();
  };

  runCalculation();
})();
