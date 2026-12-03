"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const familyLabels = { ipv6: "IPv6", ipv4: "IPv4" };

const verdictLabels = {
  won: "won（获胜，已发出请求）",
  handshake_failed: "handshake_failed（握手失败）",
  cert_failed: "cert_failed（证书校验失败）",
  dial_failed: "dial_failed（TCP 连接失败）",
  abandoned: "abandoned（落选/取消）",
  timeout: "timeout（总时限到达）",
  not_dialed: "not_dialed（未拨号）",
};

const triggerLabels = {
  initial: "initial（先拨 IPv6）",
  backup_delay: "backup_delay（候补等待到）",
  ipv6_handshake_failed: "ipv6_handshake_failed（IPv6 握手失败）",
  ipv6_cert_failed: "ipv6_cert_failed（IPv6 证书校验失败）",
  ipv6_dial_failed: "ipv6_dial_failed（IPv6 连接失败）",
  ipv6_abandoned: "ipv6_abandoned（IPv6 已取消）",
  ipv6_timeout: "ipv6_timeout（IPv6 超时）",
};

function labelOrRaw(value, labels) {
  return labels[value] || value;
}

function verdictText(verdict) {
  switch (verdict) {
    case "ipv6": return "IPv6 连接获胜，已发出唯一下载请求";
    case "ipv4": return "IPv4 连接获胜，已发出唯一下载请求";
    case "none": return "总时限内没有可用连接，两路已关闭，本轮未发出下载请求";
    default: return "尚未运行";
  }
}

function verdictClass(verdict) {
  if (verdict === "ipv6") return "ok";
  if (verdict === "ipv4") return "warn";
  if (verdict === "none") return "bad";
  return "";
}

function fmtMs(value) {
  return value === null || value === undefined ? "—" : `${value} ms`;
}

function endpointProfile(endpoint) {
  return {
    handshake_delay: Number(endpoint.profile.handshake_delay) || 0,
    fail_handshake: endpoint.profile.fail_handshake,
    bad_certificate: endpoint.profile.bad_certificate,
    refuse_connections: endpoint.profile.refuse_connections,
  };
}

function readForm() {
  const form = $("#round-form");
  const value = (name) => form.elements[name];
  const payload = {
    backup_delay: Number(value("backup_delay").value),
    total_deadline: Number(value("total_deadline").value),
  };
  for (const name of ["ipv6", "ipv4"]) {
    payload[name] = {
      handshake_delay: Number(value(`${name}_handshake_delay`).value) || 0,
      fail_handshake: value(`${name}_fail_handshake`).checked,
      bad_certificate: value(`${name}_bad_certificate`).checked,
      refuse_connections: value(`${name}_refuse_connections`).checked,
    };
  }
  return payload;
}

function renderEndpoints(state) {
  for (const name of ["ipv6", "ipv4"]) {
    const endpoint = state[name];
    if (!endpoint) continue;
    const row = $(`tr[data-endpoint="${name}"]`);
    if (row) {
      const set = (field, text) => {
        const cell = $(`[data-field="${field}"]`, row);
        if (cell) cell.textContent = text;
      };
      set("connections_accepted", endpoint.connections_accepted);
      set("handshakes_ok", endpoint.handshakes_ok);
      set("handshakes_failed", endpoint.handshakes_failed);
      set("handshakes_cancelled", endpoint.handshakes_cancelled);
      set("requests", endpoint.requests);
      const addr = $(".mono", row);
      if (addr) {
        addr.innerHTML = `[${endpoint.host}]:${endpoint.port}` +
          (endpoint.listening ? "" : ' <span class="bad">未监听</span>');
      }
    }
    const fieldset = $(`fieldset[data-endpoint="${name}"]`);
    if (fieldset && !fieldset.dataset.touched) {
      const profile = endpoint.profile;
      $('input[name="' + name + '_handshake_delay"]', fieldset).value = profile.handshake_delay;
      $('input[name="' + name + '_fail_handshake"]', fieldset).checked = profile.fail_handshake;
      $('input[name="' + name + '_bad_certificate"]', fieldset).checked = profile.bad_certificate;
      $('input[name="' + name + '_refuse_connections"]', fieldset).checked = profile.refuse_connections;
    }
  }
}

function renderAttempts(result) {
  const attempts = result ? result.attempts : [];
  for (const name of ["ipv6", "ipv4"]) {
    const card = $(`#dial-${name}`);
    if (!card) continue;
    const attempt = attempts.find((a) => a.family === name);
    const facts = $("dl", card);
    const events = $(".events", card);
    facts.innerHTML = "";
    events.innerHTML = "";
    card.classList.remove("win", "lose");
    if (!attempt) {
      facts.innerHTML = '<dt>状态</dt><dd>未运行</dd>';
      continue;
    }
    if (attempt.verdict === "won") card.classList.add("win");
    else if (attempt.scheduled) card.classList.add("lose");

    const rows = [];
    if (!attempt.scheduled) {
      rows.push(["状态", "未拨号"]);
      if (attempt.detail) rows.push(["说明", attempt.detail]);
    } else {
      rows.push(["开始于", attempt.started_after_ms === null ? "—" : `本轮 ${attempt.started_after_ms} ms`]);
      rows.push(["触发", labelOrRaw(attempt.trigger, triggerLabels)]);
      rows.push(["TCP 连接", fmtMs(attempt.connect_ms)]);
      rows.push(["TLS 握手", fmtMs(attempt.handshake_ms)]);
      rows.push(["结果", labelOrRaw(attempt.verdict, verdictLabels)]);
      if (attempt.detail) rows.push(["说明", attempt.detail]);
    }
    for (const [term, value] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = term;
      const dd = document.createElement("dd");
      dd.textContent = value;
      facts.append(dt, dd);
    }
    for (const error of attempt.cert_errors || []) {
      const li = document.createElement("li");
      li.textContent = `证书错误：${error}`;
      events.append(li);
    }
  }

  const timeline = $("#timeline");
  timeline.innerHTML = "";
  for (const entry of (result && result.timeline) || []) {
    const li = document.createElement("li");
    li.textContent = `${entry.at_ms.toFixed(1).padStart(7, " ")} ms  ${entry.message}`;
    timeline.append(li);
  }

  const verdict = $("#verdict");
  const value = result ? result.verdict : null;
  verdict.textContent = verdictText(value);
  verdict.className = `verdict ${verdictClass(value)}`;
  if (result) verdict.classList.remove("hidden");
  else verdict.classList.add("hidden");
}

function renderRequests(state) {
  const body = $("#request-summary");
  body.innerHTML = "";
  for (const name of ["ipv6", "ipv4"]) {
    const endpoint = state[name];
    if (!endpoint) continue;
    const tr = document.createElement("tr");

    const nameCell = document.createElement("td");
    nameCell.textContent = familyLabels[name];
    const cancelCell = document.createElement("td");
    cancelCell.textContent = String(endpoint.handshakes_cancelled);
    const countCell = document.createElement("td");
    countCell.className = "requests";
    countCell.textContent = String(endpoint.requests);
    const detailCell = document.createElement("td");
    detailCell.className = "mono";
    if (endpoint.connections.length === 0) {
      detailCell.textContent = "无连接";
    } else {
      detailCell.textContent = endpoint.connections.map((c) => {
        let stage = c.stage;
        let suffix = "";
        if (c.stage === "cancelled") {
          suffix = `（${c.note || "客户端断开"}）`;
        } else if (c.stage === "accepted") {
          suffix = `（${c.note || "等待握手延迟，握手未开始"}）`;
        } else if (c.handshake_ok) {
          suffix = " 握手成功";
        } else if (c.stage === "handshake" && c.note) {
          suffix = `（${c.note}）`;
        }
        return `#${c.seq} ${stage}${suffix}` +
          `${c.requests ? ` 请求×${c.requests}` : ""}` +
          `${c.tls_ms !== null ? ` ${c.tls_ms}ms` : ""}`;
      }).join("；");
    }
    tr.append(nameCell, cancelCell, countCell, detailCell);
    body.append(tr);
  }
}

function renderAll(state) {
  renderEndpoints(state);
  renderRequests(state);
}

async function postJson(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  const data = await response.json();
  if (!response.ok || data.ok === false) {
    throw new Error(data.error || `HTTP ${response.status}`);
  }
  return data;
}

const runButton = $("#run");
const resetButton = $("#reset");
const statusLine = $("#status");

runButton.addEventListener("click", async () => {
  const payload = readForm();
  runButton.disabled = true;
  resetButton.disabled = true;
  statusLine.textContent = "本轮进行中…";
  try {
    const data = await postJson("/run", payload);
    renderAll(data);
    renderAttempts(data.result);
    statusLine.textContent = `本轮完成，用时 ${data.result.duration_ms} ms`;
  } catch (error) {
    statusLine.textContent = `本轮失败：${error.message}`;
  } finally {
    runButton.disabled = false;
    resetButton.disabled = false;
  }
});

resetButton.addEventListener("click", async () => {
  runButton.disabled = true;
  try {
    const data = await postJson("/reset");
    renderAll(data);
    renderAttempts(null);
    statusLine.textContent = "计数已清零";
  } catch (error) {
    statusLine.textContent = `清零失败：${error.message}`;
  } finally {
    runButton.disabled = false;
  }
});

for (const input of $$("#round-form input")) {
  input.addEventListener("input", () => {
    const fieldset = input.closest("fieldset");
    if (fieldset) fieldset.dataset.touched = "1";
  });
}

renderAll(window.REHEARSAL.initialState);
renderAttempts(window.REHEARSAL.initialResult);
