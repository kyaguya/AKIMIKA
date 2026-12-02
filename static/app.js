let csrfToken = "";

function setLog(msg, data = null) {
  const box = document.getElementById("log");
  box.textContent = data ? `${msg}\n${JSON.stringify(data, null, 2)}` : msg;
}

async function doAuth(url) {
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password })
  });
  const data = await res.json();
  if (data.csrf_token) {
    csrfToken = data.csrf_token;
    setLog("Login berhasil! CSRF token aktif.", data);
    loadMemories();
  } else {
    setLog(`Respons ${url} (${res.status}):`, data);
  }
}

async function saveMemory() {
  const content = document.getElementById("memContent").value;
  const scope = document.getElementById("memScope").value;
  const res = await fetch("/api/v1/memory", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
    body: JSON.stringify({ content, scope })
  });
  const data = await res.json();
  setLog(`Simpan memori (${res.status}):`, data);
  if (res.ok) {
    document.getElementById("memContent").value = "";
    loadMemories();
  }
}

async function loadMemories() {
  const res = await fetch("/api/v1/memory");
  const data = await res.json();
  const list = document.getElementById("memList");
  list.innerHTML = "";
  (data.items || []).forEach(item => {
    const div = document.createElement("div");
    div.className = "item";
    div.textContent = `[${item.scope}] ${item.content}`;
    list.appendChild(div);
  });
}

async function requestApproval() {
  const action = document.getElementById("toolAction").value;
  const path = document.getElementById("toolPath").value;
  const content = document.getElementById("toolContent").value;
  const params = action === "write_file" ? { path, content } : { path };

  const res = await fetch("/api/v1/approvals", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
    body: JSON.stringify({ action, params })
  });
  const data = await res.json();
  setLog(`Tiket approval (${res.status}):`, data);

  if (res.ok) {
    const list = document.getElementById("approvalList");
    const div = document.createElement("div");
    div.className = "item";

    const label = document.createElement("span");
    label.textContent = `${action} -> ${path} (ID: ${data.approval_id.slice(0, 8)}...)`;

    const btn = document.createElement("button");
    btn.className = "exec";
    btn.textContent = "Approve & Execute";
    btn.addEventListener("click", () => executeApproval(data.approval_id, action, params, div));

    div.appendChild(label);
    div.appendChild(btn);
    list.prepend(div);
  }
}

async function executeApproval(id, action, params, rowEl) {
  const res = await fetch(`/api/v1/approvals/${id}/execute`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken },
    body: JSON.stringify({ action, params })
  });
  const data = await res.json();
  setLog(`Hasil eksekusi (${res.status}):`, data);
  if (res.ok) rowEl.remove();
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("btnSetup").addEventListener("click", () => doAuth("/api/v1/setup"));
  document.getElementById("btnLogin").addEventListener("click", () => doAuth("/api/v1/login"));
  document.getElementById("btnSaveMem").addEventListener("click", saveMemory);
  document.getElementById("btnRefreshMem").addEventListener("click", loadMemories);
  document.getElementById("btnReqApproval").addEventListener("click", requestApproval);
});