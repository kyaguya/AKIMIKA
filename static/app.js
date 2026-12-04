(() => {
"use strict";

const $ = id => document.getElementById(id);
const formatRp = n => "Rp " + Number(n || 0).toLocaleString("id-ID");

const API = {
  me: "/api/v1/me",
  login: "/api/v1/login",
  setup: "/api/v1/setup",
  logout: "/api/v1/logout",
  interact: "/api/v1/voice/interact",
  speak: "/api/v1/voice/speak",
  tasks: "/api/v1/tasks",
  finance: "/api/v1/finance",
  memory: "/api/v1/memory",
  approvals: "/api/v1/approvals",
  waSendCard: "/api/v1/discord/send-card"
};

const S = {
  csrf: "",
  auth: false,
  user: "Guest",
  setup: false,
  voiceOn: true,
  conversationId: null,
  busy: false,
  audioCtx: null,
  lipTimer: null,
  recognition: null,
  listening: false,
  lastCard: null
};

async function request(url, opts = {}) {
  const headers = new Headers(opts.headers || {});
  if (opts.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (opts.csrf && S.csrf) {
    headers.set("X-CSRF-Token", S.csrf);
  }
  const res = await fetch(url, { ...opts, headers, credentials: "same-origin" });
  const type = res.headers.get("content-type") || "";
  const data = type.includes("application/json") ? await res.json().catch(() => null) : await res.text().catch(() => null);
  if (!res.ok) {
    const err = new Error((data && data.detail) || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

function toast(msg, kind = "info") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  $("toasts").append(el);
  setTimeout(() => el.remove(), 3400);
}

// ============================================================
// AVATAR POSE, LIP-SYNC & VOICE ENGINE
// ============================================================

function setAvatarPose(pose, stateLabel) {
  const rig = $("avatarRig");
  if (rig) rig.dataset.pose = pose || "idle";
  if (stateLabel && $("mikaStateText")) $("mikaStateText").textContent = stateLabel;
}

function setMouthOpen(amount) {
  const mouth = $("mikaMouth");
  if (!mouth) return;
  const ry = 2.2 + Math.min(1, Math.max(0, amount)) * 9.5;
  const rx = 7 + Math.min(1, Math.max(0, amount)) * 3;
  mouth.setAttribute("ry", ry.toFixed(1));
  mouth.setAttribute("rx", rx.toFixed(1));
}

function stopLipSync() {
  if (S.lipTimer) {
    cancelAnimationFrame(S.lipTimer);
    S.lipTimer = null;
  }
  setMouthOpen(0);
}

async function speakText(text) {
  if ($("speechCaption")) $("speechCaption").textContent = text;
  if (!S.voiceOn || !text) return;

  stopLipSync();
  setAvatarPose($("avatarRig")?.dataset.pose || "talk", "Speaking...");

  try {
    const res = await fetch(API.speak, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": S.csrf
      },
      credentials: "same-origin",
      body: JSON.stringify({ text, lang: $("langSelect")?.value || "auto" })
    });
    if (!res.ok) throw new Error("Server TTS unavailable");

    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const audio = new Audio(url);

    // Web Audio API analyser untuk lip-sync nyata
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (AudioCtx) {
      if (!S.audioCtx) S.audioCtx = new AudioCtx();
      if (S.audioCtx.state === "suspended") await S.audioCtx.resume();
      const src = S.audioCtx.createMediaElementSource(audio);
      const analyser = S.audioCtx.createAnalyser();
      analyser.fftSize = 256;
      src.connect(analyser);
      analyser.connect(S.audioCtx.destination);
      const dataArr = new Uint8Array(analyser.frequencyBinCount);

      const tick = () => {
        analyser.getByteFrequencyData(dataArr);
        let sum = 0;
        for (let i = 0; i < 24; i++) sum += dataArr[i];
        const avg = sum / (24 * 160);
        setMouthOpen(avg);
        S.lipTimer = requestAnimationFrame(tick);
      };
      S.lipTimer = requestAnimationFrame(tick);
    }

    audio.onended = () => {
      stopLipSync();
      URL.revokeObjectURL(url);
      setAvatarPose($("holoCard").hidden ? "idle" : "present_hand", "Standby · Private");
    };
    await audio.play();
  } catch {
    // Fallback Web Speech API browser jika offline
    if ("speechSynthesis" in window) {
      window.speechSynthesis.cancel();
      const utter = new SpeechSynthesisUtterance(text);
      const ttsMap = { id: "id-ID", en: "en-US", ja: "ja-JP", ko: "ko-KR", zh: "zh-CN" }; const sel = $("langSelect")?.value; utter.lang = ttsMap[sel] || "id-ID";
      let phase = 0;
      const sim = () => {
        phase += 0.28;
        setMouthOpen(Math.abs(Math.sin(phase)) * 0.8);
        S.lipTimer = requestAnimationFrame(sim);
      };
      S.lipTimer = requestAnimationFrame(sim);
      utter.onend = () => {
        stopLipSync();
        setAvatarPose($("holoCard").hidden ? "idle" : "present_hand", "Standby · Private");
      };
      window.speechSynthesis.speak(utter);
    }
  }
}

// ============================================================
// FLOATING HOLOGRAPHIC CARD (PRESENTASI DARI TANGAN MIKA)
// ============================================================

function showHoloCard(card) {
  if (!card) {
    $("holoCard").hidden = true;
    setAvatarPose("idle", "Standby · Private");
    return;
  }
  S.lastCard = card;
  $("holoSubtitle").textContent = card.subtitle || "MIKA REPORT";
  $("holoTitle").textContent = card.title || "Ringkasan";

  const metricsBox = $("holoMetrics");
  metricsBox.replaceChildren();
  (card.metrics || []).forEach(m => {
    const div = document.createElement("div");
    div.className = "holo-metric";
    const sm = document.createElement("small");
    sm.textContent = m.label;
    const b = document.createElement("b");
    b.className = m.tone || "";
    b.textContent = m.value;
    div.append(sm, b);
    metricsBox.append(div);
  });

  const list = $("holoItems");
  list.replaceChildren();
  (card.items || []).forEach(line => {
    const li = document.createElement("li");
    li.textContent = line;
    list.append(li);
  });

  $("holoCard").hidden = false;
  setAvatarPose("present_hand", "Presenting...");
}

// ============================================================
// INTERAKSI UTAMA (SUARA / TEKS)
// ============================================================

function appendChatLog(role, text) {
  const log = $("chatLog");
  if (!log) return;
  const div = document.createElement("div");
  div.className = `chat-msg ${role}`;
  div.textContent = text;
  log.append(div);
  log.scrollTop = log.scrollHeight;
}

async function sendToMika(rawText) {
  const message = (rawText || "").trim();
  if (!message || S.busy) return;
  if (!S.auth || !S.csrf) return toast("Sign in terlebih dahulu.", "error");

  appendChatLog("user", message);
  $("quickInput").value = "";
  S.busy = true;
  setAvatarPose("talk", "Thinking...");

  try {
    const res = await request(API.interact, {
      method: "POST",
      csrf: true,
      body: JSON.stringify({
        message,
        conversation_id: S.conversationId,
        provider: $("provider").value,
        collect_training: $("collectTraining").checked
      })
    });

    if (res.conversation_id) S.conversationId = res.conversation_id;
    const reply = res.reply || res.spoken_text || "";
    appendChatLog("assistant", reply);

    if (res.card) {
      showHoloCard(res.card);
    } else {
      $("holoCard").hidden = true;
      setAvatarPose(res.gesture || "talk", "Standby · Private");
    }

    await speakText(res.spoken_text || reply);
  } catch (e) {
    setAvatarPose("idle", "Standby · Private");
    toast(e.message, "error");
  } finally {
    S.busy = false;
  }
}

// ============================================================
// MICROPHONE SPEECH-TO-TEXT (STT)
// ============================================================

function toggleMic() {
  const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SpeechRec) {
    return toast("Browser ini belum mendukung Speech-to-Text. Gunakan kolom ketik di samping.", "error");
  }
  if (S.listening && S.recognition) {
    S.recognition.stop();
    return;
  }
  const rec = new SpeechRec();
  const sttMap = { id: "id-ID", en: "en-US", ja: "ja-JP", ko: "ko-KR", zh: "zh-CN" }; const sel = $("langSelect")?.value; rec.lang = sttMap[sel] || "id-ID";
  rec.interimResults = false;
  rec.maxAlternatives = 1;

  rec.onstart = () => {
    S.listening = true;
    $("micBtn").classList.add("listening");
    setAvatarPose("idle", "Listening...");
  };
  rec.onresult = ev => {
    const transcript = ev.results[0][0].transcript;
    if (transcript) sendToMika(transcript);
  };
  rec.onerror = () => toast("Suara kurang jelas, coba ulangi.", "error");
  rec.onend = () => {
    S.listening = false;
    $("micBtn").classList.remove("listening");
    if (!S.busy) setAvatarPose($("holoCard").hidden ? "idle" : "present_hand", "Standby · Private");
  };

  S.recognition = rec;
  rec.start();
}

// ============================================================
// WORKSPACE DATA (FINANCE, TASKS, MEMORY, APPROVALS)
// ============================================================

async function loadWorkspaceData() {
  if (!S.auth) return;
  try {
    const [fin, tasks, mem, app] = await Promise.all([
      request(API.finance),
      request(API.tasks),
      request(API.memory),
      request(API.approvals)
    ]);

    $("finBalance").textContent = formatRp(fin.balance);
    $("finIncome").textContent = formatRp(fin.total_income);
    $("finExpense").textContent = formatRp(fin.total_expense);

    const finList = $("financeList");
    finList.replaceChildren();
    (fin.transactions || []).forEach(tx => {
      const card = document.createElement("div");
      card.className = "item-card";
      const isInc = tx.transaction_type === "income";
      card.innerHTML = `<div><b style="color:${isInc ? "#34d399" : "#fda4af"}">${isInc ? "+" : "-"} ${formatRp(tx.amount)}</b><small>${tx.category}${tx.note ? " · " + tx.note : ""}</small></div>`;
      const del = document.createElement("button");
      del.className = "icon-btn";
      del.textContent = "✕";
      del.onclick = async () => {
        await request(`${API.finance}/${tx.id}`, { method: "DELETE", csrf: true });
        loadWorkspaceData();
      };
      card.append(del);
      finList.append(card);
    });

    const taskList = $("taskList");
    taskList.replaceChildren();
    (tasks.items || []).forEach(t => {
      const card = document.createElement("div");
      card.className = "item-card";
      card.innerHTML = `<div><b style="${t.status === "done" ? "text-decoration:line-through;opacity:.6" : ""}">${t.title}</b><small>${t.priority.toUpperCase()}${t.course ? " · " + t.course : ""}${t.due_at ? " · " + t.due_at : ""}</small></div>`;
      const actions = document.createElement("div");
      const doneBtn = document.createElement("button");
      doneBtn.className = "icon-btn";
      doneBtn.textContent = t.status === "done" ? "↺" : "✓";
      doneBtn.onclick = async () => {
        await request(`${API.tasks}/${t.id}`, {
          method: "PATCH",
          csrf: true,
          body: JSON.stringify({ status: t.status === "done" ? "pending" : "done" })
        });
        loadWorkspaceData();
      };
      const delBtn = document.createElement("button");
      delBtn.className = "icon-btn";
      delBtn.textContent = "✕";
      delBtn.onclick = async () => {
        await request(`${API.tasks}/${t.id}`, { method: "DELETE", csrf: true });
        loadWorkspaceData();
      };
      actions.append(doneBtn, delBtn);
      card.append(actions);
      taskList.append(card);
    });

    const memList = $("memoryList");
    memList.replaceChildren();
    (mem.items || []).forEach(m => {
      const card = document.createElement("div");
      card.className = "item-card";
      card.innerHTML = `<div><b>${m.content}</b><small>${m.scope}</small></div>`;
      const del = document.createElement("button");
      del.className = "icon-btn";
      del.textContent = "✕";
      del.onclick = async () => {
        await request(`${API.memory}/${m.id}`, { method: "DELETE", csrf: true });
        loadWorkspaceData();
      };
      card.append(del);
      memList.append(card);
    });

    const appList = $("approvalList");
    appList.replaceChildren();
    const pendingApps = Array.isArray(app.items) ? app.items : [];
    if (!pendingApps.length) {
      appList.innerHTML = `<p class="muted-note">Tidak ada tiket approval pending.</p>`;
    }
  } catch {}
}

// ============================================================
// AUTHENTICATION
// ============================================================

function authScreen(show, setup = false) {
  S.setup = setup;
  $("auth").hidden = !show;
  $("authTitle").innerHTML = setup ? 'Create your space<span>.</span>' : 'Welcome back<span>.</span>';
  $("authDescription").textContent = setup ? "Create the local account for your Mika companion." : "Sign in to wake Mika up.";
  $("authSubmit").textContent = setup ? "Create account →" : "Sign in →";
  $("showSetup").hidden = setup;
  $("authMessage").textContent = "";
}

async function checkSession() {
  try {
    const d = await request(API.me);
    S.auth = true;
    S.user = d.username || (d.user && d.user.username) || "User";
    if (d.csrf_token) S.csrf = d.csrf_token;
    $("profileName").textContent = S.user;
    if (!S.csrf) {
      authScreen(true, false);
      $("authMessage").textContent = "Sign in ulang untuk mengaktifkan sesi suara & aksi.";
      return;
    }
    authScreen(false);
    await loadWorkspaceData();
  } catch {
    authScreen(true, false);
  }
}

async function authenticate(ev) {
  ev.preventDefault();
  $("authSubmit").disabled = true;
  try {
    const d = await request(S.setup ? API.setup : API.login, {
      method: "POST",
      body: JSON.stringify({
        username: $("username").value.trim(),
        password: $("password").value
      })
    });
    S.csrf = d.csrf_token || "";
    S.auth = true;
    S.user = $("username").value.trim();
    $("profileName").textContent = S.user;
    authScreen(false);
    await loadWorkspaceData();
    speakText(`Halo ${S.user}, aku Mika. Ada yang bisa kubantu hari ini?`);
  } catch (e) {
    $("authMessage").textContent = e.message;
  } finally {
    $("authSubmit").disabled = false;
  }
}

// ============================================================
// BINDINGS
// ============================================================

document.addEventListener("DOMContentLoaded", () => {
  $("authForm").onsubmit = authenticate;
  $("showSetup").onclick = () => authScreen(true, true);

  $("logoutBtn").onclick = async () => {
    await request(API.logout, { method: "POST", csrf: true }).catch(() => {});
    S.auth = false;
    S.csrf = "";
    $("workspaceDrawer").hidden = true;
    authScreen(true, false);
  };

  $("quickSendBtn").onclick = () => sendToMika($("quickInput").value);
  $("quickInput").onkeydown = e => {
    if (e.key === "Enter") {
      e.preventDefault();
      sendToMika($("quickInput").value);
    }
  };
  $("micBtn").onclick = toggleMic;

  $("voiceToggleBtn").onclick = () => {
    S.voiceOn = !S.voiceOn;
    $("voiceToggleBtn").textContent = S.voiceOn ? "🔊 Voice ON" : "🔇 Voice OFF";
  };

  $("modelUpload").onchange = e => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const url = URL.createObjectURL(file);
    $("customAvatarImg").src = url;
    $("customAvatarImg").hidden = false;
    $("defaultAvatarSvg").hidden = true;
    toast("Model karakter Mika diperbarui.", "info");
  };

  $("closeHoloCard").onclick = () => showHoloCard(null);
  $("sendHoloToWa").onclick = () => {
    if (!S.lastCard) return; request(API.waSendCard, { method: "POST", csrf: true, body: JSON.stringify({ card: S.lastCard }) }).then(() => toast("Laporan terkirim ke Discord!", "info")).catch(e => toast(e.message, "error"));
  };

  $("toggleChatDrawer").onclick = () => {
    $("chatDrawer").hidden = !$("chatDrawer").hidden;
    if (!$("chatDrawer").hidden) $("workspaceDrawer").hidden = true;
  };
  $("closeChatDrawer").onclick = () => { $("chatDrawer").hidden = true; };
  $("newConvBtn").onclick = () => {
    S.conversationId = null;
    $("chatLog").replaceChildren();
    toast("Obrolan baru dimulai.", "info");
  };

  $("toggleWorkspaceDrawer").onclick = () => {
    $("workspaceDrawer").hidden = !$("workspaceDrawer").hidden;
    if (!$("workspaceDrawer").hidden) {
      $("chatDrawer").hidden = true;
      loadWorkspaceData();
    }
  };
  $("closeWorkspaceDrawer").onclick = () => { $("workspaceDrawer").hidden = true; };

  document.querySelectorAll(".tab").forEach(btn => {
    btn.onclick = () => {
      document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
      document.querySelectorAll(".tab-pane").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      $("pane" + btn.dataset.tab[0].toUpperCase() + btn.dataset.tab.slice(1)).classList.add("active");
    };
  });

  $("addFinBtn").onclick = async () => {
    const amount = parseInt($("finAmount").value, 10);
    if (!amount || amount <= 0) return toast("Masukkan nominal rupiah.", "error");
    await request(API.finance, {
      method: "POST",
      csrf: true,
      body: JSON.stringify({
        transaction_type: $("finType").value,
        amount,
        category: $("finCategory").value.trim() || "Umum",
        note: $("finNote").value.trim() || null
      })
    });
    $("finAmount").value = "";
    $("finNote").value = "";
    loadWorkspaceData();
    toast("Transaksi dicatat.", "info");
  };

  $("addTaskBtn").onclick = async () => {
    const title = $("taskTitle").value.trim();
    if (!title) return toast("Judul tugas wajib diisi.", "error");
    await request(API.tasks, {
      method: "POST",
      csrf: true,
      body: JSON.stringify({
        title,
        course: $("taskCourse").value.trim() || null,
        priority: $("taskPriority").value,
        due_at: $("taskDue").value || null
      })
    });
    $("taskTitle").value = "";
    loadWorkspaceData();
    toast("Tugas ditambahkan.", "info");
  };

  $("saveMemoryBtn").onclick = async () => {
    const content = $("memoryContent").value.trim();
    if (!content) return toast("Isi memori tidak boleh kosong.", "error");
    await request(API.memory, {
      method: "POST",
      csrf: true,
      body: JSON.stringify({ content, scope: $("memoryScope").value })
    });
    $("memoryContent").value = "";
    loadWorkspaceData();
    toast("Memori disimpan.", "info");
  };

  // Blink mata alami setiap beberapa detik
  setInterval(() => {
    const eyes = $("mikaEyes");
    if (!eyes) return;
    eyes.style.transform = "scaleY(0.1)";
    eyes.style.transformOrigin = "180px 158px";
    setTimeout(() => { eyes.style.transform = "scaleY(1)"; }, 130);
  }, 4200);

  checkSession();
});
})();



