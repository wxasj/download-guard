const isFirefox = (typeof browser !== "undefined") && !!(browser.runtime && browser.runtime.getBrowserInfo);
const api = isFirefox ? browser : chrome;

function send(message) {
  return new Promise((resolve) => {
    try {
      if (isFirefox) {
        api.runtime.sendMessage(message).then(resolve).catch(() => resolve(null));
      } else {
        api.runtime.sendMessage(message, (response) => resolve(response || null));
      }
    } catch (e) { resolve(null); }
  });
}

function levelText(level) {
  return { safe: "安全", suspicious: "可疑", high: "高风险", known_pup: "已知流氓软件", analyzing: "分析中", failed: "分析失败" }[level] || "分析中";
}

async function refresh() {
  const data = await send({ type: "popup.status" }) || {};
  const dot = document.getElementById("dot");
  const status = document.getElementById("status");
  if (data.connected) {
    dot.className = "ok";
    status.textContent = "本地防护已连接 · 正在监控 " + (data.activeDownloads || 0) + " 个下载";
  } else {
    dot.className = "bad";
    status.textContent = "本地防护未连接。请确认 Download Guard Agent 已安装并运行。";
  }

  const last = data.lastVerdict;
  if (last) {
    document.getElementById("last").classList.remove("hidden");
    document.getElementById("lastName").textContent = last.fileName || data.lastFileName || "最近下载";
    const level = document.getElementById("lastLevel");
    level.textContent = levelText(last.level);
    level.className = "level " + (last.level === "safe" ? "safe" : last.level === "suspicious" ? "suspicious" : "");
    const reasons = last.reasons || [];
    document.getElementById("lastReason").textContent = reasons[0] || "暂无判定依据";
  }
}

document.getElementById("details").addEventListener("click", async () => {
  await send({ type: "popup.openDetails" });
  window.close();
});

document.getElementById("reconnect").addEventListener("click", async () => {
  const result = await send({ type: "popup.reconnect" });
  setTimeout(refresh, 400);
  if (!result || !result.ok) {
    document.getElementById("status").textContent = "重连失败，请安装或重启本地组件。";
  }
});

refresh();
