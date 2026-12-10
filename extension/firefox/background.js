/* Download Guard — Chrome/Edge/Firefox background service worker.
 * Thin capture layer: it reports download metadata to the signed native
 * messaging host, never reads or deletes local files on its own.
 */
const isFirefox = (typeof browser !== "undefined") && !!(browser.runtime && browser.runtime.getBrowserInfo);
const api = isFirefox ? browser : chrome;
const HOST_NAME = "com.downloadguard.host";
const BROWSER = (function () {
  const ua = navigator.userAgent || "";
  if (ua.indexOf("Edg/") >= 0) return "edge";
  if (ua.indexOf("Firefox/") >= 0) return "firefox";
  return "chrome";
})();

let port = null;
let sequence = 0;
let reconnectTimer = null;
let completedSent = new Set();

function newId() {
  if (typeof crypto !== "undefined" && crypto.randomUUID) return crypto.randomUUID().replace(/-/g, "");
  return String(Date.now()) + Math.random().toString(16).slice(2);
}

function callApi(fn, args) {
  if (isFirefox) {
    try { return Promise.resolve(fn.apply(api, args)); }
    catch (e) { return Promise.reject(e); }
  }
  return new Promise((resolve, reject) => {
    try {
      fn.apply(api, args.concat(function (result) {
        const err = chrome.runtime.lastError;
        if (err) reject(new Error(err.message));
        else resolve(result);
      }));
    } catch (e) { reject(e); }
  });
}

function storageGet(key) {
  if (isFirefox) return api.storage.local.get(key);
  return callApi(api.storage.local.get.bind(api.storage.local), [key]);
}

function storageSet(value) {
  if (isFirefox) return api.storage.local.set(value);
  return callApi(api.storage.local.set.bind(api.storage.local), [value]);
}

function setBadge(text, color) {
  try {
    if (api.action) {
      api.action.setBadgeText({ text: text || "" });
      if (color) api.action.setBadgeBackgroundColor({ color: color });
    }
  } catch (e) { }
}

function ensurePort() {
  if (port) return port;
  try {
    port = api.runtime.connectNative(HOST_NAME);
    port.onMessage.addListener(onNativeMessage);
    port.onDisconnect.addListener(function () {
      port = null;
      setBadge("!", "#B42318");
      storageSet({ connected: false });
      scheduleReconnect();
    });
    sendRaw("hello", {}, {});
    storageSet({ connected: true });
    setBadge("", "#0F766E");
    return port;
  } catch (e) {
    port = null;
    setBadge("!", "#B42318");
    storageSet({ connected: false });
    scheduleReconnect();
    return null;
  }
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(function () {
    reconnectTimer = null;
    ensurePort();
  }, 2500);
}

function sendRaw(type, source, payload) {
  const p = ensurePort();
  if (!p) return false;
  sequence += 1;
  const envelope = {
    v: 1,
    id: newId(),
    type: type,
    ts: new Date().toISOString(),
    seq: sequence,
    source: Object.assign({
      browser: BROWSER,
      profile: "default"
    }, source || {}),
    payload: payload || {}
  };
  try {
    p.postMessage(envelope);
    return true;
  } catch (e) {
    port = null;
    setBadge("!", "#B42318");
    scheduleReconnect();
    return false;
  }
}

function onNativeMessage(message) {
  if (!message || !message.type) return;
  if (message.type === "hello.ack") {
    storageSet({ connected: true });
    setBadge("", "#0F766E");
    return;
  }
  if (message.type === "verdict.push") {
    const payload = message.payload || {};
    storageSet({ lastVerdict: payload });
    if (payload.level === "high" || payload.level === "known_pup") {
      setBadge("!", "#B42318");
    }
    return;
  }
  if (message.type === "download.ack") {
    const payload = message.payload || {};
    storageSet({
      lastRecordId: payload.recordId || "",
      lastFileName: payload.fileName || ""
    });
    return;
  }
  if (message.type === "cancel.request") {
    const payload = message.payload || {};
    cancelDownload(payload).then(function (ok) {
      sendRaw("cancel.ack", { recordId: payload.recordId || "" }, {
        recordId: payload.recordId || "",
        success: !!ok
      });
    });
  }
}

async function cancelDownload(payload) {
  const id = Number(payload.downloadId);
  if (!id) return false;
  try {
    await callApi(api.downloads.cancel.bind(api.downloads), [id]);
    return true;
  } catch (e) {
    return false;
  }
}

function normalize(item) {
  return {
    downloadId: item.id,
    url: item.url || "",
    finalUrl: item.finalUrl || item.url || "",
    referrer: item.referrer || "",
    filename: item.filename || "",
    mime: item.mime || "",
    totalBytes: typeof item.totalBytes === "number" ? item.totalBytes : 0,
    bytesReceived: typeof item.bytesReceived === "number" ? item.bytesReceived : 0,
    state: item.state || "",
    danger: item.danger || "",
    incognito: !!item.incognito,
    startTime: item.startTime || ""
  };
}

async function reportCreated(item) {
  if (!item || item.incognito) return;
  ensurePort();
  const payload = normalize(item);
  sendRaw("download.created", { downloadId: item.id }, payload);
  setBadge("…", "#0F766E");
}

async function reportChanged(delta) {
  let items;
  try { items = await callApi(api.downloads.search.bind(api.downloads), [{ id: delta.id }]); }
  catch (e) { return; }
  if (!items || !items.length || items[0].incognito) return;
  const item = items[0];
  sendRaw("download.changed", { downloadId: item.id }, normalize(item));
  if (item.state === "complete" && !completedSent.has(item.id)) {
    completedSent.add(item.id);
    sendRaw("download.completed", { downloadId: item.id }, normalize(item));
  }
}

async function reconcile() {
  ensurePort();
  try {
    const items = await callApi(api.downloads.search.bind(api.downloads), [{ state: "in_progress" }]);
    if (!items) return;
    for (const item of items) {
      if (item.incognito) continue;
      sendRaw("download.created", { downloadId: item.id }, normalize(item));
    }
  } catch (e) { }
}

api.downloads.onCreated.addListener(function (item) {
  reportCreated(item);
});

api.downloads.onChanged.addListener(function (delta) {
  reportChanged(delta);
});

api.downloads.onErased.addListener(function (id) {
  sendRaw("download.erased", { downloadId: id }, { downloadId: id });
  completedSent.delete(id);
});

api.runtime.onStartup.addListener(function () {
  setTimeout(reconcile, 1200);
});
api.runtime.onInstalled.addListener(function () {
  try { api.alarms.create("dg-reconcile", { periodInMinutes: 1 }); } catch (e) { }
  setTimeout(reconcile, 500);
});
api.alarms.onAlarm.addListener(function (alarm) {
  if (alarm.name === "dg-reconcile") reconcile();
});

api.runtime.onMessage.addListener(function (message, sender, sendResponse) {
  if (!message || !message.type) return;
  if (message.type === "popup.openDetails") {
    const source = { recordId: message.recordId || "" };
    const ok = sendRaw("open.details", source, { recordId: message.recordId || "" });
    sendResponse({ ok: ok });
    return true;
  }
  if (message.type === "popup.status") {
    const statePromise = Promise.all([
      storageGet(["connected", "lastVerdict", "lastRecordId", "lastFileName"]),
      callApi(api.downloads.search.bind(api.downloads), [{ state: "in_progress" }]).catch(function () { return []; })
    ]).then(function (values) {
      const state = values[0] || {};
      return {
        connected: !!state.connected,
        lastVerdict: state.lastVerdict || null,
        lastRecordId: state.lastRecordId || "",
        lastFileName: state.lastFileName || "",
        activeDownloads: (values[1] || []).length
      };
    }).catch(function () {
      return { connected: false, lastVerdict: null, activeDownloads: 0 };
    });
    if (isFirefox) {
      return statePromise;
    }
    statePromise.then(sendResponse);
    return true;
  }
  if (message.type === "popup.reconnect") {
    if (port) { try { port.disconnect(); } catch (e) { } port = null; }
    sendResponse({ ok: !!ensurePort() });
    return true;
  }
});

setTimeout(reconcile, 800);
