// Eclipse TV app: link → pair → 4/9 grid (sub streams) → fullscreen (main) with D-pad navigation.
import { RevokedError, cloud, init, link, login, syncClock } from "./api.js";
import { KEY, move, registerKeys } from "./nav.js";
import { VerificationError } from "./protocol.js";
import { Control, openSession, pair } from "./session.js";
import { getSetting, listPins, setSetting } from "./store.js";

const $ = (sel, root) => (root || document).querySelector(sel);
const app = $("#app");
let screen = "loading";
let layout = 4;
let page = 0;
let cameras = []; // {gateway, id, name, online}
let tiles = [];
const controls = new Map();

function h(tag, attrs, children) {
  const el = document.createElement(tag);
  for (const k of Object.keys(attrs || {})) {
    if (k === "text") el.textContent = attrs[k];
    else if (k.indexOf("on") === 0) el.addEventListener(k.slice(2), attrs[k]);
    else el.setAttribute(k, attrs[k]);
  }
  for (const c of children || []) el.appendChild(c);
  return el;
}

// Element.replaceChildren needs Chromium 86; Tizen 6.0 ships Chromium 76.
function setChildren(parent, ...kids) {
  while (parent.firstChild) parent.removeChild(parent.firstChild);
  for (const k of kids) parent.appendChild(k);
}

function showError(e) {
  if (e instanceof RevokedError) return renderRevoked();
  const box = $("#status");
  if (box) box.textContent = e && e.message ? e.message : String(e);
}

// ---------- link (one-time code from the web app) ----------
function keypad(target, chars) {
  const pad = h("div", { class: "keypad" });
  for (const ch of chars) {
    pad.appendChild(h("button", { class: "key focusable", text: ch, onclick: () => { target.value += ch; } }));
  }
  pad.appendChild(h("button", { class: "key focusable", text: "⌫", onclick: () => { target.value = target.value.slice(0, -1); } }));
  return pad;
}

async function renderLink() {
  screen = "link";
  stopTiles();
  const cloudIn = h("input", { class: "focusable", id: "cloud", placeholder: "https://cloud.example", value: (await getSetting("cloud")) || "https://" });
  const codeIn = h("input", { class: "focusable code", id: "code", placeholder: "one-time link code (64 hex)", autocomplete: "off" });
  const nameIn = h("input", { class: "focusable", id: "name", value: "Living room TV" });
  setChildren(app, 
    h("div", { class: "panel" }, [
      h("h1", { text: "Link this TV" }),
      h("p", { text: "In the Eclipse web app open Devices → Link a device, then enter the code. A non-extractable key is created on this TV." }),
      cloudIn,
      codeIn,
      keypad(codeIn, "0123456789abcdef"),
      nameIn,
      h("button", {
        class: "focusable primary",
        text: "Link",
        onclick: async () => {
          $("#status").textContent = "Linking…";
          try {
            await link(cloudIn.value.trim(), codeIn.value.trim(), nameIn.value.trim() || "TV");
            await afterLogin();
          } catch (e) {
            showError(e);
          }
        },
      }),
      h("div", { id: "status", class: "status" }),
    ])
  );
  codeIn.focus();
}

// ---------- pair (EC1 code from the gateway console) ----------
function renderPair() {
  screen = "pair";
  stopTiles();
  const codeIn = h("input", { class: "focusable code", placeholder: "EC1.gw_….…", autocomplete: "off" });
  setChildren(app, 
    h("div", { class: "panel" }, [
      h("h1", { text: "Pair with a gateway" }),
      h("p", { text: "Enter the pairing code shown by `gateway pair --role viewer` on the gateway. It contains the gateway key fingerprint, so the cloud cannot impersonate the gateway." }),
      codeIn,
      keypad(codeIn, "abcdefghijklmnopqrstuvwxyz234567._"),
      h("button", {
        class: "focusable primary",
        text: "Pair",
        onclick: async () => {
          $("#status").textContent = "Pairing…";
          try {
            await pair(codeIn.value, "TV");
            await loadCameras();
            renderGrid();
          } catch (e) {
            showError(e);
          }
        },
      }),
      h("button", { class: "focusable", text: "Back to cameras", onclick: () => renderGrid() }),
      h("div", { id: "status", class: "status" }),
    ])
  );
  codeIn.focus();
}

function renderRevoked() {
  screen = "revoked";
  stopTiles();
  setChildren(app, 
    h("div", { class: "panel" }, [
      h("h1", { text: "TV revoked" }),
      h("p", { text: "This TV was revoked or signed out. Its key, pinned gateways and session were erased." }),
      h("button", { class: "focusable primary", text: "Link again", onclick: () => renderLink() }),
    ])
  );
  $(".focusable", app).focus();
}

// ---------- cameras ----------
function control(gw) {
  let c = controls.get(gw);
  if (!c) {
    c = new Control(gw);
    controls.set(gw, c);
  }
  return c;
}

async function loadCameras() {
  const pins = await listPins();
  const online = new Set((await cloud.gateways()).filter((g) => g.online).map((g) => g.id));
  const out = [];
  for (const p of pins) {
    if (!online.has(p.gatewayId)) continue;
    try {
      const list = (await control(p.gatewayId).call("cameras.list")) || [];
      for (const c of list) out.push({ gateway: p.gatewayId, id: c.id, name: c.name || c.id, online: Boolean(c.health && c.health.online) });
    } catch (e) {
      if (e instanceof VerificationError || e instanceof RevokedError) throw e;
    }
  }
  cameras = out;
}

// ---------- live tiles ----------
class Tile {
  constructor(cam, stream, el) {
    this.cam = cam;
    this.stream = stream;
    this.el = el;
    this.video = $("video", el);
    this.badge = $(".badge", el);
    this.session = null;
    this.backoff = 1000;
    this.timer = null;
    this.stopped = false;
    this.connect();
  }
  status(t) {
    this.badge.textContent = this.cam.name + " · " + this.stream + " · " + t;
  }
  async connect() {
    if (this.stopped) return;
    this.status("connecting");
    try {
      const s = await openSession({ gateway: this.cam.gateway, mode: "live", camera: this.cam.id, stream: this.stream }, (ms) => {
        this.video.srcObject = ms;
        this.video.play().catch(() => undefined);
      });
      if (this.stopped) return s.close();
      this.session = s;
      s.pc.addEventListener("connectionstatechange", () => {
        const st = s.pc.connectionState;
        if (st === "connected") {
          this.backoff = 1000;
          this.status(s.e2eVerified ? "🔒 E2E verified" : st);
        } else if (st === "failed" || st === "disconnected" || st === "closed") {
          this.retry();
        } else this.status(st);
      });
    } catch (e) {
      if (e instanceof RevokedError) return renderRevoked();
      if (e instanceof VerificationError) return this.status("REJECTED: " + e.message); // never auto-retry
      this.status("error: " + e.message);
      this.retry();
    }
  }
  retry() {
    if (this.stopped || this.timer) return;
    const s = this.session;
    this.session = null;
    if (s) s.close();
    this.status("reconnecting in " + Math.round(this.backoff / 1000) + " s");
    this.timer = setTimeout(() => {
      this.timer = null;
      this.connect();
    }, this.backoff);
    this.backoff = Math.min(this.backoff * 2, 30000);
  }
  stop() {
    this.stopped = true;
    clearTimeout(this.timer);
    if (this.session) this.session.close();
    this.video.srcObject = null;
  }
}

function stopTiles() {
  for (const t of tiles) t.stop();
  tiles = [];
}

function tileEl(cam) {
  return h("div", { class: "tile focusable", tabindex: "0", "data-cam": cam.gateway + "/" + cam.id }, [
    h("video", { autoplay: "", muted: "", playsinline: "" }),
    h("div", { class: "badge" }),
  ]);
}

function renderGrid() {
  screen = "grid";
  stopTiles();
  const pages = Math.max(1, Math.ceil(cameras.length / layout));
  page = Math.min(page, pages - 1);
  const slice = cameras.slice(page * layout, page * layout + layout);
  const grid = h("div", { class: "grid g" + layout });
  const bar = h("div", { class: "bar" }, [
    h("button", { class: "focusable" + (layout === 4 ? " on" : ""), text: "4", onclick: () => { layout = 4; page = 0; renderGrid(); } }),
    h("button", { class: "focusable" + (layout === 9 ? " on" : ""), text: "9", onclick: () => { layout = 9; page = 0; renderGrid(); } }),
    h("button", { class: "focusable", text: "◀", onclick: () => { page = Math.max(0, page - 1); renderGrid(); } }),
    h("span", { text: " " + (page + 1) + " / " + pages + " " }),
    h("button", { class: "focusable", text: "▶", onclick: () => { page = Math.min(pages - 1, page + 1); renderGrid(); } }),
    h("button", { class: "focusable", text: "Pair gateway", onclick: () => renderPair() }),
    h("span", { id: "status", class: "status" }),
  ]);
  setChildren(app, bar, grid);
  for (const cam of slice) {
    const el = tileEl(cam);
    el.addEventListener("click", () => renderFullscreen(cam));
    grid.appendChild(el);
    // Grids always use the SUB stream (640x360): TVs have few hardware decoders.
    tiles.push(new Tile(cam, "sub", el));
  }
  if (!cameras.length) $("#status").textContent = "No cameras. Pair a gateway first.";
  const first = $(".tile", app) || $(".focusable", app);
  if (first) first.focus();
}

function renderFullscreen(cam) {
  screen = "full";
  stopTiles();
  const el = tileEl(cam);
  el.classList.add("full");
  setChildren(app, el);
  tiles.push(new Tile(cam, "main", el));
  el.focus();
}

// ---------- keys ----------
document.addEventListener("keydown", (ev) => {
  const k = ev.keyCode;
  if (k === KEY.LEFT || k === KEY.RIGHT || k === KEY.UP || k === KEY.DOWN) {
    const a = document.activeElement;
    if (a && a.tagName === "INPUT" && (k === KEY.LEFT || k === KEY.RIGHT)) return; // caret movement
    move(app, k);
    ev.preventDefault();
  } else if (k === KEY.ENTER) {
    const a = document.activeElement;
    if (a && a.classList.contains("tile") && screen === "grid") {
      const parts = a.getAttribute("data-cam").split("/");
      const cam = cameras.find((c) => c.gateway === parts[0] && c.id === parts[1]);
      if (cam) renderFullscreen(cam);
      ev.preventDefault();
    }
  } else if (k === KEY.BACK || k === KEY.ESC) {
    ev.preventDefault();
    if (screen === "full" || screen === "pair") renderGrid();
    else if (screen === "grid" || screen === "link" || screen === "revoked") {
      stopTiles();
      try {
        tizen.application.getCurrentApplication().exit();
      } catch (e) {
        /* desktop browser */
      }
    }
  } else if (k >= 48 && k <= 57) {
    const a = document.activeElement;
    if (a && a.tagName === "INPUT") return; // IME handles it
    const code = $("input.code", app);
    if (code) code.value += String(k - 48);
  }
});

document.addEventListener("visibilitychange", () => {
  // Release camera streams when the TV app goes to the background; resume on return.
  if (document.hidden) stopTiles();
  else if (screen === "grid") renderGrid();
});

// ---------- start ----------
async function afterLogin() {
  await loadCameras();
  const pins = await listPins();
  if (!pins.length) renderPair();
  else renderGrid();
}

async function start() {
  registerKeys();
  try {
    if (!(await init())) return renderLink();
    await syncClock();
    await login();
    await afterLogin();
    setInterval(() => {
      if (screen === "grid") loadCameras().catch(showError);
    }, 60000);
  } catch (e) {
    if (e instanceof RevokedError) return renderRevoked();
    renderLink();
    showError(e);
  }
}

setSetting("app_version", "0.1.0").catch(() => undefined);
start();
