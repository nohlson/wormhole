import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { getCurrentWindow } from "@tauri-apps/api/window";

interface Peer { id: string; name: string }
interface Transfer {
  id: number; outgoing: boolean; peer_id: string; peer_name: string; name: string;
  done: number; total: number; state: "active" | "done" | "failed" | "cancelled"; message: string;
}
interface Layout { size: number; cx: number; cy: number; expanded: boolean }
interface HoleState { device_name: string; peers: Peer[]; transfers: Transfer[] }
type Target = { kind: "peer"; peer: Peer } | { kind: "hole" } | null;

const HOLE_R = 46; // event-horizon + disk radius in compact mode
const ORB_R = 30;
const ORBIT = 138;

const canvas = document.getElementById("c") as HTMLCanvasElement;
const ctx = canvas.getContext("2d")!;
const win = getCurrentWindow();

let layout: Layout = { size: 132, cx: 66, cy: 66, expanded: false };
let peers: Peer[] = [];
const transfers = new Map<number, Transfer>();
const flashes = new Map<string, { ok: boolean; until: number }>(); // per peer id, or "hole"
const errors = new Map<string, { msg: string; until: number }>(); // per peer id: why the last send failed
let dragging = false;
let pointer: { x: number; y: number } | null = null;
let hover: Target = null;
let mouseInside = false;
let collapseTimer: number | undefined;
let energy = 0; // 0 idle .. 1 excited (smoothed)
let pulse = 0; // implosion pulse on drop

// ---------- particles (accretion disk) ----------
interface P { r: number; a: number; w: number; len: number; hue: number; alpha: number }
const particles: P[] = Array.from({ length: 60 }, () => {
  const t = Math.random();
  const r = 0.5 + Math.pow(t, 1.6) * 0.62; // fraction of HOLE_R, denser near center
  return {
    r, a: Math.random() * Math.PI * 2,
    w: 0.5 + Math.random() * 0.6,
    len: 0.12 + Math.random() * 0.3,
    hue: 30 - (r - 0.5) * 380 + Math.random() * 30, // warm inside -> violet/blue outside
    alpha: 0.06 + Math.random() * 0.16,
  };
});

// ---------- layout helpers ----------
function orbPositions(): Map<string, { x: number; y: number }> {
  const m = new Map<string, { x: number; y: number }>();
  const n = peers.length;
  if (!layout.expanded || n === 0) return m;
  const mid = layout.size / 2;
  // fan out toward the roomier side of the window (hole may be clamped near a screen edge)
  const dx = mid - layout.cx, dy = mid - layout.cy;
  const base = Math.hypot(dx, dy) > 8 ? Math.atan2(dy, dx) : -Math.PI / 2;
  const step = Math.min((44 * Math.PI) / 180, (2 * Math.PI) / Math.max(n, 1));
  peers.forEach((p, i) => {
    const a = base + (i - (n - 1) / 2) * step;
    const ring = ORBIT + (n > 8 && i % 2 ? 46 : 0);
    m.set(p.id, { x: layout.cx + Math.cos(a) * ring, y: layout.cy + Math.sin(a) * ring });
  });
  return m;
}

function hitTest(x: number, y: number): Target {
  for (const [id, o] of orbPositions()) {
    if (Math.hypot(x - o.x, y - o.y) < ORB_R + 10) {
      const peer = peers.find((p) => p.id === id);
      if (peer) return { kind: "peer", peer };
    }
  }
  if (Math.hypot(x - layout.cx, y - layout.cy) < HOLE_R + 6) return { kind: "hole" };
  return null;
}

const activeOut = () => [...transfers.values()].some((t) => t.outgoing && t.state === "active");
const peerTransfer = (id: string) => [...transfers.values()].find((t) => t.outgoing && t.peer_id === id && t.state === "active");
const incoming = () => [...transfers.values()].filter((t) => !t.outgoing && t.state === "active");

// ---------- window expand / collapse ----------
async function expand() {
  clearTimeout(collapseTimer);
  if (!layout.expanded) layout = await invoke<Layout>("hole_expand", { expand: true });
}

function scheduleCollapse(delay = 700) {
  clearTimeout(collapseTimer);
  collapseTimer = window.setTimeout(async () => {
    const now = performance.now();
    if (dragging || activeOut() || [...errors.values()].some((e) => e.until > now)) return scheduleCollapse(delay);
    if (layout.expanded) layout = await invoke<Layout>("hole_expand", { expand: false });
  }, delay);
}

// ---------- drag & drop from the OS ----------
// macOS (wry) reports drag positions in points despite the "physical" type; Windows reports real pixels.
const IS_MAC = navigator.userAgent.includes("Mac");
const toLocal = (p: { x: number; y: number }) => {
  const k = IS_MAC ? 1 : devicePixelRatio;
  return { x: p.x / k, y: p.y / k };
};

getCurrentWebview().onDragDropEvent(async (e) => {
  const p = e.payload;
  if (p.type === "enter") {
    dragging = true;
    await expand();
    pointer = toLocal(p.position);
    hover = hitTest(pointer.x, pointer.y);
  } else if (p.type === "over") {
    pointer = toLocal(p.position);
    hover = hitTest(pointer.x, pointer.y);
  } else if (p.type === "drop") {
    dragging = false;
    const pos = toLocal(p.position);
    let t = hitTest(pos.x, pos.y);
    if (t?.kind === "hole" && peers.length === 1) t = { kind: "peer", peer: peers[0] };
    hover = null;
    pointer = null;
    if (t?.kind === "peer" && p.paths.length) {
      pulse = 1;
      try {
        await invoke("send_files", { peerId: t.peer.id, paths: p.paths });
      } catch (err) {
        showError(t.peer.id, String(err));
      }
      scheduleCollapse(2500); // stays open while transfer is active
    } else {
      scheduleCollapse(peers.length ? 300 : 1200);
    }
  } else {
    dragging = false;
    hover = null;
    pointer = null;
    scheduleCollapse(300);
  }
});

// ---------- mouse: move the hole, menu, cancel ----------
canvas.addEventListener("mousedown", (e) => {
  if (e.button !== 0) return;
  const t = hitTest(e.offsetX, e.offsetY);
  if (t?.kind === "peer") {
    const tr = peerTransfer(t.peer.id);
    if (tr) invoke("cancel_transfer", { id: tr.id });
    return;
  }
  if (t?.kind === "hole" && !layout.expanded) win.startDragging();
});
canvas.addEventListener("contextmenu", (e) => {
  e.preventDefault();
  invoke("show_menu");
});
canvas.addEventListener("mousemove", (e) => {
  mouseInside = true;
  if (!dragging) {
    pointer = { x: e.offsetX, y: e.offsetY };
    hover = hitTest(e.offsetX, e.offsetY);
  }
});
canvas.addEventListener("mouseleave", () => {
  mouseInside = false;
  if (!dragging) {
    hover = null;
    pointer = null;
  }
});

// ---------- backend events ----------
listen<Peer[]>("peers", (e) => (peers = e.payload));
listen<Transfer>("transfer", (e) => {
  const t = e.payload;
  if (t.state === "active") {
    transfers.set(t.id, t);
    return;
  }
  transfers.delete(t.id);
  const key = t.outgoing ? t.peer_id : "hole";
  if (t.state !== "cancelled") flashes.set(key, { ok: t.state === "done", until: performance.now() + 1400 });
  if (t.outgoing && t.state === "failed") return showError(t.peer_id, t.message);
  if (t.outgoing) scheduleCollapse(1500);
});

function shortReason(msg: string) {
  const m = msg.toLowerCase();
  if (m.includes("reach") || m.includes("connect")) return "Can't reach";
  if (m.includes("space")) return "Not enough space";
  if (m.includes("paused")) return "Receiving paused";
  if (m.includes("no longer available")) return "Not available";
  if (m.includes("stalled")) return "Stalled";
  return "Send failed";
}

function showError(peerId: string, msg: string) {
  console.error(msg);
  const until = performance.now() + 5000;
  errors.set(peerId, { msg: shortReason(msg), until });
  flashes.set(peerId, { ok: false, until: performance.now() + 1500 });
  scheduleCollapse(5200);
}

invoke<HoleState>("hole_state").then((s) => {
  peers = s.peers;
  s.transfers.forEach((t) => transfers.set(t.id, t));
});

// ---------- drawing ----------
function resize() {
  const w = Math.round(innerWidth * devicePixelRatio), h = Math.round(innerHeight * devicePixelRatio);
  if (canvas.width !== w || canvas.height !== h) {
    canvas.width = w;
    canvas.height = h;
  }
}

function drawHole(t: number, dt: number) {
  const { cx, cy } = layout;
  const holeHover = hover?.kind === "hole";
  const target = dragging ? (holeHover ? 1 : 0.6) : incoming().length ? 0.45 : mouseInside ? 0.15 : 0;
  energy += (target - energy) * Math.min(1, dt * 2.5);
  pulse = Math.max(0, pulse - dt * 1.2);
  const R = HOLE_R * (1 + energy * 0.05 - pulse * 0.06);

  // faint lens shadow for edge legibility; violet glow only fades in on drag
  const glow = ctx.createRadialGradient(cx, cy, R * 0.3, cx, cy, R * 1.4);
  glow.addColorStop(0, "rgba(0,0,0,0.10)");
  glow.addColorStop(0.55, `rgba(110,80,200,${energy * 0.18})`);
  glow.addColorStop(1, "rgba(110,80,200,0)");
  ctx.fillStyle = glow;
  ctx.beginPath();
  ctx.arc(cx, cy, R * 1.45, 0, Math.PI * 2);
  ctx.fill();

  // accretion disk
  ctx.save();
  ctx.lineCap = "round";
  // calm when idle; wakes up (faster, warmer, brighter) while a file is dragged over
  const speed = 0.12 + energy * 1.0 + pulse * 1.5;
  for (const p of particles) {
    p.a += (dt * speed) / Math.pow(p.r, 1.5);
    const r = p.r * R;
    const hue = 230 + (p.hue - 230) * energy;
    ctx.strokeStyle = `hsla(${hue}, ${12 + energy * 58}%, ${88 - energy * 22}%, ${p.alpha * (1 + energy * 1.8)})`;
    ctx.lineWidth = p.w;
    ctx.beginPath();
    ctx.arc(cx, cy, r, p.a, p.a + p.len);
    ctx.stroke();
  }
  ctx.restore();

  // event horizon
  const core = R * 0.47;
  const g = ctx.createRadialGradient(cx, cy, core * 0.75, cx, cy, core * 1.18);
  g.addColorStop(0, `rgba(0,0,0,${0.5 + energy * 0.15})`);
  g.addColorStop(1, "rgba(0,0,0,0)");
  ctx.fillStyle = g;
  ctx.beginPath();
  ctx.arc(cx, cy, core * 1.18, 0, Math.PI * 2);
  ctx.fill();

  // photon ring
  ctx.strokeStyle = `rgba(255,236,210,${0.25 + energy * 0.35})`;
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.arc(cx, cy, core * 1.06, 0, Math.PI * 2);
  ctx.stroke();

  // incoming progress ring
  const inc = incoming();
  if (inc.length) {
    const done = inc.reduce((s, x) => s + x.done, 0), total = inc.reduce((s, x) => s + x.total, 0) || 1;
    ring(cx, cy, R + 9, done / total, "rgba(120,180,255,0.95)");
  }
  const f = flashes.get("hole");
  if (f) flash(cx, cy, R + 9, f, t);
}

function ring(x: number, y: number, r: number, frac: number, color: string) {
  ctx.lineWidth = 3;
  ctx.lineCap = "round";
  ctx.strokeStyle = "rgba(255,255,255,0.15)";
  ctx.beginPath();
  ctx.arc(x, y, r, 0, Math.PI * 2);
  ctx.stroke();
  ctx.strokeStyle = color;
  ctx.beginPath();
  ctx.arc(x, y, r, -Math.PI / 2, -Math.PI / 2 + Math.max(0.02, frac) * Math.PI * 2);
  ctx.stroke();
}

function flash(x: number, y: number, r: number, f: { ok: boolean; until: number }, now: number) {
  const left = (f.until - now * 1000) / 1400;
  if (left <= 0) return;
  ctx.lineWidth = 3;
  ctx.strokeStyle = f.ok ? `rgba(80,220,140,${left})` : `rgba(255,110,90,${left})`;
  ctx.beginPath();
  ctx.arc(x, y, r + (1 - left) * 10, 0, Math.PI * 2);
  ctx.stroke();
}

function pill(text: string, x: number, y: number, bold = false, bad = false) {
  ctx.font = `${bold ? 600 : 500} 12px -apple-system, "Segoe UI", system-ui, sans-serif`;
  const w = Math.min(ctx.measureText(text).width, 150);
  ctx.fillStyle = bad ? "rgba(150,40,30,0.85)" : "rgba(14,10,24,0.72)";
  ctx.beginPath();
  ctx.roundRect(x - w / 2 - 8, y - 10, w + 16, 20, 10);
  ctx.fill();
  ctx.fillStyle = "rgba(255,255,255,0.95)";
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText(text, x, y + 0.5, 150);
}

function initials(name: string) {
  const parts = name.replace(/[’']s\b/g, "").split(/[\s\-_]+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "?") + (parts[1]?.[0] ?? "")).toUpperCase();
}

function drawOrbs(t: number) {
  const now = t * 1000;
  for (const [k, f] of flashes) if (f.until < now) flashes.delete(k);
  for (const [k, e] of errors) if (e.until < now) errors.delete(k);
  const pos = orbPositions();
  for (const p of peers) {
    const o = pos.get(p.id);
    if (!o) continue;
    const hov = hover?.kind === "peer" && hover.peer.id === p.id;
    const tr = peerTransfer(p.id);
    const r = ORB_R * (hov ? 1.14 : 1);

    // connecting filament
    ctx.strokeStyle = `rgba(160,130,255,${hov ? 0.45 : 0.14})`;
    ctx.lineWidth = 1;
    ctx.setLineDash([2, 5]);
    ctx.beginPath();
    ctx.moveTo(layout.cx, layout.cy);
    ctx.lineTo(o.x, o.y);
    ctx.stroke();
    ctx.setLineDash([]);

    if (hov) {
      const g = ctx.createRadialGradient(o.x, o.y, r * 0.8, o.x, o.y, r * 1.8);
      g.addColorStop(0, "rgba(155,92,255,0.55)");
      g.addColorStop(1, "rgba(155,92,255,0)");
      ctx.fillStyle = g;
      ctx.beginPath();
      ctx.arc(o.x, o.y, r * 1.8, 0, Math.PI * 2);
      ctx.fill();
    }
    const body = ctx.createRadialGradient(o.x - r * 0.35, o.y - r * 0.4, r * 0.1, o.x, o.y, r);
    body.addColorStop(0, "rgba(120,100,190,0.95)");
    body.addColorStop(1, "rgba(28,20,52,0.95)");
    ctx.fillStyle = body;
    ctx.beginPath();
    ctx.arc(o.x, o.y, r, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = "rgba(255,255,255,0.28)";
    ctx.lineWidth = 1;
    ctx.stroke();

    ctx.fillStyle = "white";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    if (tr && hov && !dragging) {
      ctx.font = "600 20px system-ui, sans-serif";
      ctx.fillText("✕", o.x, o.y + 1);
    } else {
      ctx.font = "600 15px -apple-system, 'Segoe UI', system-ui, sans-serif";
      ctx.fillText(initials(p.name), o.x, o.y + 1);
    }
    if (tr) ring(o.x, o.y, r + 6, tr.total ? tr.done / tr.total : 0, "rgba(180,150,255,0.95)");
    const f = flashes.get(p.id);
    if (f) flash(o.x, o.y, r + 6, f, t);

    const err = !tr ? errors.get(p.id) : undefined;
    const label = tr ? (hov && !dragging ? "Cancel" : `${Math.floor((tr.done / (tr.total || 1)) * 100)}%`) : err ? err.msg : p.name;
    pill(label, o.x, o.y + r + 16, hov, !!err);
  }
  if (dragging && peers.length === 0) pill("No devices nearby", layout.cx, layout.cy + HOLE_R + 24);
}

let last = performance.now();
let lastDraw = 0;
function frame(now: number) {
  requestAnimationFrame(frame);
  // idle: ~12fps to stay light on battery; full rate while interacting
  const busy = dragging || layout.expanded || transfers.size > 0 || mouseInside || energy > 0.02 || pulse > 0;
  if (!busy && now - lastDraw < 1000 / 12) return;
  lastDraw = now;
  const dt = Math.min(0.05, (now - last) / 1000);
  last = now;
  resize();
  ctx.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0);
  ctx.clearRect(0, 0, innerWidth, innerHeight);
  drawHole(now / 1000, dt);
  drawOrbs(now / 1000);
}
requestAnimationFrame(frame);
