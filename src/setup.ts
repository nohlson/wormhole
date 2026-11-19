import { invoke } from "@tauri-apps/api/core";

interface Check { id: string; label: string; ok: boolean | null; detail: string; action: [string, string] | null }
interface SetupState { platform: string; device_name: string; autostart: boolean; onboarded: boolean; checks: Check[] }

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const nameEl = $<HTMLInputElement>("name");
const autoEl = $<HTMLInputElement>("autostart");
const list = $<HTMLUListElement>("checks");
let first = true;

function render(checks: Check[]) {
  list.replaceChildren(
    ...checks.map((c) => {
      const li = document.createElement("li");
      const dot = document.createElement("span");
      dot.className = "dot " + (c.ok === true ? "ok" : c.ok === false ? "bad" : "info");
      dot.textContent = c.ok === true ? "✓" : c.ok === false ? "!" : "i";
      const body = document.createElement("div");
      const t = document.createElement("div");
      t.className = "t";
      t.textContent = c.label;
      const d = document.createElement("div");
      d.className = "d";
      d.textContent = c.detail;
      body.append(t, d);
      li.append(dot, body);
      if (c.action) {
        const b = document.createElement("button");
        b.className = "act";
        b.textContent = c.action[1];
        const action = c.action[0];
        b.onclick = async () => {
          await invoke("setup_action", { action });
          setTimeout(refresh, 2500);
        };
        li.append(b);
      } else li.append(document.createElement("span"));
      return li;
    }),
  );
}

async function refresh() {
  const s = await invoke<SetupState>("setup_state");
  if (first) {
    nameEl.value = s.device_name;
    autoEl.checked = s.onboarded ? s.autostart : true;
    $("done").textContent = s.onboarded ? "Save" : "Start Wormhole";
    first = false;
  }
  render(s.checks);
}

$("recheck").onclick = refresh;
$("done").onclick = () => invoke("finish_setup", { name: nameEl.value, autostart: autoEl.checked });
nameEl.addEventListener("keydown", (e) => e.key === "Enter" && $("done").click());
refresh();
setInterval(refresh, 4000);
