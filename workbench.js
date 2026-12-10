"use strict";
const $ = (id) => document.getElementById(id);
const demos = {
  list: ["Mailing-list lookalike · synthetic .eml", "eml"],
  plain: ["Routine mail · synthetic .eml", "eml"],
  review: ["Review signals · synthetic .eml", "eml"],
  zip: ["ZIP evidence · synthetic .eml", "eml"],
  headers: ["Headers only · synthetic header block", "headers"],
};
let current = null;
let sequence = 0;
let tokenPromise = null;
const allButtons = [...document.querySelectorAll("button")].filter((b) => b.id !== "export");
function clear() {
  current = null;
  $("export").disabled = true;
  $("signal-count").textContent = "–";
  $("link-count").textContent = "–";
  $("attachment-count").textContent = "–";
  $("status").textContent = "Ready to analyze";
  $("source").textContent = "The previous report has been cleared.";
  $("findings").textContent = "No message has been analyzed.";
}
function display(payload, source) {
  current = payload.report;
  $("status").textContent = current.outcome;
  $("source").textContent = source;
  $("signal-count").textContent = current.signals.length;
  $("link-count").textContent = current.inspected_http_links;
  $("attachment-count").textContent = current.attachment_count;
  $("findings").textContent = payload.text;
  $("findings").scrollTop = 0;
  $("export").disabled = false;
}
async function run(path, body, source) {
  clear();
  const myRun = ++sequence;
  allButtons.forEach((b) => { b.disabled = true; });
  $("status").textContent = "Analyzing locally…";
  try {
    if (!tokenPromise) tokenPromise = fetch("/session", {cache:"no-store"}).then((r) => {
      if (!r.ok) throw new Error("Local session is unavailable.");
      return r.json();
    });
    const session = await tokenPromise;
    const headers = {"Content-Type":"application/octet-stream","X-Mailcase-Token":session.token};
    if ($("relay-hints").checked) headers["X-Mailcase-Relay-Hints"] = "1";
    const response = await fetch(path, {method:"POST", headers, body});
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "The message could not be analyzed.");
    if (myRun === sequence) display(payload, source);
  } catch (e) {
    tokenPromise = null;
    if (myRun === sequence) {
      $("status").textContent = "Analysis unavailable";
      $("source").textContent = source;
      $("findings").textContent = e.message || "Could not contact the local process.";
    }
  } finally {
    allButtons.forEach((b) => { b.disabled = false; });
  }
}
$("eml").addEventListener("change", () => { ++sequence; clear(); });
$("run-file").addEventListener("click", () => {
  const file = $("eml").files[0];
  if (!file || !file.size || file.size > 2 * 1024 * 1024) {
    clear(); $("findings").textContent = "Choose a non-empty file of at most 2 MiB."; return;
  }
  run("/analyze", file, "Local upload · filename not sent");
});
$("run-headers").addEventListener("click", () => {
  const raw = new TextEncoder().encode($("headers").value);
  if (!raw.length || raw.length > 2 * 1024 * 1024) {
    clear(); $("findings").textContent = "Paste a non-empty header block of at most 2 MiB."; return;
  }
  run("/headers", raw, "Pasted headers · attachments not inspected");
});
for (const b of document.querySelectorAll("[data-demo]")) {
  b.addEventListener("click", () => run("/demo/" + b.dataset.demo, new Uint8Array(0), demos[b.dataset.demo][0]));
}
$("export").addEventListener("click", () => {
  if (!current) return;
  const documentData = {schema_version:1, ...current};
  const url = URL.createObjectURL(new Blob([JSON.stringify(documentData,null,2)], {type:"application/json"}));
  const a = document.createElement("a");
  a.href = url;
  a.download = "mailcase-evidence.json";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
