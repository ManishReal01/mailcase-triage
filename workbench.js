"use strict";
const $ = (id) => document.getElementById(id);
const demos = {
  list: ["Mailing-list lookalike · synthetic .eml", "eml"],
  incomplete: ["Partial scan · synthetic .eml", "eml"],
  plain: ["Routine mail · synthetic .eml", "eml"],
  review: ["Review signals · synthetic .eml", "eml"],
  zip: ["ZIP evidence · synthetic .eml", "eml"],
  deep: ["Deep review · synthetic .eml", "eml"],
  headers: ["Headers only · synthetic header block", "headers"],
};
let current = null;
let sequence = 0;
let tokenPromise = null;
function clear() {
  current = null;
  $("scope").hidden = true;
  $("review").replaceChildren();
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
  const headersOnly = current.mode === "headers";
  if (headersOnly) {
    $("link-count").textContent = "—";
    $("attachment-count").textContent = "—";
  }
  $("scope").hidden = false;
  $("scope").textContent = headersOnly
    ? "Headers only. Body links and attachments were outside the scan."
    : `Scope: ${current.coverage.mime_parts_visited} MIME parts visited, ${current.coverage.text_parts_checked} text parts checked. ${current.warnings.length} review notes.`;
  function add(tag, value, parent = $("review")) {
    const el = document.createElement(tag);
    el.textContent = value;
    parent.appendChild(el);
    return el;
  }
  for (const signal of current.signals) {
    const card = add("article", "");
    add("h3", signal.code.replace(/_/g, " ").replace(/\b(html|mime|zip|ip|idn)\b/g, word => word.toUpperCase()), card);
    add("p", signal.explanation, card);
    const observations = add("ul", "", card);
    for (const observation of signal.observations) {
      add("li", Object.entries(observation).map(([key, value]) =>
        key.replace(/_/g, " ") + ": " + value).join(" · "), observations);
    }
    if (signal.observations_seen > signal.observations.length) {
      add("p", `Showing ${signal.observations.length} of ${signal.observations_seen} observations.`, card);
    }
    add("p", "Next step: " + signal.next_step, card);
  }
  if (!current.signals.length) add("p", "No rule matched the inspected content. Sender identity and message safety remain unverified.");
  if (current.warnings.length) {
    add("h3", "Review notes");
    const notes = add("ul", "");
    current.warnings.forEach(note => add("li", note, notes));
  }
  if (current.header_context.length) {
    add("h3", "Header context");
    const notes = add("ul", "");
    current.header_context.forEach(note => add("li", note, notes));
  }
  $("export").disabled = false;
}
async function run(path, body, source) {
  clear();
  const myRun = ++sequence;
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
    if (myRun === sequence) {
      tokenPromise = null;
      $("status").textContent = "Analysis unavailable";
      $("source").textContent = source;
      $("detail").open = true;
      $("findings").textContent = e.message || "Could not contact the local process.";
    }
  }
}
$("reset").addEventListener("click", () => {
  ++sequence;
  $("eml").value = "";
  $("headers").value = "";
  $("relay-hints").checked = false;
  $("detail").open = false;
  clear();
  $("status").textContent = "Case cleared";
  document.querySelector("[data-demo]").focus();
});
for (const [id, event] of [["headers", "input"], ["relay-hints", "change"]]) {
  $(id).addEventListener(event, () => { ++sequence; clear(); });
}
$("eml").addEventListener("change", () => { ++sequence; clear(); });
$("run-file").addEventListener("click", () => {
  const file = $("eml").files[0];
  if (!file || !file.size || file.size > 2 * 1024 * 1024) {
    ++sequence; clear(); $("status").textContent = "Choose a non-empty file of at most 2 MiB."; return;
  }
  run("/analyze", file, "Local upload · filename not sent");
});
$("run-headers").addEventListener("click", () => {
  const raw = new TextEncoder().encode($("headers").value);
  if (!$("headers").value.trim() || raw.length > 2 * 1024 * 1024) {
    ++sequence; clear(); $("status").textContent = "Paste a non-empty header block of at most 2 MiB."; return;
  }
  run("/headers", raw, "Pasted headers · attachments not inspected");
});
for (const b of document.querySelectorAll("[data-demo]")) {
  b.addEventListener("click", () => run("/demo/" + b.dataset.demo, new Uint8Array(0), demos[b.dataset.demo][0]));
}
$("export").addEventListener("click", () => {
  if (!current) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(current,null,2)], {type:"application/json"}));
  const a = document.createElement("a");
  a.href = url;
  a.download = "mailcase-evidence.json";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
