"""The page that phones and browsers see. Kept as text so it packs into one program."""

HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>0xCipherLink</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<main>
<h1>0xCipherLink</h1>
<section id="login">
  <p>Enter the access code shown on the computer.</p>
  <form id="login-form">
    <input id="code" aria-label="Access code" placeholder="Access code"
           autocomplete="off" autocapitalize="none" spellcheck="false">
    <button type="submit">Connect</button>
  </form>
  <p id="login-error" role="alert"></p>
</section>
<section id="home" hidden>
  <h2>Send to the computer</h2>
  <label id="drop">
    <input id="picker" type="file" multiple>
    <span>Tap to choose files, or drop them here</span>
  </label>
  <ul id="uploads"></ul>
  <h2>Get from the computer</h2>
  <ul id="downloads"></ul>
  <button id="refresh" type="button">Refresh list</button>
</section>
</main>
<script src="/app.js"></script>
</body>
</html>
"""

CSS = """
* { box-sizing: border-box; }
body { margin: 0; background: #0f1115; color: #e8eaed; font: 16px/1.5 system-ui, sans-serif; }
main { max-width: 32rem; margin: 0 auto; padding: 1rem; }
h1 { color: #22c55e; font-size: 1.6rem; margin: .5rem 0 1rem; }
h2 { font-size: 1.05rem; margin: 1.5rem 0 .5rem; }
[hidden] { display: none !important; }
input#code, button { font: inherit; border-radius: 8px; border: 0; padding: .8rem 1rem; width: 100%; }
input#code { background: #1a1e27; color: inherit; margin-bottom: .6rem; letter-spacing: .15em; }
button { background: #22c55e; color: #06130a; font-weight: 600; cursor: pointer; }
#refresh { background: #1a1e27; color: #e8eaed; }
#login-error { color: #f87171; }
#drop { display: block; border: 2px dashed #3a4150; border-radius: 12px; padding: 2rem 1rem;
        text-align: center; cursor: pointer; }
#drop.over, #drop:focus-within { border-color: #22c55e; }
#picker { position: absolute; opacity: 0; width: 1px; height: 1px; }
ul { list-style: none; padding: 0; margin: .5rem 0; }
li { background: #1a1e27; border-radius: 8px; padding: .7rem .9rem; margin-bottom: .5rem;
     overflow-wrap: anywhere; }
li small { display: block; color: #9aa0aa; }
li a { color: #22c55e; display: block; text-decoration: none; }
progress { width: 100%; accent-color: #22c55e; }
"""

JS = """"use strict";
const $ = id => document.getElementById(id);
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function call(method, url, body) {
  const options = {method, headers: {"X-CipherLink": "1"}, credentials: "same-origin"};
  if (body !== undefined) options.body = body;
  const response = await fetch(url, options);
  let data = {};
  try { data = await response.json(); } catch (error) { /* not JSON */ }
  return {status: response.status, data};
}

function readable(bytes) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let unit = 0;
  while (bytes >= 1024 && unit < 4) { bytes /= 1024; unit++; }
  return (unit ? bytes.toFixed(1) : bytes) + " " + units[unit];
}

function item(parent, title) {
  const li = document.createElement("li");
  const name = document.createElement("span");
  name.textContent = title;
  const note = document.createElement("small");
  li.append(name, note);
  parent.append(li);
  return {li, name, note};
}

function showLogin() { $("login").hidden = false; $("home").hidden = true; }
function showHome() { $("login").hidden = true; $("home").hidden = false; loadFiles(); }

async function login(code) {
  $("login-error").textContent = "";
  try {
    const reply = await call("POST", "/api/login", JSON.stringify({code}));
    if (reply.status === 200) showHome();
    else $("login-error").textContent = reply.data.error || "Could not connect";
  } catch (error) {
    $("login-error").textContent = "Cannot reach the computer";
  }
}

async function loadFiles() {
  const list = $("downloads");
  try {
    const reply = await call("GET", "/api/files");
    if (reply.status === 401) return showLogin();
    list.textContent = "";
    if (!reply.data.files.length) item(list, "Nothing is shared yet");
    for (const file of reply.data.files) {
      const row = item(list, "");
      const link = document.createElement("a");
      link.href = "/api/download/" + file.id;
      link.download = file.name;
      link.textContent = file.name;
      row.name.replaceWith(link);
      row.note.textContent = readable(file.size) + " - tap to download";
    }
  } catch (error) {
    list.textContent = "";
    item(list, "Cannot reach the computer");
  }
}

function stop(message) {
  const error = new Error(message);
  error.fatal = true;
  return error;
}

async function send(file, row, bar) {
  let failures = 0;
  for (;;) {
    try {
      const start = await call("POST", "/api/upload/start", JSON.stringify(
          {name: file.name, size: file.size, modified: file.lastModified}));
      if (start.status === 401) throw stop("Session ended. Reload the page and enter the code.");
      if (start.status !== 200) throw stop(start.data.error || "Refused by the computer");
      let {id, offset, done, chunk} = start.data;
      while (!done) {
        const reply = await call("PUT", "/api/upload/" + id + "?offset=" + offset,
                                 file.slice(offset, offset + chunk));
        if (reply.status === 200) { offset = reply.data.offset; done = reply.data.done; failures = 0; }
        else if (reply.status === 409) offset = reply.data.offset;
        else throw stop(reply.data.error || "Upload refused");
        bar.value = file.size ? offset / file.size : 1;
        row.note.textContent = readable(offset) + " of " + readable(file.size);
      }
      bar.value = 1;
      row.note.textContent = "Saved on the computer (" + readable(file.size) + ")";
      return;
    } catch (error) {
      if (error.fatal || ++failures > 20) {
        row.note.textContent = "Failed: " + (error.fatal ? error.message
            : "connection lost. Choose the file again to resume.");
        return;
      }
      row.note.textContent = "Connection lost. Retrying...";
      await sleep(3000);
    }
  }
}

async function upload(picked) {
  for (const {row} of picked) row.note.textContent = "Waiting for the computer to accept...";
  try {
    const reply = await call("POST", "/api/upload/offer", JSON.stringify({files: picked.map(
        ({file}) => ({name: file.name, size: file.size, modified: file.lastModified}))}));
    if (reply.status !== 200) {
      const why = reply.status === 401 ? "Session ended. Reload the page and enter the code."
                                       : reply.data.error || "Refused by the computer";
      for (const {row} of picked) row.note.textContent = "Failed: " + why;
      return;
    }
  } catch (error) { /* connection problem: each file asks again when it starts */ }
  for (const {row} of picked) row.note.textContent = "Waiting...";
  for (const {file, row, bar} of picked) await send(file, row, bar);
}

let queue = Promise.resolve();
function addFiles(files) {
  const picked = Array.from(files).map(file => {
    const row = item($("uploads"), file.name);
    const bar = document.createElement("progress");
    bar.max = 1;
    bar.value = 0;
    row.li.append(bar);
    row.note.textContent = "Waiting...";
    return {file, row, bar};
  });
  if (picked.length) queue = queue.then(() => upload(picked));
}

$("login-form").addEventListener("submit", event => {
  event.preventDefault();
  login($("code").value);
});
$("picker").addEventListener("change", event => { addFiles(event.target.files); event.target.value = ""; });
$("refresh").addEventListener("click", loadFiles);
const drop = $("drop");
drop.addEventListener("dragover", event => { event.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", event => {
  event.preventDefault();
  drop.classList.remove("over");
  addFiles(event.dataTransfer.files);
});

const fromQr = location.hash.match(/k=([a-z0-9]+)/);
if (fromQr) {
  history.replaceState(null, "", "/");
  login(fromQr[1]);
} else {
  call("GET", "/api/files").then(reply => { if (reply.status === 200) showHome(); });
}
"""

FILES = {
    "/": ("text/html; charset=utf-8", HTML),
    "/style.css": ("text/css; charset=utf-8", CSS),
    "/app.js": ("text/javascript; charset=utf-8", JS),
}
