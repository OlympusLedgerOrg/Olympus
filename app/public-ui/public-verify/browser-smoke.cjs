// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0
// Local, isolated Chromium smoke test. No browser install or network services required.
// CHROME_PATH=<installed browser> node browser-smoke.cjs [html] [redacted-pdf]
const fs = require("node:fs");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { spawn } = require("node:child_process");
const http = require("node:http");
const assert = require("node:assert/strict");
const os = require("node:os");
const root = fs.mkdtempSync(path.join(os.tmpdir(), "olympus-browser-smoke-"));
const html = path.resolve(
  process.argv[2] || path.join(__dirname, "../../../docs/verify/index.html"),
);
const profile = path.join(root, "chrome-profile");
const pdf = process.argv[3] ? path.resolve(process.argv[3]) : path.join(root, "redacted.pdf");
if (!process.argv[3]) fs.writeFileSync(pdf, "%PDF-1.7\n%OLYMPUS-REDACTION-PROOF-V1\n%%EOF\n");
const chrome = process.env.CHROME_PATH;
if (!chrome || !fs.existsSync(chrome))
  throw new Error("Set CHROME_PATH to your installed Chromium executable");
const delay = (ms) => new Promise((r) => setTimeout(r, ms));
// Upper bound for one DevTools request, so a browser that stops answering
// fails the run (and reaches the cleanup below) instead of hanging it.
const CDP_TIMEOUT_MS = 15_000;
class DevToolsTransportError extends Error {}
const proc = spawn(
  chrome,
  [
    "--headless=new",
    "--remote-debugging-port=0",
    "--user-data-dir=" + profile,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--disable-extensions",
    "--disable-default-apps",
    "about:blank",
  ],
  { windowsHide: true, stdio: "ignore" },
);
const requests = [];
const server = http.createServer((req, res) => {
  requests.push(req.url);
  if (req.url === "/index.html") {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.end(fs.readFileSync(html));
  } else {
    res.writeHead(404);
    res.end();
  }
});
(async () => {
  for (let i = 0; i < 100 && !fs.existsSync(path.join(profile, "DevToolsActivePort")); i++)
    await delay(100);
  // DevToolsActivePort is written by the Chromium this script just started in
  // its own temporary profile. Accept only a TCP port number from it, and only
  // a debugger socket on that loopback port, so nothing else read from disk can
  // choose where the requests below go.
  const [portLine] = fs
    .readFileSync(path.join(profile, "DevToolsActivePort"), "utf8")
    .split(/\r?\n/);
  if (!/^\d{1,5}$/.test(portLine) || Number(portLine) < 1 || Number(portLine) > 65535)
    throw new Error("Chromium did not report a DevTools port");
  const devtools = "127.0.0.1:" + Number(portLine);
  const list = await fetch("http://" + devtools + "/json/list", {
    signal: AbortSignal.timeout(CDP_TIMEOUT_MS),
  });
  const tab = (await list.json()).find((x) => x.type === "page");
  if (!tab || !String(tab.webSocketDebuggerUrl).startsWith("ws://" + devtools + "/"))
    throw new Error("Chromium did not report a loopback page debugger");
  const ws = new WebSocket(tab.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new DevToolsTransportError("DevTools connection timed out"));
      ws.close();
    }, CDP_TIMEOUT_MS);
    ws.addEventListener("open", () => (clearTimeout(timer), resolve()), { once: true });
    ws.addEventListener(
      "error",
      () => (clearTimeout(timer), reject(new DevToolsTransportError("DevTools connection failed"))),
      { once: true },
    );
  });
  let id = 0;
  const pending = new Map();
  const events = [];
  ws.addEventListener("message", (e) => {
    const m = JSON.parse(e.data);
    if (m.id) {
      const f = pending.get(m.id);
      if (f) {
        pending.delete(m.id);
        m.error ? f.reject(new Error(JSON.stringify(m.error))) : f.resolve(m.result);
      }
    } else events.push(m);
  });
  const failPending = (error) => {
    for (const [n, f] of pending) {
      pending.delete(n);
      f.reject(error);
    }
  };
  ws.addEventListener("close", () =>
    failPending(new DevToolsTransportError("DevTools connection closed")),
  );
  ws.addEventListener("error", () =>
    failPending(new DevToolsTransportError("DevTools connection failed")),
  );
  const call = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const n = ++id;
      const timer = setTimeout(() => {
        pending.delete(n);
        reject(new DevToolsTransportError("DevTools " + method + " timed out"));
      }, CDP_TIMEOUT_MS);
      const settle = (fn) => (value) => {
        clearTimeout(timer);
        fn(value);
      };
      pending.set(n, { resolve: settle(resolve), reject: settle(reject) });
      try {
        ws.send(JSON.stringify({ id: n, method, params }));
      } catch (e) {
        pending.delete(n);
        settle(reject)(new DevToolsTransportError("DevTools send failed: " + e.message));
      }
    });
  const evaluate = async (expression) => {
    const r = await call("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
    return r.result.value;
  };
  const waitFor = async (expr) => {
    for (let i = 0; i < 100; i++) {
      try {
        if (await evaluate(expr)) return;
      } catch (e) {
        // A page that is still loading can fail one evaluation; retry that.
        // A browser that stopped answering or dropped the connection cannot
        // recover, so fail now instead of retrying it 100 times.
        if (e instanceof DevToolsTransportError) throw e;
      }
      await delay(100);
    }
    throw new Error("CSP or page load blocked " + expr);
  };
  const click = async (id) =>
    evaluate("document.getElementById(" + JSON.stringify(id) + ").click(); true");
  const get = async (id) =>
    evaluate("document.getElementById(" + JSON.stringify(id) + ").textContent");
  await call("Page.enable");
  await call("Runtime.enable");
  await call("Network.enable");
  await call("DOM.enable");
  await call("Page.navigate", { url: pathToFileURL(html).href });
  await waitFor("document.readyState==='complete' && !!document.getElementById('sample-bundle')");
  await click("sample-bundle");
  await waitFor("document.getElementById('verdict').textContent==='VALID'");
  assert.equal(await get("verdict"), "VALID");
  await click("tamper");
  assert.equal(await get("verdict"), "INVALID");
  assert.match(await get("details"), /signature/i);
  await click("sample-path");
  assert.equal(await get("verdict"), "INCLUDED_AS_OF");
  assert.match(await get("history"), /No history consistency proof/);
  assert.match(await get("details"), /document not checked/);
  console.log("FILE: sample VALID; tampered INVALID; path INCLUDED_AS_OF, document not checked");
  await call("Page.navigate", { url: "about:blank" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  await call("Page.navigate", { url: "http://127.0.0.1:" + server.address().port + "/index.html" });
  await waitFor("document.readyState==='complete' && !!document.getElementById('sample-bundle')");
  await click("sample-bundle");
  assert.equal(await get("verdict"), "VALID");
  await click("tamper");
  assert.equal(await get("verdict"), "INVALID");
  await click("sample-path");
  assert.equal(await get("verdict"), "INCLUDED_AS_OF");
  const { root: dom } = await call("DOM.getDocument");
  const { nodeId } = await call("DOM.querySelector", {
    nodeId: dom.nodeId,
    selector: "input#artifact",
  });
  await call("DOM.setFileInputFiles", { nodeId, files: [pdf] });
  await waitFor("document.getElementById('verdict').textContent==='MALFORMED'");
  console.log("PDF: MALFORMED / unsupported JSON; no completeness verdict");
  const before = requests.slice();
  const response = await evaluate(
    `(async()=>{const violations=[];document.addEventListener('securitypolicyviolation',e=>violations.push(e.effectiveDirective));const probe=location.origin+'/blocked-probe'; await Promise.allSettled([fetch(probe),new Promise(resolve=>{const x=new XMLHttpRequest();x.onerror=resolve;x.onload=resolve;try{x.open('GET',probe);x.send()}catch{resolve()}}),WebAssembly.compile(new Uint8Array([0,97,115,109,1,0,0,0]))]);try{navigator.sendBeacon(probe,'local test')}catch{};try{new Worker(probe)}catch{};await new Promise(r=>setTimeout(r,400));return violations;})()`,
  );
  assert(response.includes("connect-src"));
  assert(response.includes("worker-src"));
  assert(response.includes("script-src") || response.includes("script-src-elem"));
  assert.deepEqual(requests, before);
  assert.deepEqual(before, ["/index.html"]);
  console.log("HTTP: only initial document request; CSP violations:", response.join(", "));
  console.log("PASS: real Chromium CSP, file and HTTP smoke");
  ws.close();
})()
  .catch((e) => {
    console.error(e.message);
    process.exitCode = 1;
  })
  .finally(() => {
    server.close();
    proc.kill();
  });
