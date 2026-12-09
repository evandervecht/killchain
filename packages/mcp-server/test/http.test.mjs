// The --http transport: token required, root confinement still holds, no Docker sandbox tool.
// Run after `npm run build`.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { request as httpRequest } from "node:http";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const SERVER = fileURLToPath(new URL("../dist/index.js", import.meta.url));
const TOKEN = "t".repeat(40);
const PORT = 20000 + Math.floor(Math.random() * 20000);
const URL_ = `http://127.0.0.1:${PORT}/mcp`;
const root = mkdtempSync(join(tmpdir(), "kc-http-root-"));
const outside = mkdtempSync(join(tmpdir(), "kc-http-outside-"));
writeFileSync(join(root, "v.php"), '<?php\n$x = unserialize($_GET["a"]);\n');

const env = { ...process.env, KILLCHAIN_TOKEN: TOKEN, KILLCHAIN_HTTP_PORT: String(PORT), KILLCHAIN_ROOT: root };
delete env.KILLCHAIN_HTTP_HOST;
const server = spawn(process.execPath, [SERVER, "--http"], { cwd: root, env, stdio: ["ignore", "ignore", "pipe"] });
after(() => server.kill());
// fail fast instead of hanging CI if the server cannot start (e.g. the port is taken)
before(() => new Promise((resolve, reject) => {
  server.stderr.on("data", (d) => String(d).includes("/mcp") && resolve());
  server.on("exit", (code) => reject(new Error(`server exited with ${code}`)));
}), { timeout: 15_000 });

let id = 1;
async function rpc(method, params, token = TOKEN) {
  const res = await fetch(URL_, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: id++, method, params }),
  });
  return { status: res.status, body: res.status === 200 ? await res.json() : null };
}

test("refuses to start without a long token", () => {
  const r = spawnSync(process.execPath, [SERVER, "--http"], { env: { ...env, KILLCHAIN_TOKEN: "short" }, timeout: 10_000 });
  assert.equal(r.status, 2);
});

test("refuses to start without KILLCHAIN_ROOT", () => {
  const noRoot = { ...env };
  delete noRoot.KILLCHAIN_ROOT;
  const r = spawnSync(process.execPath, [SERVER, "--http"], { env: noRoot, timeout: 10_000 });
  assert.equal(r.status, 2);
});

test("rejects a missing or wrong token", async () => {
  assert.equal((await rpc("tools/list", {}, null)).status, 401);
  assert.equal((await rpc("tools/list", {}, "x".repeat(40))).status, 401);
});

test("a malformed request target gets 404 and the server stays up", async () => {
  const status = await new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port: PORT, path: "//[x", method: "POST",
      headers: { Authorization: `Bearer ${TOKEN}` } }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on("error", reject);
    req.end();
  });
  assert.equal(status, 404);
  assert.equal((await rpc("tools/list", {})).status, 200);
});

test("lists tools without the Docker sandbox", async () => {
  const { status, body } = await rpc("tools/list", {});
  assert.equal(status, 200);
  const names = body.result.tools.map((t) => t.name);
  assert.ok(names.includes("security_scan"));
  assert.ok(!names.includes("dependency_sandbox"));
});

test("scans inside the root and refuses outside it", async () => {
  const inside = await rpc("tools/call", { name: "security_scan", arguments: { projectPath: root } });
  assert.match(inside.body.result.content[0].text, /"findings"/);
  const out = await rpc("tools/call", { name: "security_scan", arguments: { projectPath: outside } });
  assert.match(out.body.result.content[0].text, /^Refused/);
});
