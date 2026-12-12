#!/usr/bin/env node
// Runs an installed qlayer-mcp the way an MCP host does and checks the essentials: the
// handshake, the 13 read tools only (with the two Raeto checks), a working crypto provider, the built-in testnet record,
// and a real verification (a valid signature passes, a changed payload fails).
//
//   node npm/scripts/smoke.mjs <command> [args...]      e.g.  node smoke.mjs npx qlayer-mcp
// Network calls are not made. Exit 0 on success.
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const FIX = path.join(ROOT, 'crates/qlayer-agent/tests/fixtures/qexp-003');
const [cmd, ...args] = process.argv.slice(2);
if (!cmd) {
  console.error('usage: smoke.mjs <command> [args...]');
  process.exit(2);
}
const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'inherit'] });
const lines = createInterface({ input: child.stdout });
const waiting = new Map();
let next = 0;
lines.on('line', (l) => {
  let m;
  try {
    m = JSON.parse(l);
  } catch {
    fail(`non-JSON on stdout: ${l.slice(0, 120)}`);
  }
  waiting.get(m.id)?.(m);
});
function fail(message) {
  console.error(`smoke: FAIL: ${message}`);
  child.kill();
  process.exit(1);
}
function rpc(method, params) {
  return new Promise((resolve) => {
    const id = ++next;
    waiting.set(id, resolve);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
  });
}
async function call(name, args) {
  const r = await rpc('tools/call', { name, arguments: args });
  return { v: r.result?.structuredContent, isError: r.result?.isError === true };
}
const timer = setTimeout(() => fail('timed out'), 60000);
const b64 = (f) => fs.readFileSync(path.join(FIX, f)).toString('base64');

const init = await rpc('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'smoke', version: '0' } });
if (!init.result?.serverInfo) fail('no serverInfo');
child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
const tools = (await rpc('tools/list', {})).result?.tools?.map((t) => t.name) ?? [];
if (tools.length !== 13 || !tools.every((t) => t.startsWith('qlayer_'))) fail(`unexpected tools: ${tools}`);
for (const t of ['qlayer_raeto_record_verify', 'qlayer_raeto_trust_verify']) if (!tools.includes(t)) fail(`missing tool ${t}`);
if (tools.includes('qlayer_raeto_record_attest')) fail('the built-in policy lists the signing tool qlayer_raeto_record_attest');
const { v: status } = await call('qlayer_status', {});
if (status?.provider?.status !== 'available') fail(`provider: ${JSON.stringify(status?.provider)}`);
if (status?.networks?.[0]?.registries !== 'built-in testnet record') fail(`registries: ${JSON.stringify(status?.networks)}`);
const ok = await call('qlayer_verify_proof', { proof: { base64: b64('proof.json') }, payload: { base64: b64('payload.txt') } });
if (ok.v?.checks?.signature?.status !== 'valid' || ok.v?.checks?.payloadIntegrity?.status !== 'valid') fail(`verify: ${JSON.stringify(ok.v?.checks)}`);
const bad = await call('qlayer_verify_proof', { proof: { base64: b64('proof.json') }, payload: { base64: Buffer.from('changed').toString('base64') } });
if (bad.v?.overall !== 'fail') fail(`a changed payload did not fail: ${bad.v?.overall}`);
clearTimeout(timer);
child.stdin.end();
console.log(`smoke: ok (${init.result.serverInfo.name} ${init.result.serverInfo.version}, provider ${status.provider.provider} ${status.provider.providerVersion}, ${tools.length} tools)`);
