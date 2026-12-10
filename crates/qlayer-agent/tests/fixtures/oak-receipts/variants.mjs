// Builds tampered variants of an Oak-generated receipt log and asks Oak 0.5.2's own
// ReceiptLog loader to judge each one. Inputs: oak package root, genuine log, output dir.
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, rmSync, chmodSync } from "node:fs";
import { join } from "node:path";
const [root, src, out] = process.argv.slice(2);
const req = createRequire(root + "/package.json");
const { ReceiptLog } = await import(req.resolve("@oakagentkit/addon/receipts"));
const lines = readFileSync(src, "utf8").slice(0, -1).split("\n");
const H = (s) => createHash("sha256").update(s).digest("hex");
const rehash = (o) => { const { hash, ...b } = o; return { ...b, hash: H(JSON.stringify(b)) }; };
const j = (ls) => ls.join("\n") + "\n";
const P = lines.map((l) => JSON.parse(l));
const v = {};
v["valid.jsonl"] = j(lines);
v["edited-field.jsonl"] = j([lines[0], lines[1].replace('"decision":"refused"', '"decision":"approved"'), lines[2]]);
v["rehashed-middle.jsonl"] = j([lines[0], JSON.stringify(rehash({ ...P[1], decision: "approved" })), lines[2]]);
v["dropped-line.jsonl"] = j([lines[0], lines[2]]);
v["reordered.jsonl"] = j([lines[0], lines[2], lines[1]]);
v["truncated.jsonl"] = j(lines).slice(0, -40);
{ // Full rewrite by anyone without a key: edit line 1, then re-link and re-hash every line.
  let prev = "0".repeat(64); const ls = [];
  for (const [i, o] of P.entries()) {
    const e = rehash({ ...(i === 0 ? { ...o, decision: "approved", reason: null } : o), previousHash: prev });
    prev = e.hash; ls.push(JSON.stringify(e));
  }
  v["forged-full-rewrite.jsonl"] = j(ls);
}
mkdirSync(out, { recursive: true });
for (const [name, text] of Object.entries(v)) {
  writeFileSync(join(out, name), text);
  const d = join(out, ".judge-" + name); rmSync(d, { recursive: true, force: true }); mkdirSync(d, { mode: 0o700 });
  writeFileSync(join(d, "approval-receipts.jsonl"), text, { mode: 0o600 });
  let verdict;
  try { verdict = "accepted (" + (await new ReceiptLog(d).list(100)).length + " records)"; }
  catch { verdict = "rejected"; }
  rmSync(d, { recursive: true, force: true });
  console.log(`${name}\toak-0.5.2-loader: ${verdict}`);
}
writeFileSync(join(out, "single-receipt.json"), lines[0]);
