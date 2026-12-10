// Produces Oak-format approval receipts with Oak 0.5.2's own ReceiptLog, in an empty
// directory. Only "declined"/"refused" decisions with no transaction: nothing is signed or sent.
import { createRequire } from "node:module";
import { readdirSync, readFileSync } from "node:fs";
const [root, dir, mode] = process.argv.slice(2);
const req = createRequire(root + "/package.json");
const { ReceiptLog } = await import(req.resolve("@oakagentkit/addon/receipts"));
const log = new ReceiptLog(dir);
if (mode === "write") {
  const ctx = { chainId: 46630, tool: "qlayer_fixture", kind: "message", contracts: [] };
  await log.decision(ctx, { decision: "declined", actor: "terminal" }, undefined, "human_declined");
  await log.decision(ctx, { decision: "refused", actor: "guard" }, undefined, "local_guard_refused");
  await log.decision({ ...ctx, kind: "typed_data" }, { decision: "declined", actor: "human_form" });
  console.log(readdirSync(dir).join(","));
} else {
  // Ask Oak's own loader whether the log in `dir` is valid.
  try { const l = await log.list(10); console.log("oak-verify: ok", l.length); }
  catch (e) { console.log("oak-verify: rejected:", String(e.message).slice(0, 120)); }
}
