import { mkdtemp, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runGodHandReplay, GOD_HAND_PIN } from "../../dist/integrations/god-hand/index.js";

const root = await mkdtemp(join(tmpdir(), "cryptnode-godhand-fixture-"));
try {
  const checkout = process.env.GOD_HAND_CHECKOUT;
  if (!checkout) throw new Error("GOD_HAND_CHECKOUT is required");
  const configs = join(checkout, "configs");
  const replay = join(root, "events.jsonl");
  const output = join(root, "forensics.jsonl");
  await writeFile(replay, JSON.stringify({
    kind: "nested_vmcs_create", guest_id: "cryptnode-fixture-guest",
    severity: "notice", payload: { fixture: true }
  }) + "\n");
  const result = await runGodHandReplay({
    checkoutPath: checkout, configRoot: configs, replayFile: replay,
    pythonExecutable: process.env.PYTHON,
    forensicsPath: output, allowedRoots: [root, checkout]
  });
  if (result.producerCommit !== GOD_HAND_PIN || result.status !== "completed" ||
      result.verification !== "chain_intact" || !result.forensicsHash) {
    throw new Error(JSON.stringify({ status: result.status, verification: result.verification, stderr: result.stderr }));
  }
  console.log("God Hand pinned monitor replay fixture passed");
} finally {
  await import("node:fs/promises").then(fs => fs.rm(root, { recursive: true, force: true }));
}
