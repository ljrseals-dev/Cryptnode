import { mkdtemp, writeFile, mkdir, realpath } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runGodHandReplay, GOD_HAND_PIN } from "../../dist/integrations/god-hand/index.js";

const root = await mkdtemp(join(tmpdir(), "cryptnode-godhand-fixture-"));
try {
  const checkout = process.env.GOD_HAND_CHECKOUT;
  if (!checkout) throw new Error("GOD_HAND_CHECKOUT is required");
  const configs = join(checkout, "configs");
  const replay = join(root, "events.jsonl");
  const workspaceRoot = join(root, "workspace");
  await mkdir(workspaceRoot);
  const output = join(workspaceRoot, "forensics.jsonl");
  await writeFile(replay, JSON.stringify({
    kind: "nested_vmcs_create", guest_id: "cryptnode-fixture-guest",
    severity: "notice", payload: { fixture: true }
  }) + "\n");
  const canonicalCheckout = await realpath(checkout);
  const canonicalConfig = await realpath(configs);
  const canonicalReplay = await realpath(replay);
  const canonicalWorkspace = await realpath(workspaceRoot);
  const canonicalRoots = [await realpath(root), canonicalCheckout];
  const authorization = {
    correlationId: randomUUID(),
    principal: { id: "cryptnode-ci-fixture", kind: "human" },
    targetAsset: `god-hand:monitor-replay:${canonicalReplay}`,
    requestedPaths: [canonicalCheckout, canonicalConfig, canonicalReplay, canonicalWorkspace, output],
    operation: "god-hand.replay.monitor",
    scope: { roots: canonicalRoots, operations: ["god-hand.replay.monitor"], maxWallClockMs: 60_000, maxOutputBytes: 1024 * 1024 },
    policy: { id: "ci-fixture-policy", version: "1", expiresAt: new Date(Date.now() + 120_000).toISOString() },
    approvalEvidenceId: "synthetic-ci-fixture-approval",
    requestedAt: new Date().toISOString()
  };
  const result = await runGodHandReplay({
    checkoutPath: checkout, configRoot: configs, replayFile: replay,
    pythonExecutable: process.env.PYTHON,
    forensicsPath: output, allowedRoots: [root, checkout], workspaceRoot, authorization
  });
  if (result.producerCommit !== GOD_HAND_PIN || result.status !== "completed" ||
      result.verification !== "chain_intact" || !result.forensicsHash) {
    throw new Error(JSON.stringify({ status: result.status, verification: result.verification, stderr: result.stderr }));
  }
  console.log("God Hand pinned monitor replay fixture passed");
} finally {
  await import("node:fs/promises").then(fs => fs.rm(root, { recursive: true, force: true }));
}
