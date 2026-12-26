import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { validateHarnessLock } from "../../src/integrations/registry.js";

const rawRegistry: unknown = JSON.parse(
  readFileSync(new URL("../../manifests/harness-lock.json", import.meta.url), "utf8")
);

describe("harness collection lock", () => {
  it("validates the immutable Cryptnode review baseline and fail-closed policy", () => {
    const registry = validateHarnessLock(rawRegistry);
    expect(registry.targetBase).toEqual({
      branch: "main",
      commit: "c9945a243278fb9e988d9e3cdf7932c68d195db5"
    });
    expect(registry.policy.unknownAdaptersDenied).toBe(true);
    expect(registry.entries).toHaveLength(12);
  });

  it("contains unique repository IDs and immutable 40-character commit pins", () => {
    const registry = validateHarnessLock(rawRegistry);
    expect(new Set(registry.entries.map(entry => entry.id)).size).toBe(registry.entries.length);
    expect(new Set(registry.entries.map(entry => entry.repository)).size).toBe(registry.entries.length);
    for (const entry of registry.entries) {
      expect(entry.revision).toMatch(/^[a-f0-9]{40}$/);
      expect(entry.readmeBlob).toMatch(/^[a-f0-9]{40}$/);
      expect(entry.licenseBlob).toMatch(/^[a-f0-9]{40}$/);
    }
  });

  it("does not promote unreviewed candidates or restricted-license sources", () => {
    const registry = validateHarnessLock(rawRegistry);
    const byId = new Map(registry.entries.map(entry => [entry.id, entry]));
    for (const id of ["DAWCHECKER", "SHIFT-LEFT", "APPLE-CIDER", "BOY-SCOUTS-AUDIT", "PENTEST-AGENT", "STACKALIGN", "OFFLINE-PIPELINE", "PROJECT-CANARY"]) {
      expect(byId.get(id)?.status).toBe("NOT RUN");
      expect(byId.get(id)?.permittedMode).toEqual([]);
    }
    expect(byId.get("CODING-AGENT")?.status).toBe("BLOCKED");
    expect(byId.get("BUG-TRACER")?.status).toBe("RESEARCH ONLY");
  });

  it("keeps existing integrations restricted to their reviewed operating modes", () => {
    const registry = validateHarnessLock(rawRegistry);
    const byId = new Map(registry.entries.map(entry => [entry.id, entry]));
    expect(byId.get("WATCHTOWER")?.permittedMode).toEqual(["read-only-advisory-scan"]);
    expect(byId.get("GOD-HAND")?.permittedMode).toEqual(["offline-replay-monitor"]);
    expect(byId.get("GOD-HAND")?.blockedMode).toContain("live-ebpf-activation");
  });

  it("rejects duplicate identities, malformed pins, and accidental permission promotion", () => {
    const duplicate = structuredClone(rawRegistry) as { entries: Array<Record<string, unknown>> };
    duplicate.entries[1] = { ...duplicate.entries[0] };
    expect(() => validateHarnessLock(duplicate)).toThrow(/Duplicate harness/);

    const malformed = structuredClone(rawRegistry) as { entries: Array<Record<string, unknown>> };
    malformed.entries[0].revision = "not-a-commit";
    expect(() => validateHarnessLock(malformed)).toThrow(/malformed immutable SHA/);

    const promoted = structuredClone(rawRegistry) as { entries: Array<Record<string, unknown>> };
    promoted.entries.find(entry => entry.id === "PROJECT-CANARY")!.permittedMode = ["execute"];
    expect(() => validateHarnessLock(promoted)).toThrow(/cannot declare permitted modes/);
  });
});
