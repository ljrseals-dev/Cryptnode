import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const registry = JSON.parse(readFileSync(new URL("../../manifests/harness-lock.json", import.meta.url), "utf8")) as {
  schemaVersion: string;
  targetBase: { branch: string; commit: string };
  policy: Record<string, boolean>;
  entries: Array<{
    id: string;
    repository: string;
    revision: string;
    revisionKind: string;
    license: string;
    readmeBlob: string;
    licenseBlob: string;
    status: string;
    permittedMode: string[];
    blockedMode: string[];
  }>;
};

describe("harness collection lock", () => {
  it("records the immutable Cryptnode review baseline and fail-closed policy", () => {
    expect(registry.schemaVersion).toBe("1.0.0");
    expect(registry.targetBase).toEqual({
      branch: "main",
      commit: "c9945a243278fb9e988d9e3cdf7932c68d195db5"
    });
    expect(registry.policy).toMatchObject({
      requireImmutableCommit: true,
      requireLicenseFileEvidence: true,
      requireIndependentAcceptance: true,
      integrityDoesNotEstablishTruth: true,
      upstreamSourceIsUntrustedData: true,
      noImplicitPermissionInheritance: true,
      unknownAdaptersDenied: true
    });
  });

  it("contains unique repository IDs and immutable 40-character commit pins", () => {
    const ids = registry.entries.map(entry => entry.id);
    const repos = registry.entries.map(entry => entry.repository);
    expect(new Set(ids).size).toBe(ids.length);
    expect(new Set(repos).size).toBe(repos.length);
    for (const entry of registry.entries) {
      expect(entry.revision).toMatch(/^[a-f0-9]{40}$/);
      expect(entry.readmeBlob).toMatch(/^[a-f0-9]{40}$/);
      expect(entry.licenseBlob).toMatch(/^[a-f0-9]{40}$/);
      expect(entry.repository).toMatch(/^ljrseals-dev\/[A-Za-z0-9._-]+$/);
      expect(entry.blockedMode).toBeInstanceOf(Array);
      expect(entry.permittedMode).toBeInstanceOf(Array);
    }
  });

  it("does not promote unreviewed candidates or restricted-license sources", () => {
    const byId = new Map(registry.entries.map(entry => [entry.id, entry]));
    for (const id of ["DAWCHECKER", "SHIFT-LEFT", "APPLE-CIDER", "BOY-SCOUTS-AUDIT", "PENTEST-AGENT", "STACKALIGN", "OFFLINE-PIPELINE", "PROJECT-CANARY"]) {
      expect(byId.get(id)?.status).toBe("NOT RUN");
      expect(byId.get(id)?.permittedMode).toEqual([]);
    }
    expect(byId.get("CODING-AGENT")?.status).toBe("BLOCKED");
    expect(byId.get("BUG-TRACER")?.status).toBe("RESEARCH ONLY");
    expect(byId.get("BUG-TRACER")?.permittedMode).toEqual(["read-only-reference"]);
  });

  it("keeps existing integrations restricted to their reviewed operating modes", () => {
    const byId = new Map(registry.entries.map(entry => [entry.id, entry]));
    expect(byId.get("WATCHTOWER")?.permittedMode).toEqual(["read-only-advisory-scan"]);
    expect(byId.get("GOD-HAND")?.permittedMode).toEqual(["offline-replay-monitor"]);
    expect(byId.get("GOD-HAND")?.blockedMode).toContain("live-ebpf-activation");
  });
});
