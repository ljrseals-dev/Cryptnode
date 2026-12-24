import { describe, expect, it } from "vitest";
import { mkdtemp, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { EvidenceStore } from "../../src/evidence/store.js";
import { sha256Hex, type EvidenceRecord } from "../../src/evidence/provenance.js";
import type { IntelligenceClaim } from "../../src/intelligence/claims.js";

function evidence(id: string, organization = "fixture-source") {
  const bytes = Buffer.from(`source bytes for ${id}`, "utf8");
  const record: EvidenceRecord = {
    id,
    sourceUrl: `https://example.invalid/advisories/${id}`,
    sourceOrganization: organization,
    acquiredAt: "2026-12-24T00:00:00.000Z",
    contentHash: sha256Hex(bytes),
    licenseStatus: "unknown",
    retrievalMethod: "manual",
    verificationState: "unverified",
    relatedCves: [],
    relatedCwes: [],
    relatedTechnologies: [],
    confidence: 0.5,
    limitations: ["fixture data; not factual evidence"],
  };
  return { record, bytes };
}

function claim(id: string, evidenceId: string, value: string): IntelligenceClaim {
  return {
    id,
    subjectId: "CVE-2099-0001",
    kind: "severity",
    value,
    sourceEvidenceId: evidenceId,
    sourceName: `source-${evidenceId}`,
    observedAt: "2026-12-24T00:00:00.000Z",
    verification: "source-reported",
  };
}

describe("durable evidence event store", () => {
  it("persists original bytes and metadata across reopen and verifies the event chain", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-evidence-store-"));
    const fixture = evidence("evidence-1");
    try {
      const store = await EvidenceStore.open(root);
      await store.recordEvidence(fixture.record, fixture.bytes);
      const verification = await store.verify();
      expect(verification).toMatchObject({ ok: true, eventCount: 1, evidenceCount: 1 });
      await store.close();

      const reopened = await EvidenceStore.open(root);
      const stored = await reopened.readEvidence("evidence-1");
      expect(stored?.record).toEqual(fixture.record);
      expect(Buffer.from(stored!.bytes)).toEqual(fixture.bytes);
      expect(await reopened.verify()).toMatchObject({ ok: true, eventCount: 1, evidenceCount: 1 });
      await reopened.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("rejects bytes that do not match the declared SHA-256 digest", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-evidence-hash-"));
    try {
      const store = await EvidenceStore.open(root);
      const fixture = evidence("evidence-bad");
      await expect(store.recordEvidence(fixture.record, Buffer.from("tampered"))).rejects.toThrow("STORE_CONTENT_HASH_MISMATCH");
      expect(await store.verify()).toMatchObject({ eventCount: 0, evidenceCount: 0 });
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("is single-writer and releases its lock on close", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-evidence-lock-"));
    try {
      const first = await EvidenceStore.open(root);
      await expect(EvidenceStore.open(root)).rejects.toThrow("STORE_LOCKED");
      await first.close();
      const second = await EvidenceStore.open(root);
      await second.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("preserves conflicting source claims and appends a separate resolution event", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-evidence-claims-"));
    try {
      const store = await EvidenceStore.open(root);
      const first = evidence("evidence-a", "vendor-a");
      const second = evidence("evidence-b", "vendor-b");
      await store.recordEvidence(first.record, first.bytes);
      await store.recordEvidence(second.record, second.bytes);
      await store.appendClaim(claim("claim-a", "evidence-a", "HIGH"));
      await store.appendClaim(claim("claim-b", "evidence-b", "MEDIUM"));
      const resolution = {
        id: "resolution-1",
        subjectId: "CVE-2099-0001",
        kind: "severity" as const,
        claimIds: ["claim-a", "claim-b"],
        outcome: "resolved" as const,
        selectedClaimId: "claim-a",
        rationale: "Synthetic fixture adjudication; source claims remain preserved.",
        decidedBy: "fixture-reviewer",
        decidedAt: "2026-12-24T00:01:00.000Z",
      };
      await store.recordClaimResolution(resolution);
      expect(store.listClaims("CVE-2099-0001", "severity")).toHaveLength(2);
      expect(store.listClaimResolutions("CVE-2099-0001")).toEqual([resolution]);
      expect(await store.verify()).toMatchObject({
        eventCount: 5, evidenceCount: 2, claimCount: 2, claimResolutionCount: 1,
      });
      await store.close();

      const reopened = await EvidenceStore.open(root);
      expect(reopened.listClaims("CVE-2099-0001", "severity")).toHaveLength(2);
      expect(reopened.listClaimResolutions()).toHaveLength(1);
      await reopened.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("does not accept a resolution event when the referenced claims do not conflict", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-evidence-nonconflict-"));
    try {
      const store = await EvidenceStore.open(root);
      const fixture = evidence("evidence-same");
      await store.recordEvidence(fixture.record, fixture.bytes);
      await store.appendClaim(claim("claim-same-a", "evidence-same", "HIGH"));
      await store.appendClaim(claim("claim-same-b", "evidence-same", "HIGH"));
      await expect(store.recordClaimResolution({
        id: "resolution-invalid",
        subjectId: "CVE-2099-0001",
        kind: "severity",
        claimIds: ["claim-same-a", "claim-same-b"],
        outcome: "resolved",
        selectedClaimId: "claim-same-a",
        rationale: "No disagreement exists.",
        decidedBy: "fixture-reviewer",
        decidedAt: "2026-12-24T00:01:00.000Z",
      })).rejects.toThrow("STORE_RESOLUTION_NOT_A_CONFLICT");
      expect(await store.verify()).toMatchObject({ eventCount: 3, claimResolutionCount: 0 });
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("rejects claim references to missing source evidence", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-evidence-orphan-"));
    try {
      const store = await EvidenceStore.open(root);
      await expect(store.appendClaim(claim("claim-orphan", "missing-evidence", "HIGH")))
        .rejects.toThrow("STORE_CLAIM_SOURCE_MISSING");
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("detects event tampering during recovery", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-evidence-tamper-"));
    const fixture = evidence("evidence-tamper");
    try {
      const store = await EvidenceStore.open(root);
      await store.recordEvidence(fixture.record, fixture.bytes);
      await store.close();
      const events = await readdir(join(root, "events"));
      const eventPath = join(root, "events", events[0]!);
      const event = JSON.parse(await readFile(eventPath, "utf8"));
      event.payload.record.sourceOrganization = "tampered-source";
      await writeFile(eventPath, JSON.stringify(event));
      await expect(EvidenceStore.open(root)).rejects.toThrow(/STORE_EVENT_HASH_INVALID/);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("recovers a stale same-host lock only when the recorded process is gone", async () => {
    const root = await mkdtemp(join(tmpdir(), "cryptnode-evidence-stale-lock-"));
    try {
      await writeFile(join(root, ".writer.lock"), JSON.stringify({
        pid: 2147483647, host: hostname(), nonce: "stale-lock-fixture",
        createdAt: "2026-12-24T00:00:00.000Z",
      }));
      await EvidenceStore.recoverStaleLock(root);
      const store = await EvidenceStore.open(root);
      await store.close();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
