import { describe, expect, it } from "vitest";
import { generateKeyPairSync, sign } from "node:crypto";
import {
  ApprovalVerificationError, InMemoryApprovalReplayStore, verifySignedApproval,
  type ApprovalBinding, type SignedApprovalPayload,
} from "../../src/authorization/signed-approval.js";

const binding: ApprovalBinding = {
  principalId: "operator-1", operation: "watchtower.scan",
  targetAsset: "watchtower:files:/srv/lab/target",
  requestedPaths: ["/srv/lab/checkout", "/srv/lab/target", "/srv/lab/work"],
  allowedRoots: ["/srv/lab"],
};
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
function makeEnvelope(overrides: Partial<SignedApprovalPayload> = {}) {
  const issuedAt = new Date(Date.now() - 1000).toISOString();
  const payload: SignedApprovalPayload = {
    schemaVersion: 1, approvalId: "approval-1", principalId: binding.principalId,
    operation: binding.operation, targetAsset: binding.targetAsset,
    requestedPaths: binding.requestedPaths, allowedRoots: binding.allowedRoots,
    policyId: "policy-1", policyVersion: "v1", issuedAt,
    expiresAt: new Date(Date.now() + 60_000).toISOString(), nonce: "nonce-unique-1",
    ...overrides,
  };
  const canonical = JSON.stringify({
    schemaVersion: payload.schemaVersion, approvalId: payload.approvalId,
    principalId: payload.principalId, operation: payload.operation,
    targetAsset: payload.targetAsset,
    requestedPaths: [...payload.requestedPaths].map(p => require("node:path").resolve(p)).sort(),
    allowedRoots: [...payload.allowedRoots].map(p => require("node:path").resolve(p)).sort(),
    policyId: payload.policyId, policyVersion: payload.policyVersion,
    issuedAt: payload.issuedAt, expiresAt: payload.expiresAt, nonce: payload.nonce,
  });
  const signature = sign(null, Buffer.from(canonical), privateKey).toString("base64url");
  return { keyId: "test-key", algorithm: "Ed25519" as const, payload, signature };
}
const keys = new Map([["test-key", { publicKey, enabled: true }]]);

describe("signed approval verifier", () => {
  it("accepts a valid, exactly scoped Ed25519 approval once", () => {
    const replay = new InMemoryApprovalReplayStore();
    const envelope = makeEnvelope();
    expect(verifySignedApproval(envelope, keys, replay, binding).approvalId).toBe("approval-1");
    expect(() => verifySignedApproval(envelope, keys, replay, binding)).toThrow(/already been used/);
  });

  it("rejects unknown and disabled signing keys", () => {
    const envelope = makeEnvelope();
    expect(() => verifySignedApproval(envelope, new Map(), new InMemoryApprovalReplayStore(), binding)).toThrow(ApprovalVerificationError);
    expect(() => verifySignedApproval(envelope, new Map([["test-key", { publicKey, enabled: false }]]), new InMemoryApprovalReplayStore(), binding)).toThrow(/disabled/);
  });

  it("rejects a forged payload", () => {
    const envelope = makeEnvelope();
    envelope.payload = { ...envelope.payload, operation: "god-hand.replay.monitor" };
    expect(() => verifySignedApproval(envelope, keys, new InMemoryApprovalReplayStore(), binding)).toThrow(/signature verification failed/);
  });

  it("rejects a valid signature for a different path or identity", () => {
    const envelope = makeEnvelope();
    expect(() => verifySignedApproval(envelope, keys, new InMemoryApprovalReplayStore(), {
      ...binding, requestedPaths: ["/etc/passwd"],
    })).toThrow(/does not exactly match/);
  });

  it("rejects expired and overlong approvals", () => {
    const expired = makeEnvelope({ expiresAt: new Date(Date.now() - 1000).toISOString() });
    expect(() => verifySignedApproval(expired, keys, new InMemoryApprovalReplayStore(), binding)).toThrow(/expired/);
    const long = makeEnvelope({ expiresAt: new Date(Date.now() + 20 * 60_000).toISOString() });
    expect(() => verifySignedApproval(long, keys, new InMemoryApprovalReplayStore(), binding)).toThrow(/15-minute/);
  });

  it("rejects tampered signatures", () => {
    const envelope = makeEnvelope();
    envelope.signature = Buffer.alloc(64).toString("base64url");
    expect(() => verifySignedApproval(envelope, keys, new InMemoryApprovalReplayStore(), binding)).toThrow(/signature verification failed/);
  });
});
