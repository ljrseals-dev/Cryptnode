import { describe, expect, it } from "vitest";
import { generateKeyPairSync, sign } from "node:crypto";
import { resolve } from "node:path";
import { ApprovalVerificationError, InMemoryApprovalReplayStore, verifySignedApproval,
  type ApprovalBinding, type SignedApprovalPayload } from "../../src/authorization/signed-approval.js";

const binding: ApprovalBinding = {
  principalId: "operator-1", operation: "watchtower.scan",
  targetAsset: "watchtower:files:/srv/lab/target",
  requestedPaths: ["/srv/lab/checkout", "/srv/lab/target", "/srv/lab/work"],
  allowedRoots: ["/srv/lab"],
};
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
function makeEnvelope(overrides: Partial<SignedApprovalPayload> = {}) {
  const payload: SignedApprovalPayload = {
    schemaVersion: 1, approvalId: "approval-1", principalId: binding.principalId,
    operation: binding.operation, targetAsset: binding.targetAsset,
    requestedPaths: binding.requestedPaths, allowedRoots: binding.allowedRoots,
    policyId: "policy-1", policyVersion: "v1",
    issuedAt: new Date(Date.now() - 1000).toISOString(),
    expiresAt: new Date(Date.now() + 60_000).toISOString(), nonce: "nonce-unique-1", ...overrides,
  };
  const canonical = JSON.stringify({
    schemaVersion: payload.schemaVersion, approvalId: payload.approvalId, principalId: payload.principalId,
    operation: payload.operation, targetAsset: payload.targetAsset,
    requestedPaths: [...payload.requestedPaths].map(value => resolve(value)).sort(),
    allowedRoots: [...payload.allowedRoots].map(value => resolve(value)).sort(),
    policyId: payload.policyId, policyVersion: payload.policyVersion,
    issuedAt: payload.issuedAt, expiresAt: payload.expiresAt, nonce: payload.nonce,
  });
  return { keyId: "test-key", algorithm: "Ed25519" as const, payload,
    signature: sign(null, Buffer.from(canonical), privateKey).toString("base64url") };
}
const keys = new Map([["test-key", { publicKey, enabled: true }]]);
describe("signed approval verifier", () => {
  it("accepts an exactly scoped approval once and rejects replay", () => {
    const store = new InMemoryApprovalReplayStore(), envelope = makeEnvelope();
    expect(verifySignedApproval(envelope, keys, store, binding).approvalId).toBe("approval-1");
    expect(() => verifySignedApproval(envelope, keys, store, binding)).toThrow(/already been used/);
  });
  it("rejects unknown and disabled keys", () => {
    const envelope = makeEnvelope();
    expect(() => verifySignedApproval(envelope, new Map(), new InMemoryApprovalReplayStore(), binding)).toThrow(ApprovalVerificationError);
    expect(() => verifySignedApproval(envelope, new Map([["test-key", { publicKey, enabled: false }]]), new InMemoryApprovalReplayStore(), binding)).toThrow(/disabled/);
  });
  it("rejects payload tampering", () => {
    const envelope = makeEnvelope(); envelope.payload = { ...envelope.payload, operation: "god-hand.replay.monitor" };
    expect(() => verifySignedApproval(envelope, keys, new InMemoryApprovalReplayStore(), binding)).toThrow(/signature verification failed/);
  });
  it("rejects scope or principal substitution", () => {
    const envelope = makeEnvelope();
    expect(() => verifySignedApproval(envelope, keys, new InMemoryApprovalReplayStore(), { ...binding, requestedPaths: ["/etc/passwd"] })).toThrow(/does not exactly match/);
    expect(() => verifySignedApproval(envelope, keys, new InMemoryApprovalReplayStore(), { ...binding, principalId: "other-user" })).toThrow(/does not exactly match/);
  });
  it("rejects expired and overlong approvals", () => {
    expect(() => verifySignedApproval(makeEnvelope({ expiresAt: new Date(Date.now() - 1000).toISOString() }), keys, new InMemoryApprovalReplayStore(), binding)).toThrow(/expired/);
    expect(() => verifySignedApproval(makeEnvelope({ expiresAt: new Date(Date.now() + 20 * 60_000).toISOString() }), keys, new InMemoryApprovalReplayStore(), binding)).toThrow(/15-minute/);
  });
  it("rejects malformed signatures", () => {
    const envelope = makeEnvelope(); envelope.signature = Buffer.alloc(64).toString("base64url");
    expect(() => verifySignedApproval(envelope, keys, new InMemoryApprovalReplayStore(), binding)).toThrow(/signature verification failed/);
  });
});
