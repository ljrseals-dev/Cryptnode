/**
 * REC-04H signed approval verification.
 *
 * This module verifies signed, narrowly scoped approval envelopes. It does not
 * authenticate an identity provider or provision trusted keys. Deployments
 * must provision trusted public keys out-of-band and provide an atomic,
 * durable replay store before using this verifier for production decisions.
 */
import { verify as verifySignature, type KeyObject } from "node:crypto";
import path from "node:path";

export interface SignedApprovalPayload {
  schemaVersion: 1;
  approvalId: string;
  principalId: string;
  operation: string;
  targetAsset: string;
  requestedPaths: readonly string[];
  allowedRoots: readonly string[];
  policyId: string;
  policyVersion: string;
  issuedAt: string;
  expiresAt: string;
  nonce: string;
}

export interface SignedApprovalEnvelope {
  keyId: string;
  algorithm: "Ed25519";
  payload: SignedApprovalPayload;
  signature: string;
}

export interface TrustedApprovalKey {
  publicKey: string | Buffer | KeyObject;
  enabled: boolean;
}

export interface ApprovalBinding {
  principalId: string;
  operation: string;
  targetAsset: string;
  requestedPaths: readonly string[];
  allowedRoots: readonly string[];
}

export interface ApprovalReplayStore {
  /** Must atomically reserve keyId+nonce until expiresAt; false means already used. */
  consume(keyId: string, nonce: string, expiresAt: number): boolean;
}

export class InMemoryApprovalReplayStore implements ApprovalReplayStore {
  private readonly seen = new Map<string, number>();

  consume(keyId: string, nonce: string, expiresAt: number): boolean {
    const now = Date.now();
    for (const [key, expiry] of this.seen) if (expiry <= now) this.seen.delete(key);
    const replayKey = keyId + ":" + nonce;
    if (this.seen.has(replayKey)) return false;
    this.seen.set(replayKey, expiresAt);
    return true;
  }
}

export class ApprovalVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ApprovalVerificationError";
  }
}

function canonicalPayload(p: SignedApprovalPayload): string {
  return JSON.stringify({
    schemaVersion: p.schemaVersion,
    approvalId: p.approvalId,
    principalId: p.principalId,
    operation: p.operation,
    targetAsset: p.targetAsset,
    requestedPaths: [...p.requestedPaths].map(value => path.resolve(value)).sort(),
    allowedRoots: [...p.allowedRoots].map(value => path.resolve(value)).sort(),
    policyId: p.policyId,
    policyVersion: p.policyVersion,
    issuedAt: p.issuedAt,
    expiresAt: p.expiresAt,
    nonce: p.nonce,
  });
}

function validTime(value: string): number {
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed) || new Date(parsed).toISOString() !== value) {
    throw new ApprovalVerificationError("Approval timestamps must be canonical UTC ISO-8601 values");
  }
  return parsed;
}

function samePaths(a: readonly string[], b: readonly string[]): boolean {
  const left = [...new Set(a.map(value => path.resolve(value)))].sort();
  const right = [...new Set(b.map(value => path.resolve(value)))].sort();
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

function requireText(value: unknown, label: string): asserts value is string {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > 2048) {
    throw new ApprovalVerificationError(label + " is missing or invalid");
  }
}

/** Verify signature, trusted-key status, expiry, exact scope and one-time nonce. */
export function verifySignedApproval(
  envelope: SignedApprovalEnvelope,
  trustedKeys: ReadonlyMap<string, TrustedApprovalKey>,
  replayStore: ApprovalReplayStore,
  expected: ApprovalBinding,
  now = Date.now(),
): SignedApprovalPayload {
  if (!envelope || envelope.algorithm !== "Ed25519") {
    throw new ApprovalVerificationError("Unsupported or missing approval algorithm");
  }
  requireText(envelope.keyId, "keyId");
  requireText(envelope.signature, "signature");
  const trusted = trustedKeys.get(envelope.keyId);
  if (!trusted || !trusted.enabled) throw new ApprovalVerificationError("Approval signing key is unknown or disabled");

  const p = envelope.payload;
  if (!p || p.schemaVersion !== 1) throw new ApprovalVerificationError("Unsupported approval payload schema");
  for (const [value, label] of [
    [p.approvalId, "approvalId"], [p.principalId, "principalId"],
    [p.operation, "operation"], [p.targetAsset, "targetAsset"],
    [p.policyId, "policyId"], [p.policyVersion, "policyVersion"], [p.nonce, "nonce"],
  ] as const) requireText(value, label);
  if (!Array.isArray(p.requestedPaths) || p.requestedPaths.length === 0 ||
      !Array.isArray(p.allowedRoots) || p.allowedRoots.length === 0 ||
      [...p.requestedPaths, ...p.allowedRoots].some(v => typeof v !== "string" || !v.trim())) {
    throw new ApprovalVerificationError("Approval paths and roots must be non-empty string arrays");
  }
  if (p.requestedPaths.length > 64 || p.allowedRoots.length > 32) {
    throw new ApprovalVerificationError("Approval path scope exceeds configured limits");
  }

  const issuedAt = validTime(p.issuedAt);
  const expiresAt = validTime(p.expiresAt);
  if (issuedAt > now + 30_000 || expiresAt <= now || expiresAt <= issuedAt ||
      expiresAt - issuedAt > 15 * 60_000) {
    throw new ApprovalVerificationError("Approval is expired or outside the permitted 15-minute validity window");
  }

  const signature = Buffer.from(envelope.signature, "base64url");
  if (signature.length !== 64 || signature.toString("base64url") !== envelope.signature) {
    throw new ApprovalVerificationError("Approval signature encoding is invalid");
  }
  let verified = false;
  try {
    verified = verifySignature(null, Buffer.from(canonicalPayload(p)), trusted.publicKey, signature);
  } catch {
    throw new ApprovalVerificationError("Trusted approval public key or signature is invalid");
  }
  if (!verified) throw new ApprovalVerificationError("Approval signature verification failed");

  if (p.principalId !== expected.principalId ||
      p.operation !== expected.operation ||
      p.targetAsset !== expected.targetAsset ||
      !samePaths(p.requestedPaths, expected.requestedPaths) ||
      !samePaths(p.allowedRoots, expected.allowedRoots)) {
    throw new ApprovalVerificationError("Signed approval does not exactly match the requested identity and scope");
  }

  if (!replayStore.consume(envelope.keyId, p.nonce, expiresAt)) {
    throw new ApprovalVerificationError("Approval nonce has already been used");
  }
  return p;
}
