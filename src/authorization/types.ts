/**
 * Mandatory Authorization Engine types.
 * Default decision: DENY.
 * No adapter may spawn a subprocess before successful authorization.
 */

export type AuthorizationDecisionKind = "ALLOW" | "DENY";

export interface AuthorizationPrincipal {
  id: string;
  kind: "human" | "service" | "system" | "test";
  displayName?: string;
  attributes?: Record<string, string>;
}

export interface AuthorizationScope {
  /** Exact authorized filesystem roots or asset identifiers (no wildcards that expand past roots). */
  roots: readonly string[];
  /** Explicit operation identifiers permitted under this scope. */
  operations: readonly string[];
  /** Optional network destinations (host:port or URL prefixes) if network is required. */
  networkDestinations?: readonly string[];
  /** Max resource budgets. */
  maxCpuMs?: number;
  maxMemoryMb?: number;
  maxOutputBytes?: number;
  maxWallClockMs?: number;
}

export interface AuthorizationPolicy {
  version: string;
  id: string;
  description?: string;
  /** Policy must be explicitly versioned; unknown versions are rejected. */
  expiresAt?: string; // ISO-8601
}

export interface AuthorizationRequest {
  correlationId: string;
  principal: AuthorizationPrincipal;
  /** Target asset or logical name. */
  targetAsset: string;
  /** Exact paths or targets requested. */
  requestedPaths: readonly string[];
  /** Operation the adapter intends to perform. */
  operation: string;
  scope: AuthorizationScope;
  policy: AuthorizationPolicy;
  /** Human or system approval evidence reference. */
  approvalEvidenceId?: string;
  requestedAt: string; // ISO-8601
}

export interface AuthorizationDecision {
  decision: AuthorizationDecisionKind;
  reason: string;
  policyVersion: string;
  decidedAt: string;
  correlationId: string;
  /** When ALLOW, the effective constrained scope. */
  effectiveScope?: AuthorizationScope;
}

export interface AuthorizationAuditRecord {
  correlationId: string;
  request: AuthorizationRequest;
  decision: AuthorizationDecision;
  recordedAt: string;
  /** True if any child process was started (must be false on DENY). */
  childProcessSpawned: boolean;
}

export type AuthorizationErrorCode =
  | "MISSING_AUTHORIZATION"
  | "EXPIRED_AUTHORIZATION"
  | "SCOPE_MISMATCH"
  | "PATH_TRAVERSAL"
  | "SYMLINK_ESCAPE"
  | "INVALID_PRINCIPAL"
  | "INVALID_POLICY"
  | "OPERATION_MISMATCH"
  | "INVALID_TIMESTAMP"
  | "UNKNOWN";
