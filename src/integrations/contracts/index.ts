export type AdapterAcceptanceStatus = "ACCEPTED" | "ACCEPTED WITH RESTRICTIONS" | "RESEARCH ONLY" | "REJECTED" | "BLOCKED" | "NOT RUN";
export type AdapterCapability = "runtime-security-gate" | "static-analysis" | "orchestration" | "independent-verification" | "defensive-validation" | "host-audit" | "dev-tooling" | "research-only" | "offline-processing";
export type Permission = "read-repository" | "read-filesystem" | "read-network" | "execute-subprocess" | "write-filesystem" | "write-database" | "invoke-mcp-tool" | "invoke-external-api";

export interface AdapterIdentity { repository: string; version: string; pinnedCommit: string; acceptanceStatus: AdapterAcceptanceStatus; }
export interface AdapterHealth { ok: boolean; message: string; checkedAt: string; }
export interface AdapterCapabilityDeclaration { capabilities: AdapterCapability[]; permissionsRequired: Permission[]; explicitlyDisabled?: AdapterCapability[]; }
export interface AdapterInput { payload: unknown; scope: string; dryRun?: boolean; correlationId: string; }
export interface AdapterProvenance {
  evidenceId: string; repository: string; version: string; pinnedCommit: string;
  executionId: string; startedAt: string; finishedAt: string;
  inputHash: string; outputHash: string; sourceReferences: string[];
  verificationStatus: "unverified" | "self-reported" | "independently-verified";
  limitations: string[];
}
export interface AdapterOutput<TResult = unknown> { result: TResult; provenance: AdapterProvenance; executed: boolean; independentlyVerified: boolean; }
export interface AdapterError { code: string; message: string; denied: boolean; }
export interface AdapterAuditRecord {
  correlationId: string; adapter: AdapterIdentity; denied: boolean;
  denialReason?: string; recordedAt: string; output?: AdapterOutput; error?: AdapterError;
}
export interface AdapterLogger {
  info(message: string, fields?: Record<string, unknown>): void;
  warn(message: string, fields?: Record<string, unknown>): void;
  error(message: string, fields?: Record<string, unknown>): void;
  audit(record: AdapterAuditRecord): Promise<void>;
}
export interface AdapterPolicy {
  authorize(input: AdapterInput, permissions: readonly Permission[]): Promise<
    { allowed: true; authorizationId: string; expiresAt: string } |
    { allowed: false; reason: string }
  >;
}
export interface Adapter<TInput extends AdapterInput = AdapterInput, TResult = unknown> {
  readonly identity: AdapterIdentity;
  health(): Promise<AdapterHealth>;
  capabilities(): AdapterCapabilityDeclaration;
  validateInput(input: TInput): Promise<void>;
  execute(input: TInput, logger: AdapterLogger, policy: AdapterPolicy): Promise<AdapterOutput<TResult>>;
}
export const ADAPTER_CONTRACT_INVARIANTS = [
  "health performs no side effects", "dryRun defaults to true",
  "missing or malformed policy denies", "authorization is scope-bound and time-bounded",
  "denial produces zero side effects", "every invocation, including denial, is audited",
  "every output has input/output hashes and provenance", "integrity is not truth",
  "adapter identity must match pinned commit"
] as const;
