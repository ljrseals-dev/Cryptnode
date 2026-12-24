import type { NormalizedAdvisory, AdvisoryVersionRange } from "./advisories.js";
import type { PackageIdentity, SoftwareIdentity } from "./models/records.js";

export type ProductMatch = "exact" | "candidate" | "none" | "unknown";
export type RangeAssessment = "source-asserts-affected" | "source-asserts-unaffected" | "outside-source-range" | "unknown";
export type CorrelationDisposition =
  | "SOURCE_ASSERTS_AFFECTED"
  | "SOURCE_ASSERTS_UNAFFECTED"
  | "CONFLICTING_SOURCE_RANGE_ASSERTIONS"
  | "OUTSIDE_SOURCE_DECLARED_AFFECTED_RANGES"
  | "PRODUCT_MATCH_VERSION_UNKNOWN"
  | "NO_PRODUCT_MATCH"
  | "INSUFFICIENT_EVIDENCE";

export interface VersionRangeResult {
  rangeIndex: number;
  assessment: RangeAssessment;
  reason: string;
}

export interface AdvisoryIdentityCorrelation {
  advisoryId: string;
  source: NormalizedAdvisory["source"];
  sourceIdentifier: string;
  canonicalUrl: string;
  sourceRecordSha256: string;
  sourceConfidence: NormalizedAdvisory["sourceConfidence"];
  parserVersion: string;
  ingestionStatus: NormalizedAdvisory["ingestionStatus"];
  sourceDocumentPath?: string;
  responseContentType?: string;
  responseEtag?: string;
  responseLastModified?: string;
  identityName: string;
  identityEcosystem?: string;
  identityVendor?: string;
  identityPurl?: string;
  identityCpe?: string;
  identityVersion?: string;
  productMatch: ProductMatch;
  disposition: CorrelationDisposition;
  rangeResults: readonly VersionRangeResult[];
  limitations: readonly string[];
}

type AdvisoryIdentity = PackageIdentity | SoftwareIdentity;

interface ParsedSemVer {
  major: number;
  minor: number;
  patch: number;
  prerelease: readonly (string | number)[];
}

interface ParsedCpe {
  part: string;
  vendor: string;
  product: string;
  version: string;
  versionWildcard: boolean;
  fields: readonly string[];
}

function lower(value: string | undefined): string {
  return (value ?? "").trim().toLowerCase();
}

function isPackageIdentity(identity: AdvisoryIdentity): identity is PackageIdentity {
  return "ecosystem" in identity;
}

function identityCpe(identity: AdvisoryIdentity): string | undefined {
  return isPackageIdentity(identity) ? undefined : identity.cpe;
}

function splitCpeFields(value: string): string[] | null {
  if (!value.startsWith("cpe:2.3:")) return null;
  const fields: string[] = [];
  let current = "";
  let escaped = false;
  for (const character of value) {
    if (escaped) {
      current += "\\" + character;
      escaped = false;
    } else if (character === "\\") {
      escaped = true;
    } else if (character === ":") {
      fields.push(current);
      current = "";
    } else {
      current += character;
    }
  }
  if (escaped) return null;
  fields.push(current);
  return fields.length === 13 ? fields : null;
}

function decodeCpeField(value: string): string {
  return value.replace(/\\(.)/g, "$1");
}

function parseCpe(value: string): ParsedCpe | null {
  const fields = splitCpeFields(value);
  if (!fields) return null;
  return {
    part: decodeCpeField(fields[2]!),
    vendor: decodeCpeField(fields[3]!),
    product: decodeCpeField(fields[4]!),
    version: decodeCpeField(fields[5]!),
    versionWildcard: fields[5] === "*",
    fields,
  };
}

/** Match a concrete CPE 2.3 identity against a source CPE criterion. */
export function cpeCriteriaMatches(criteria: string, identityCpe: string): boolean {
  const expected = parseCpe(criteria);
  const actual = parseCpe(identityCpe);
  if (!expected || !actual) return false;
  return expected.fields.every((field, index) =>
    field === "*" || lower(decodeCpeField(field)) === lower(decodeCpeField(actual.fields[index]!)));
}

function parseSemVer(value: string, allowZeroSentinel = false): ParsedSemVer | null {
  const candidate = allowZeroSentinel && value === "0" ? "0.0.0" : value;
  const match = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.exec(candidate);
  if (!match) return null;
  const prerelease = match[4] ? match[4].split(".").map(identifier => {
    if (/^\d+$/.test(identifier)) {
      if (identifier.length > 1 && identifier.startsWith("0")) return null;
      const number = Number(identifier);
      return Number.isSafeInteger(number) ? number : null;
    }
    return identifier;
  }) : [];
  if (prerelease.some(identifier => identifier === null)) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (![major, minor, patch].every(Number.isSafeInteger)) return null;
  return { major, minor, patch, prerelease: prerelease as (string | number)[] };
}

function compareIdentifiers(left: string | number, right: string | number): number {
  if (typeof left === "number" && typeof right === "number") return left < right ? -1 : left > right ? 1 : 0;
  if (typeof left === "number") return -1;
  if (typeof right === "number") return 1;
  return left < right ? -1 : left > right ? 1 : 0;
}

/** Strict SemVer 2.0 comparison. Invalid or non-SemVer strings return null. */
export function compareSemVer(left: string, right: string): -1 | 0 | 1 | null {
  const a = parseSemVer(left);
  const b = parseSemVer(right);
  if (!a || !b) return null;
  for (const field of ["major", "minor", "patch"] as const) {
    if (a[field] !== b[field]) return a[field] < b[field] ? -1 : 1;
  }
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  const count = Math.min(a.prerelease.length, b.prerelease.length);
  for (let index = 0; index < count; index += 1) {
    const compared = compareIdentifiers(a.prerelease[index]!, b.prerelease[index]!);
    if (compared !== 0) return compared as -1 | 1;
  }
  return a.prerelease.length < b.prerelease.length ? -1 :
    a.prerelease.length > b.prerelease.length ? 1 : 0;
}

const KNOWN_ECOSYSTEMS = new Set(["npm", "pypi", "go", "maven", "nuget", "rubygems", "cargo", "hex", "composer", "swift", "pub", "apk", "deb", "rpm"]);

function productLabelMatch(label: string, identity: AdvisoryIdentity): ProductMatch {
  const normalized = lower(label);
  const name = lower(identity.name);
  if (!normalized) return "unknown";
  if (normalized.startsWith("pkg:")) {
    if (!identity.purl) return "candidate";
    return identity.purl === label ? "exact" : "none";
  }
  if (normalized === name) return "candidate";
  const separator = normalized.indexOf(":");
  if (separator < 0) return "none";
  const left = normalized.slice(0, separator);
  const right = normalized.slice(separator + 1);
  if (right !== name) return "none";
  if (isPackageIdentity(identity)) {
    if (lower(identity.ecosystem) === left) return "exact";
    if (KNOWN_ECOSYSTEMS.has(left)) return "none";
  } else if (lower(identity.vendor) === left) {
    return "exact";
  }
  return "candidate";
}

function rangeProductMatch(range: AdvisoryVersionRange, identity: AdvisoryIdentity): ProductMatch {
  if (range.packagePurl) {
    if (!identity.purl) return "candidate";
    if (identity.purl !== range.packagePurl) return "none";
    return "exact";
  }
  if (range.packageName) {
    if (lower(range.packageName) !== lower(identity.name)) return "none";
    if (range.ecosystem && isPackageIdentity(identity) &&
        lower(range.ecosystem) !== lower(identity.ecosystem)) return "none";
    if (range.ecosystem && !isPackageIdentity(identity)) return "candidate";
    return "exact";
  }
  if (range.cpeCriteria) {
    const cpe = identityCpe(identity);
    if (cpe && cpeCriteriaMatches(range.cpeCriteria, cpe)) return "exact";
    const criteria = parseCpe(range.cpeCriteria);
    if (!criteria || lower(criteria.product) !== lower(identity.name)) return "none";
    if (criteria.vendor !== "*" && !isPackageIdentity(identity) &&
        identity.vendor && lower(criteria.vendor) !== lower(identity.vendor)) return "none";
    return "candidate";
  }
  return productLabelMatch(range.product, identity);
}

function assessSemVerRange(range: AdvisoryVersionRange, version: string): VersionRangeResult {
  const versionType = lower(range.versionType ?? range.rangeType);
  if (versionType !== "semver") {
    return { rangeIndex: -1, assessment: "unknown", reason: "Source version type is not explicitly SemVer." };
  }
  if (range.limit) {
    return { rangeIndex: -1, assessment: "unknown", reason: "The source range contains a limit marker whose semantics are not evaluated." };
  }
  const actual = parseSemVer(version);
  if (!actual) return { rangeIndex: -1, assessment: "unknown", reason: "Installed version is not strict SemVer 2.0." };

  const lowerInclusive = range.introduced ?? range.versionStartIncluding;
  const lowerExclusive = range.versionStartExcluding;
  const upperExclusive = range.fixed ?? range.versionEndExcluding;
  const upperInclusive = range.lastAffected ?? range.versionEndIncluding;
  if (!lowerInclusive && !lowerExclusive && !upperExclusive && !upperInclusive) {
    return { rangeIndex: -1, assessment: "unknown", reason: "No evaluable version boundaries were supplied." };
  }
  if (lowerInclusive) {
    const parsed = parseSemVer(lowerInclusive, true);
    if (!parsed) return { rangeIndex: -1, assessment: "unknown", reason: "Invalid source lower version boundary." };
    if (compareSemVer(version, lowerInclusive === "0" ? "0.0.0" : lowerInclusive)! < 0) {
      return { rangeIndex: -1, assessment: "outside-source-range", reason: "Installed version precedes the source-declared lower boundary." };
    }
  }
  if (lowerExclusive) {
    const parsed = parseSemVer(lowerExclusive, true);
    if (!parsed) return { rangeIndex: -1, assessment: "unknown", reason: "Invalid source exclusive lower boundary." };
    if (compareSemVer(version, lowerExclusive === "0" ? "0.0.0" : lowerExclusive)! <= 0) {
      return { rangeIndex: -1, assessment: "outside-source-range", reason: "Installed version is not above the source-declared exclusive lower boundary." };
    }
  }
  if (upperExclusive) {
    if (!parseSemVer(upperExclusive)) return { rangeIndex: -1, assessment: "unknown", reason: "Invalid source exclusive upper boundary." };
    if (compareSemVer(version, upperExclusive)! >= 0) {
      return { rangeIndex: -1, assessment: "outside-source-range", reason: "Installed version is at or above the source-declared exclusive upper boundary." };
    }
  }
  if (upperInclusive) {
    if (!parseSemVer(upperInclusive)) return { rangeIndex: -1, assessment: "unknown", reason: "Invalid source inclusive upper boundary." };
    if (compareSemVer(version, upperInclusive)! > 0) {
      return { rangeIndex: -1, assessment: "outside-source-range", reason: "Installed version is above the source-declared inclusive upper boundary." };
    }
  }
  if (range.status && lower(range.status) === "unaffected") {
    return { rangeIndex: -1, assessment: "source-asserts-unaffected", reason: "The source explicitly marks this in-range version as unaffected." };
  }
  if (range.status && !["affected", "vulnerable"].includes(lower(range.status)) &&
      lower(range.rangeType) !== "semver") {
    return { rangeIndex: -1, assessment: "unknown", reason: "The source status is not an explicit affected assertion." };
  }
  return { rangeIndex: -1, assessment: "source-asserts-affected", reason: "Installed version is inside a source-declared SemVer affected range." };
}

function assessRange(range: AdvisoryVersionRange, version: string | undefined, identity: AdvisoryIdentity): Omit<VersionRangeResult, "rangeIndex"> {
  const cpe = identityCpe(identity);
  if (range.cpeCriteria && cpe) {
    if (lower(range.status) !== "vulnerable") {
      return { assessment: "unknown", reason: "CPE entry is not explicitly marked vulnerable by the source." };
    }
    const criteria = parseCpe(range.cpeCriteria);
    const actual = parseCpe(cpe);
    if (!criteria || !actual || !cpeCriteriaMatches(range.cpeCriteria, cpe)) {
      return { assessment: "outside-source-range", reason: "Concrete CPE does not match the source CPE criterion." };
    }
    if (criteria.versionWildcard) {
      return { assessment: "unknown", reason: "CPE matched, but source version bounds are not comparable without an explicit version type." };
    }
    if (version && lower(version) !== lower(actual.version)) {
      return { assessment: "unknown", reason: "Package version conflicts with the version embedded in its CPE identity." };
    }
    return lower(criteria.version) === lower(actual.version)
      ? { assessment: "source-asserts-affected", reason: "Concrete CPE version exactly matches the source CPE criterion." }
      : { assessment: "outside-source-range", reason: "Concrete CPE version differs from the exact source CPE criterion." };
  }
  if (!version) return { assessment: "unknown", reason: "No installed version was supplied." };
  const hasSemverBounds = Boolean(
    range.introduced || range.fixed || range.lastAffected || range.versionStartIncluding ||
    range.versionStartExcluding || range.versionEndIncluding || range.versionEndExcluding,
  );
  if (hasSemverBounds) {
    const result = assessSemVerRange(range, version);
    return { assessment: result.assessment, reason: result.reason };
  }
  if (range.version) {
    return lower(range.version) === lower(version)
      ? (lower(range.status) === "unaffected"
        ? { assessment: "source-asserts-unaffected", reason: "The exact source version is explicitly marked unaffected." }
        : { assessment: "source-asserts-affected", reason: "Installed version exactly matches a source-listed affected version." })
      : { assessment: "outside-source-range", reason: "Installed version is not the exact version listed by this source range." };
  }
  return { assessment: "unknown", reason: "The source supplied no version boundary that this matcher can safely evaluate." };
}

/**
 * Correlate one normalized advisory to one software/package identity.
 * This is a source-scoped match, not proof that a vulnerability exists or that
 * an unlisted version is safe. Unsupported version schemes remain unknown.
 */
export function matchAdvisoryToIdentity(
  advisory: NormalizedAdvisory,
  identity: AdvisoryIdentity,
): AdvisoryIdentityCorrelation {
  const rangeMatches = advisory.versionRanges.map((range, rangeIndex) => ({
    range, rangeIndex, match: rangeProductMatch(range, identity),
  })).filter(item => item.match !== "none" && item.match !== "unknown");
  const productMatches = advisory.products.map(product => productLabelMatch(product, identity));
  const exact = rangeMatches.some(item => item.match === "exact") || productMatches.includes("exact");
  const candidate = rangeMatches.some(item => item.match === "candidate") || productMatches.includes("candidate");
  const productMatch: ProductMatch = exact ? "exact" : candidate ? "candidate" :
    advisory.products.length === 0 && advisory.versionRanges.length === 0 ? "unknown" : "none";

  const provenance = {
    sourceIdentifier: advisory.sourceIdentifier,
    canonicalUrl: advisory.canonicalUrl,
    sourceRecordSha256: advisory.rawRecordSha256,
    sourceConfidence: advisory.sourceConfidence,
    parserVersion: advisory.parserVersion,
    ingestionStatus: advisory.ingestionStatus,
    ...(advisory.sourceDocumentPath ? { sourceDocumentPath: advisory.sourceDocumentPath } : {}),
    ...(advisory.responseContentType ? { responseContentType: advisory.responseContentType } : {}),
    ...(advisory.responseEtag ? { responseEtag: advisory.responseEtag } : {}),
    ...(advisory.responseLastModified ? { responseLastModified: advisory.responseLastModified } : {}),
  };
  const identityDetails = {
    ...(isPackageIdentity(identity) ? { identityEcosystem: identity.ecosystem } : {}),
    ...(!isPackageIdentity(identity) && identity.vendor ? { identityVendor: identity.vendor } : {}),
    ...(identity.purl ? { identityPurl: identity.purl } : {}),
    ...(identityCpe(identity) ? { identityCpe: identityCpe(identity)! } : {}),
  };
  const limitations = [
    "Correlation is source-scoped; a non-match does not prove the software is safe.",
    "Only exact versions and explicitly declared SemVer 2.0 ranges are evaluated.",
    "CPE version bounds without an explicit comparable scheme remain unknown.",
    "NVD configuration boolean logic is not evaluated; a positive CPE result refers only to the matched vulnerable CPE criterion.",
    "This function does not fetch data, authenticate publishers, or make remediation decisions.",
  ];
  if (productMatch === "none") {
    return {
      advisoryId: advisory.advisoryId, source: advisory.source, ...provenance,
      identityName: identity.name, ...identityDetails,
      ...(identity.version ? { identityVersion: identity.version } : {}),
      productMatch, disposition: "NO_PRODUCT_MATCH", rangeResults: [], limitations,
    };
  }
  if (productMatch === "unknown") {
    return {
      advisoryId: advisory.advisoryId, source: advisory.source, ...provenance,
      identityName: identity.name, ...identityDetails,
      ...(identity.version ? { identityVersion: identity.version } : {}),
      productMatch, disposition: "INSUFFICIENT_EVIDENCE", rangeResults: [], limitations,
    };
  }
  if (productMatch === "candidate") {
    return {
      advisoryId: advisory.advisoryId, source: advisory.source, ...provenance,
      identityName: identity.name, ...identityDetails,
      ...(identity.version ? { identityVersion: identity.version } : {}),
      productMatch, disposition: "PRODUCT_MATCH_VERSION_UNKNOWN", rangeResults: [],
      limitations: [...limitations, "Vendor/product identity was only a candidate match; exact vendor or CPE identity is required before version assessment."],
    };
  }

  const rangeResults: VersionRangeResult[] = rangeMatches.map(({ range, rangeIndex }) => {
    const result = assessRange(range, identity.version, identity);
    return { rangeIndex, ...result };
  });
  if (rangeResults.length === 0) {
    return {
      advisoryId: advisory.advisoryId, source: advisory.source, ...provenance,
      identityName: identity.name, ...identityDetails,
      ...(identity.version ? { identityVersion: identity.version } : {}),
      productMatch, disposition: "PRODUCT_MATCH_VERSION_UNKNOWN", rangeResults, limitations,
    };
  }
  const affected = rangeResults.some(result => result.assessment === "source-asserts-affected");
  const unaffected = rangeResults.some(result => result.assessment === "source-asserts-unaffected");
  const unknown = rangeResults.some(result => result.assessment === "unknown");
  const allOutside = rangeResults.every(result => result.assessment === "outside-source-range");
  const disposition: CorrelationDisposition =
    affected && unaffected ? "CONFLICTING_SOURCE_RANGE_ASSERTIONS" :
    affected ? "SOURCE_ASSERTS_AFFECTED" :
    unaffected ? "SOURCE_ASSERTS_UNAFFECTED" :
    allOutside && !unknown ? "OUTSIDE_SOURCE_DECLARED_AFFECTED_RANGES" :
    "PRODUCT_MATCH_VERSION_UNKNOWN";
  return {
    advisoryId: advisory.advisoryId, source: advisory.source, ...provenance,
    identityName: identity.name, ...identityDetails,
    ...(identity.version ? { identityVersion: identity.version } : {}),
    productMatch, disposition, rangeResults, limitations,
  };
}
