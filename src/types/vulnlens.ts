export type Ecosystem =
  | 'Maven'
  | 'npm'
  | 'PyPI'
  | 'Docker'
  | 'Go'
  | 'crates.io'
  | 'NuGet'
  | 'Packagist'
  | 'RubyGems'
  | 'GitHub Actions'
  | 'Debian'
  | 'Alpine'
  | 'Cloud / IaC';

export type RadarEcosystem =
  | 'npm'
  | 'PyPI'
  | 'Maven'
  | 'Go'
  | 'crates.io'
  | 'NuGet'
  | 'Debian'
  | 'Alpine'
  | 'Cloud / IaC';

export type UserRole = 'dev' | 'architect' | 'po' | 'manager' | 'seceng';

export type ThemeMode = 'light' | 'dark';

export type IntelligenceSource = 'UNIFIED' | 'GHSA' | 'OSV' | 'NVD' | 'CISA_KEV';

export type RefreshIntervalMinutes = 0 | 5 | 15 | 30;

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type LifecycleState =
  | 'PREDICTED_EARLY'
  | 'ACTIVE_VIT'
  | 'BUILD_DRIFT'
  | 'BASE_IMAGE_RISK';

export type NetworkMode = 'LIVE_OSV' | 'AIR_GAPPED';

export type TriageStatus = 'OPEN' | 'IN_PROGRESS' | 'MITIGATED' | 'ACCEPTED_RISK' | 'FALSE_POSITIVE';

export type VexJustification =
  | 'code_not_present'
  | 'code_not_reachable'
  | 'requires_configuration'
  | 'requires_dependency'
  | 'requires_environment'
  | 'protected_by_compiler'
  | 'protected_at_runtime'
  | 'protected_at_perimeter'
  | 'protected_by_mitigating_control';

export type SourceFileType =
  | 'pom.xml'
  | 'build.gradle'
  | 'csproj'
  | 'package.json'
  | 'package-lock.json'
  | 'pnpm-lock.yaml'
  | 'yarn.lock'
  | 'bun.lock'
  | 'requirements.txt'
  | 'pyproject.toml'
  | 'poetry.lock'
  | 'uv.lock'
  | 'go.mod'
  | 'Cargo.toml'
  | 'Cargo.lock'
  | 'composer.lock'
  | 'Gemfile.lock'
  | 'github-actions'
  | 'mcp-config'
  | 'ai-artifact'
  | 'Dockerfile'
  | 'container-yaml'
  | 'terraform-hcl'
  | 'cyclonedx-sbom'
  | 'cyclonedx-xml'
  | 'spdx-sbom'
  | 'owasp-dc-xml'
  | 'trivy-json'
  | 'grype-json'
  | 'sarif'
  | 'scanner-json'
  | 'servicenow-vit'
  | 'jfrog-xray'
  | 'prisma-cloud'
  | 'cisa-kev';

export interface TechStackProfile {
  id: string;
  name: string;
  description: string;
  ecosystems: RadarEcosystem[];
  keywords?: string[];
  isBuiltIn?: boolean;
}

export interface RadarVulnerability {
  id: string;
  cveId: string;
  advisoryId: string;
  source: 'GHSA' | 'OSV' | 'NVD' | 'CISA_KEV';
  title: string;
  summary: string;
  ecosystem: RadarEcosystem;
  packageName: string;
  affectedRange: string;
  fixedVersion?: string;
  severity: Severity;
  cvssScore: number;
  epssScore: number; // 0.0 - 1.0
  epssPercentile: number; // 0 - 100
  cweIds: string[];
  owaspCategory: string;
  owaspName: string;
  owaspAsvs: string;
  publishedAt: string;
  modifiedAt: string;
  kevEntry?: CisaKevEntry;
  references: Array<{ type: string; url: string }>;
  matchedRuleId?: string;
}

export interface ParsedPackage {
  id: string;
  ecosystem: Ecosystem;
  name: string;
  version: string;
  rawVersion?: string;
  scope: 'runtime' | 'dev';
  sourceFile: string;
  sourceType: SourceFileType;
  lineNumber?: number;
  resolvedFromProperty?: string;
  stageName?: string;
  /** Ordered transitive dependency path (direct parent -> ... -> immediate parent) that introduced this package. */
  introducedBy?: readonly string[];
}

export interface ServiceNowVitRecord {
  id: string;
  vitNumber: string;
  cveId: string;
  configurationItem: string;
  riskRating: Severity;
  assignmentGroup: string;
  state: string;
  packageName: string;
  ecosystem?: Ecosystem;
  detectedVersion: string;
  fixedVersion?: string;
  dueDate?: string;
  firstFound?: string;
  sourceFile: string;
}

export interface ArtifactScanRecord {
  id: string;
  scanner:
    | 'JFrog Xray'
    | 'Prisma Cloud'
    | 'Trivy'
    | 'Grype'
    | 'CycloneDX VEX'
    | 'SARIF'
    | 'Snyk'
    | 'npm audit'
    | 'OWASP Dependency-Check'
    | 'Scanner JSON';
  artifactName: string;
  packageName: string;
  ecosystem: Ecosystem;
  detectedVersion: string;
  cveId?: string;
  fixedVersion?: string;
  severity?: Severity;
  baseImage?: string;
  sourceFile: string;
}

export interface CisaKevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: 'Known' | 'Unknown' | string;
  notes: string;
  cwes?: string[];
}

export interface CisaKevCatalog {
  title: string;
  catalogVersion: string;
  dateReleased: string;
  count: number;
  vulnerabilities: CisaKevEntry[];
}

export interface OsvAffectedRange {
  type: 'SEMVER' | 'ECOSYSTEM' | 'GIT';
  events: Array<{ introduced?: string; fixed?: string; last_affected?: string }>;
}

export interface OsvAdvisory {
  id: string;
  modified: string;
  published?: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  severity?: Array<{ type: string; score: string }>;
  database_specific?: {
    severity?: string;
    cwe_ids?: string[];
    cvss_score?: number;
    [key: string]: unknown;
  };
  affected?: Array<{
    package: { ecosystem: string; name: string; purl?: string };
    ranges?: OsvAffectedRange[];
    versions?: string[];
  }>;
  references?: Array<{ type: string; url: string }>;
  source?: 'OSV_LIVE' | 'OSV_CACHE' | 'BUNDLED_SNAPSHOT';
}

export interface TriageNote {
  findingId: string;
  status: TriageStatus;
  note: string;
  owner?: string;
  vexJustification?: VexJustification;
  waiverExpiresAt?: string; // ISO YYYY-MM-DD
  updatedAt: string;
}

export interface CorrelatedFinding {
  id: string;
  advisoryId: string;
  cveId: string;
  aliases: string[];
  title: string;
  summary: string;
  ecosystem: Ecosystem;
  packageName: string;
  scope: 'runtime' | 'dev';
  manifestVersion?: string;
  artifactVersion?: string;
  vitVersion?: string;
  fixedVersion?: string;
  affectedRange?: string;
  manifestSource?: string;
  artifactSource?: string;
  /** Ordered transitive dependency path (direct parent -> ... -> immediate parent) that introduced this package. */
  introducedBy?: readonly string[];
  lifecycleState: LifecycleState;
  severity: Severity;
  cvssScore: number;
  cvssVector?: string;
  cvssSource?: 'CVSS_VECTOR' | 'OSV_SCORE' | 'ESTIMATED';
  /**
   * The advisory's CVSS v4.0 vector, when it publishes one. Kept even when another version's
   * vector supplies cvssScore, because OWASP AIVSS is defined on CVSS v4.0 scores.
   */
  cvssV4Vector?: string;
  epssScore?: number;
  epssPercentile?: number;
  epssSource?: 'FIRST_LIVE' | 'ESTIMATED';
  cweIds: string[];
  owaspCategory: string;
  owaspName: string;
  owaspAsvs?: string;
  kevEntry?: CisaKevEntry;
  vitRecord?: ServiceNowVitRecord;
  artifactRecord?: ArtifactScanRecord;
  advisorySource: 'OSV_LIVE' | 'OSV_CACHE' | 'BUNDLED_SNAPSHOT' | 'VIT_ONLY' | 'BASE_IMAGE_ENGINE';
  references: Array<{ type: string; url: string }>;
  manifestDiff?: {
    filename: string;
    language: 'xml' | 'json' | 'dockerfile' | 'text' | 'gradle';
    before: string;
    after: string;
  };
  matchedRuleId?: string;
  firstFoundAt?: string;
  firstFoundSource?: 'ServiceNow VIT' | 'OSV Published' | 'CISA KEV' | 'Local Scan';
  publishedAt?: string;
  agingDays: number;
  slaDueDate?: string;
  slaDaysRemaining?: number;
  fixEffort: 'Quick Patch' | 'Major Upgrade' | 'CI Rebuild' | 'Base Image Upgrade' | 'Manual Review';
  baseImageDetail?: {
    currentTag: string;
    recommendedTag: string;
    eolDate?: string;
    rationale: string;
  };
}

export interface IngestedDocument {
  id: string;
  filename: string;
  fileType: SourceFileType;
  sizeBytes: number;
  uploadedAt: string;
  itemCount: number;
  summary: string;
  rawContent: string;
}

export interface NetworkAuditEntry {
  id: string;
  timestamp: string;
  method: string;
  url: string;
  status: 'ALLOWED_OSV' | 'ALLOWED_INTEL' | 'BLOCKED_AIRGAP' | 'CACHE_HIT';
  payloadSummary: string;
  bytesSent?: number;
}

export interface SecurityVerificationPlaybook {
  toolLabel: string;
  attackerVector: string;
  safeVerificationTest: string;
  expectedHardenedResult: string;
  defensePrinciple: string;
}

export type SecureCodingLanguage =
  | 'java-spring'
  | 'typescript-node'
  | 'python-api'
  | 'go'
  | 'rust'
  | 'dotnet'
  | 'dockerfile'
  | 'cloud-iac'
  | 'github-actions'
  | 'agentic-ai';

export interface SecureCodingRule {
  id: string;
  language: SecureCodingLanguage;
  framework: string;
  title: string;
  cweId: string;
  owaspId: string;
  owaspLlmId?: string;
  owaspAsiId?: string;
  severity: Severity;
  relatedPackages: string[];
  relatedCves: string[];
  summary: string;
  impact: string;
  remediationChecklist: string[];
  vulnerableCode: string;
  remediatedCode: string;
  manifestUpgrade?: {
    filename: string;
    before: string;
    after: string;
  };
  securityVerification?: SecurityVerificationPlaybook;
}

export interface OwaspCategoryMapping {
  id: string;
  name: string;
  shortName: string;
  asvsChapter?: string;
  description: string;
  cwes: string[];
  verificationChecklist: string[];
}

export interface PolicyConfig {
  readonly id: string;
  readonly name: string;
  readonly failOnCisaKev: boolean;
  readonly maxCvssThreshold: number; // e.g., 8.0
  readonly maxAivssThreshold?: number; // optional OWASP AIVSS v1.0 gate when an Agentic AI profile is set
  readonly minEpssForGate: number; // e.g., 0.0 (any) or 0.20 (20%+)
  readonly blockOnSlaOverdue: boolean;
  readonly blockOnUnpinnedActions: boolean;
  readonly blockOnEolBaseImages: boolean;
  readonly blockOnMcpSecrets?: boolean;
  readonly blockOnUnpinnedMcp?: boolean;
  readonly blockOnInsecureMcpTransport?: boolean;
  readonly blockOnImmediatePqcCrypto?: boolean;
  readonly ignoreDevDependencies: boolean;
  readonly respectValidWaivers: boolean;
}

export interface PolicyViolation {
  readonly rule:
    | 'CISA_KEV'
    | 'CVSS_EPSS_THRESHOLD'
    | 'AIVSS_THRESHOLD'
    | 'SLA_OVERDUE'
    | 'UNPINNED_ACTION'
    | 'EOL_BASE_IMAGE'
    | 'MCP_SECURITY'
    | 'PQC_CRYPTO'
    | 'EXPIRED_WAIVER';
  readonly findingId: string;
  readonly cveId: string;
  readonly packageName: string;
  readonly reason: string;
}

export interface PolicyEvaluationResult {
  readonly status: 'PASS' | 'WARN' | 'FAIL';
  readonly policyName: string;
  readonly evaluatedFindings: number;
  readonly waivedFindings: number;
  readonly expiredWaivers: number;
  readonly violations: PolicyViolation[];
}

/** The repo's Agentic AI profile for OWASP AIVSS v1.0, answered by a person. */
export interface AgenticProfileSetting {
  /** A valid `AIVSS:1.0/LC:_/CP:_/AP:_/RH:_/ES:_` vector; X marks an unanswered question. */
  vector: string;
  updatedAt: string;
}

export interface WorkspaceSnapshot {
  version: string;
  revision?: number;
  exportedAt: string;
  workspaceName: string;
  networkMode: NetworkMode;
  userRole?: UserRole;
  themeMode?: ThemeMode;
  alertCvssThreshold?: number;
  browserNotificationsEnabled?: boolean;
  intelligenceSource?: IntelligenceSource;
  refreshIntervalMinutes?: RefreshIntervalMinutes;
  activeProfileId?: string;
  customProfiles?: TechStackProfile[];
  policyConfig?: PolicyConfig;
  /** Null or absent: no profile, so AIVSS is not shown. */
  agenticProfile?: AgenticProfileSetting | null;
  documents: IngestedDocument[];
  packages: ParsedPackage[];
  vitRecords: ServiceNowVitRecord[];
  artifactRecords: ArtifactScanRecord[];
  findings: CorrelatedFinding[];
  triageNotes: Record<string, TriageNote>;
  customKevCatalog?: CisaKevCatalog | null;
}
