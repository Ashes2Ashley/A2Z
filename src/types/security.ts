export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface KevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
  cwes: string[];
}

export interface NvdCveEntry {
  id: string;
  published: string;
  lastModified: string;
  vulnStatus: string;
  description: string;
  cvssScore: number | null;
  cvssSeverity: SeverityLevel;
  cvssVector: string | null;
  cwes: string[];
  references: string[];
  inCisaKev: boolean;
}

export interface MaliciousIpIndicator {
  ip: string;
  port: number | null;
  status: string;
  hostname: string | null;
  asNumber: number | null;
  asName: string | null;
  country: string | null;
  firstSeen: string | null;
  lastOnline: string | null;
  malware: string;
  source: 'Feodo Tracker' | 'Emerging Threats' | 'MISP' | 'CrowdStrike' | 'ThreatFox';
}

export interface DropNetblock {
  cidr: string;
  sbl: string;
  source: 'Spamhaus DROP';
}

export interface EnterpriseFeedItem {
  id: string;
  indicator: string;
  type: string;
  malwareFamily: string;
  confidence: string;
  firstSeen: string;
  source: 'MISP' | 'CrowdStrike' | 'ThreatFox';
  context: string;
}

export interface ConnectorStatus {
  id: string;
  name: string;
  category: 'Public Feed' | 'Authenticated Connector' | 'Alerting';
  configured: boolean;
  status: 'online' | 'error' | 'unconfigured';
  recordCount: number;
  lastFetched: string | null;
  message: string;
  requiredEnvVars: string[];
}

export interface HistoricalTrendPoint {
  month: string;
  totalAdded: number;
  ransomwareLinked: number;
}

export interface VendorBreakdownPoint {
  vendor: string;
  count: number;
}

export interface MalwareBreakdownPoint {
  malware: string;
  count: number;
}

export interface ThreatIntelOverview {
  lastSync: string | null;
  kevCatalogVersion: string | null;
  kevDateReleased: string | null;
  kevTotalCount: number;
  kevRansomwareCount: number;
  nvdSampleCount: number;
  feodoIpCount: number;
  feodoOnlineCount: number;
  emergingThreatsCount: number;
  spamhausDropCount: number;
  connectors: ConnectorStatus[];
  kevTrends: HistoricalTrendPoint[];
  topVendors: VendorBreakdownPoint[];
  malwareBreakdown: MalwareBreakdownPoint[];
}

export interface ThreatFeedsPayload {
  kev: KevEntry[];
  nvd: NvdCveEntry[];
  feodo: MaliciousIpIndicator[];
  emergingThreats: string[];
  spamhausDrop: DropNetblock[];
  enterprise: {
    misp: EnterpriseFeedItem[];
    crowdstrike: EnterpriseFeedItem[];
    threatfox: EnterpriseFeedItem[];
  };
  connectors: ConnectorStatus[];
  lastSync: string | null;
}

export interface CorrelationMatch {
  source: string;
  category: 'KEV' | 'NVD' | 'Malicious IP' | 'CIDR Blocklist' | 'Enterprise Intel';
  severity: SeverityLevel;
  title: string;
  detail: string;
  timestamp: string;
}

export interface CorrelationResponse {
  query: string;
  matchedCount: number;
  matches: CorrelationMatch[];
}

export interface OsvVulnerability {
  id: string;
  aliases: string[];
  summary: string;
  severity: SeverityLevel;
  cvssScore: number | null;
  fixedVersions: string[];
  inCisaKev: boolean;
  published: string;
}

export interface DomainAuditResult {
  domain: string;
  auditedAt: string;
  resolvedIps: string[];
  ipMatches: CorrelationMatch[];
  mxRecords: string[];
  hasSpf: boolean;
  hasDmarc: boolean;
  httpsReachable: boolean;
  httpStatus: number | null;
  tlsValidTo: string | null;
  tlsIssuer: string | null;
  headers: {
    name: string;
    present: boolean;
    value: string | null;
  }[];
  passedChecks: number;
  totalChecks: number;
}

export interface PackageAuditResult {
  ecosystem: string;
  packageName: string;
  version: string | null;
  auditedAt: string;
  vulnerabilities: OsvVulnerability[];
  kevMatches: number;
}

export interface MonitoredAsset {
  id: string;
  kind: 'domain' | 'package';
  label: string;
  ecosystem?: string;
  version?: string;
  createdAt: string;
  lastAuditedAt: string | null;
  domainAudit?: DomainAuditResult;
  packageAudit?: PackageAuditResult;
  auditError?: string;
}

export interface PlaybookStep {
  id: string;
  title: string;
  guidance: string;
  completed: boolean;
  completedAt: string | null;
}

export interface PlaybookRun {
  id: string;
  templateId: string;
  title: string;
  severity: SeverityLevel;
  targetAsset: string;
  status: 'active' | 'resolved';
  createdAt: string;
  updatedAt: string;
  notes: string;
  steps: PlaybookStep[];
}

export interface AlertDispatchRecord {
  id: string;
  channel: 'Discord';
  title: string;
  severity: SeverityLevel;
  sentAt: string;
  success: boolean;
  statusCode: number | null;
  detail: string;
}
