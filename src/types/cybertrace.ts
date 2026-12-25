export type NavModuleId =
  | 'dashboard'
  | 'complaints'
  | 'ai-investigation'
  | 'indicator-extraction'
  | 'domain-intelligence'
  | 'website-inspection'
  | 'connection-detection'
  | 'risk-assessment'
  | 'evidence-management'
  | 'website-monitoring'
  | 'investigation-reports'
  | 'section-79-notices'
  | 'audit-logs';

export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low';

export type ComplaintStatus =
  | 'Open'
  | 'Under Investigation'
  | 'Awaiting Review'
  | 'Notice Issued'
  | 'Closed';

export type AgentStatus =
  | 'Pending'
  | 'Processing'
  | 'Completed'
  | 'Failed'
  | 'Requires human review';

export interface Complaint {
  id: string;
  title: string;
  category:
    | 'Phishing Portal'
    | 'UPI / Financial Fraud'
    | 'Investment Scam'
    | 'Identity Impersonation'
    | 'Malware Distribution'
    | 'Job / Loan Fraud';
  complainant: string;
  station: string;
  reportedAt: string;
  amountInr: number;
  status: ComplaintStatus;
  severity: SeverityLevel;
  riskScore: number;
  assignedTo: string;
  narrative: string;
  sourceFile?: string;
  ncrpAckNo?: string;
  crimeAdditionalInfo?: string;
  suspectDetails?: string;
  stateName?: string;
  districtName?: string;
  sourcePlatform?: string;
  suspectedUrls?: string[];
  suspectPhones?: string[];
  suspectPaymentIds?: string[];
  isSampleData?: boolean;
}

export type IndicatorType =
  | 'URL'
  | 'Domain'
  | 'IPv4'
  | 'Email'
  | 'Phone'
  | 'UPI ID'
  | 'Bank Account'
  | 'Crypto Wallet'
  | 'Social Media'
  | 'Payment Link'
  | 'QR Reference';

export interface Indicator {
  id: string;
  caseId: string;
  type: IndicatorType;
  value: string;
  confidence: 'High' | 'Medium' | 'Low';
  source: 'Deterministic Parser' | 'AI Extraction' | 'Analyst Added';
  status: 'Active' | 'Verified' | 'Benign' | 'Takedown Requested';
  firstSeen: string;
}

export interface AgentStep {
  id: string;
  order: number;
  name: string;
  role: string;
  status: AgentStatus;
  startedAt?: string;
  completedAt?: string;
  durationSec?: number;
  summary: string;
  findings: string[];
  reviewNote?: string;
  reviewedBy?: string;
}

export interface CaseWorkflow {
  caseId: string;
  lastRunAt?: string;
  steps: AgentStep[];
}

export interface DomainRecord {
  id: string;
  domain: string;
  caseIds: string[];
  registrar: string;
  createdDate: string;
  ageDays: number;
  ipAddress: string;
  asn: string;
  hostingProvider: string;
  country: string;
  nameservers: string[];
  sslIssuer: string;
  sslValid: boolean;
  dnsRecords: {
    A: string[];
    MX: string[];
    NS: string[];
    TXT: string[];
  };
  riskLevel: SeverityLevel;
  status: 'Active' | 'Suspended' | 'Sinkholed' | 'Under Review';
  lastQueried: string;
  historicalIps?: Array<{ ip: string; seenAt: string; source: string }>;
  sslFingerprint?: string;
  registrationStatus?: string;
  lookalikeTarget?: string;
  lookalikeReason?: string;
  blacklistMatch?: {
    listed: boolean;
    source: string;
    reason: string;
    lastChecked: string;
  };
  externalIntelStatus?: Array<{
    provider: string;
    configured: boolean;
    status: 'Not Configured' | 'Clean' | 'Flagged' | 'Error';
    detail: string;
    checkedAt: string;
  }>;
  isSampleData?: boolean;
}

export interface WebsiteInspectionRecord {
  id: string;
  caseId: string;
  url: string;
  domain: string;
  inspectedAt: string;
  httpStatus: number;
  tlsValid: boolean;
  redirectChain: string[];
  targetBrand: string;
  titleTag: string;
  suspiciousKeywords: string[];
  formFieldsDetected: string[];
  securityHeaders: {
    hsts: boolean;
    csp: boolean;
    xFrameOptions: boolean;
    referrerPolicy: boolean;
  };
  verdict: 'Confirmed Phishing' | 'Suspicious' | 'Needs Review' | 'Benign';
  score: number;
  notes: string;
  aiSummary?: string;
  originalUrl?: string;
  finalUrl?: string;
  redirectHistory?: Array<{ url: string; status: number; location?: string }>;
  visibleContentExcerpt?: string;
  detectedForms?: {
    loginForm: boolean;
    registrationForm: boolean;
    paymentForm: boolean;
    fields: string[];
  };
  paymentIntelligence?: PaymentIntelligenceResult;
  fraudClassification?: {
    category: string;
    confidence: 'High' | 'Medium' | 'Low';
    supportingEvidence: string[];
  };
  screenshotUrl?: string;
  screenshotSha256?: string;
  screenshotFileName?: string;
  screenshotEvidenceId?: string;
  inspectionMode?: 'Live Passive' | 'Lexical Only' | 'Failed Live Fetch';
  inspectionFailed?: boolean;
  failureReason?: string;
  tlsIssuer?: string;
  tlsFingerprint?: string;
  contentSha256?: string;
}

export type GraphNodeType = 'case' | 'domain' | 'ip' | 'upi' | 'phone' | 'registrar';

export interface GraphNode {
  id: string;
  label: string;
  type: GraphNodeType;
  risk: SeverityLevel;
  x: number;
  y: number;
  details: string;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation: string;
  strength: 'Strong' | 'Moderate';
}

export interface RiskFactorInput {
  domainAgeRisk: number; // 0-100
  phishingSignalScore: number; // 0-100
  financialFraudScore: number; // 0-100
  infrastructureOverlapScore: number; // 0-100
  multiVictimReportsScore: number; // 0-100
}

export interface RiskAssessmentRecord {
  caseId: string;
  factors: RiskFactorInput;
  calculatedScore: number;
  calculatedSeverity: SeverityLevel;
  overrideScore?: number;
  overrideSeverity?: SeverityLevel;
  overrideReason?: string;
  assessedBy: string;
  assessedAt: string;
  paymentRiskScore?: number;
  overallWebsiteRiskScore?: number;
  customWeights?: Record<keyof RiskFactorInput, number>;
  redFlags?: RiskRedFlag[];
  aiConfidence?: 'High' | 'Medium' | 'Low';
  verificationStatus?: 'Pending Verification' | 'Verified by Investigator' | 'Overridden';
  singleSignalGuardTriggered?: boolean;
}

export interface RiskRedFlag {
  id: string;
  category: 'Domain' | 'Content' | 'Payment' | 'Infrastructure' | 'Blacklist' | 'Lookalike';
  title: string;
  severity: SeverityLevel;
  explanation: string;
  evidence: string;
}

export interface PaymentIntelligenceResult {
  paymentMethods: string[];
  paymentGateways: string[];
  upiIds: string[];
  paymentLinks: string[];
  qrIndicators: string[];
  redFlags: Array<{ title: string; severity: SeverityLevel; reason: string; evidence: string }>;
  paymentRiskScore: number;
  paymentRiskLevel: SeverityLevel;
}

export interface BlacklistEntry {
  id: string;
  indicator: string;
  indicatorType: 'Domain' | 'URL' | 'IPv4' | 'UPI ID' | 'Phone';
  source: string;
  reason: string;
  severity: SeverityLevel;
  addedBy: string;
  addedAt: string;
  lastChecked: string;
}

export interface ExternalIntelStatus {
  provider: 'VirusTotal' | 'AbuseIPDB' | 'Google Safe Browsing';
  configured: boolean;
  status: 'Not Configured' | 'Clean' | 'Flagged' | 'Error';
  detail: string;
  checkedAt: string;
}

export interface CustodyEvent {
  id: string;
  timestamp: string;
  actor: string;
  action: 'Uploaded' | 'Auto-Captured Screenshot' | 'Hash Verified (Match)' | 'Hash Verified (Mismatch)' | 'Sealed' | 'Downloaded' | 'Note Added';
  sha256: string;
  verificationResult?: 'Match' | 'Mismatch';
  notes: string;
}

export interface EvidenceItem {
  id: string;
  caseId: string;
  investigationId?: string;
  fileName: string;
  fileType: string;
  sizeBytes: number;
  sha256: string;
  collectedBy: string;
  collectedAt: string;
  custodyStatus: 'Verified' | 'Sealed' | 'Pending Review' | 'Transferred' | 'Integrity Mismatch';
  storageLocation: string;
  verifiedAt?: string;
  lastVerificationResult?: 'Match' | 'Mismatch';
  storedOnServer?: boolean;
  sourceUrl?: string;
  chainOfCustody?: CustodyEvent[];
  notes: string;
}

export interface MonitoredWebsite {
  id: string;
  caseId: string;
  domain: string;
  url: string;
  cadence: 'Every 15 min' | 'Hourly' | 'Every 6 hours' | 'Daily';
  availability: 'Online' | 'Offline' | 'HTTP 403 / Blocked' | 'Taken Down';
  httpCode: number;
  contentChangeAlert: boolean;
  monitoringStatus: 'Active Monitoring' | 'Paused' | 'Taken Down';
  lastChecked: string;
  lastChangeNote?: string;
  dnsSummary?: string[];
  ipAddress?: string;
  hostingInfo?: string;
  sslIssuer?: string;
  sslValid?: boolean;
  contentHash?: string;
  paymentIds?: string[];
  paymentGateways?: string[];
  blacklistListed?: boolean;
  previousSnapshot?: MonitoringSnapshot;
  currentSnapshot?: MonitoringSnapshot;
  history?: MonitoringSnapshot[];
  changeAlerts?: Array<{
    field: string;
    previous: string;
    current: string;
    detectedAt: string;
  }>;
  lastError?: string;
}

export interface MonitoringSnapshot {
  checkedAt: string;
  availability: MonitoredWebsite['availability'];
  httpCode: number;
  resolvedIps: string[];
  nsRecords: string[];
  hostingInfo: string;
  sslIssuer: string;
  sslValid: boolean | null;
  contentSha256: string;
  paymentIds: string[];
  paymentGateways: string[];
  blacklistListed: boolean;
  note?: string;
}

export type NoticeStatus =
  | 'Draft'
  | 'Under Review'
  | 'Approved for Dispatch'
  | 'Dispatched';

export interface Section79Notice {
  id: string;
  caseId: string;
  referenceNumber: string;
  intermediaryName: string;
  intermediaryEmail: string;
  intermediaryType:
    | 'Domain Registrar'
    | 'Web Hosting Provider'
    | 'Social Media Intermediary'
    | 'Payment / UPI Intermediary'
    | 'Telecom Service Provider';
  targetUrls: string[];
  legalGrounds: string;
  complianceHours: number;
  issuingOfficer: string;
  issuingUnit: string;
  status: NoticeStatus;
  createdAt: string;
  updatedAt: string;
  body: string;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  actor: string;
  role: string;
  action:
    | 'Complaint Registered'
    | 'AI Investigation'
    | 'Human Review Decision'
    | 'Indicator Extracted'
    | 'Website Inspected'
    | 'Risk Override'
    | 'Evidence Uploaded'
    | 'Evidence Verified'
    | 'Monitoring Updated'
    | 'Notice Drafted'
    | 'Notice Status Updated'
    | 'Report Generated'
    | 'Data Exported';
  caseId?: string;
  summary: string;
}

export interface InvestigatorProfile {
  fullName: string;
  station: string;
  designation: string;
  district: string;
  email?: string;
  referenceNumber: string;
  registeredAt: string;
}

export type InvestigationJobStatus =
  | 'Queued'
  | 'Running'
  | 'Completed'
  | 'Failed'
  | 'Requires human review';

export interface InvestigationJobStage {
  order: number;
  name: string;
  role: string;
  required: boolean;
  status: AgentStatus | 'Skipped';
  startedAt?: string;
  completedAt?: string;
  durationMs?: number;
  summary: string;
  findings: string[];
  error?: string;
  reviewNote?: string;
  reviewedBy?: string;
  reviewedAt?: string;
  cacheHits?: number;
}

export interface InvestigationJob {
  jobId: string;
  caseId: string;
  caseTitle: string;
  caseCategory: string;
  amountInr: number;
  investigator: InvestigatorProfile;
  status: InvestigationJobStatus;
  currentStageOrder: number | null;
  currentTaskDescription: string;
  completedStages: number;
  totalRequiredStages: number;
  progressPercent: number;
  createdAt: string;
  startedAt: string;
  updatedAt: string;
  completedAt?: string;
  stages: InvestigationJobStage[];
  extractedIndicators: Array<{
    type: IndicatorType;
    value: string;
    confidence: 'High' | 'Medium' | 'Low';
    source: 'Deterministic Parser' | 'AI Extraction';
  }>;
  domainResults: Array<{
    domain: string;
    fromCache: boolean;
    resolvedIps: string[];
    mxRecords: string[];
    nsRecords: string[];
    dnsStatus: 'Resolved' | 'Unresolved' | 'Timeout' | 'Cached' | 'Skipped';
    note: string;
  }>;
  inspectionResults: Array<{
    url: string;
    domain: string;
    usesHttps: boolean;
    score: number;
    verdict: 'Confirmed Phishing' | 'Suspicious' | 'Needs Review' | 'Benign';
    suspiciousKeywords: string[];
    findings: string[];
  }>;
  connectionResults: Array<{
    type: string;
    value: string;
    linkedCases: string[];
    strength: 'Strong' | 'Moderate';
  }>;
  riskResult?: {
    factors: RiskFactorInput;
    calculatedScore: number;
    calculatedSeverity: SeverityLevel;
    aiSummary?: string;
    aiError?: string;
    acceptedDeterministic?: boolean;
  };
  noticeDraft?: {
    referenceNumber: string;
    intermediaryName: string;
    targetUrls: string[];
    complianceHours: number;
    body: string;
  };
  errors: Array<{
    stageOrder: number;
    stageName: string;
    message: string;
    timestamp: string;
  }>;
  orchestratorTrace?: OrchestratorTrace;
  deduplicated?: boolean;
}

export interface OrchestratorDecision {
  timestamp: string;
  phase: 'Plan' | 'Act' | 'Observe' | 'Evaluate' | 'Continue' | 'Skip' | 'Retry' | 'Human Review';
  tool?: string;
  detail: string;
  outcome?: string;
}

export interface OrchestratorTrace {
  objective: string;
  plannerMode: 'Gemini Orchestrator' | 'Deterministic Fallback';
  aiStatus: 'Configured' | 'Not Configured' | 'Error';
  aiError?: string;
  selectedTools: string[];
  skippedTools: Array<{ tool: string; reason: string }>;
  missingInformation: string[];
  observations: string[];
  evaluationSummary: string;
  nextActions: string[];
  retriesAttempted: Array<{ tool: string; reason: string; timestamp: string }>;
  decisions: OrchestratorDecision[];
  lookalikeFindings: Array<{ domain: string; matchedBrand: string; reason: string; similarity: number }>;
  blacklistFindings: Array<{ indicator: string; source: string; reason: string; severity: SeverityLevel }>;
  paymentSummary?: PaymentIntelligenceResult;
}

export interface CorrelationRelationship {
  id: string;
  relationshipType:
    | 'Exact Domain Match'
    | 'Lookalike Domain'
    | 'Shared Hosting IP'
    | 'Shared Nameservers'
    | 'Shared SSL Certificate'
    | 'Historical IP Overlap'
    | 'Shared Phone'
    | 'Shared Email'
    | 'Shared UPI / Payment ID'
    | 'Shared Payment Gateway'
    | 'Repeated Indicator';
  matchingIndicator: string;
  source: string;
  linkedCases: string[];
  confidenceLabel: 'Possible Connection' | 'Confirmed Common Ownership';
  strength: 'Strong' | 'Moderate';
  explanation: string;
}

export interface ConsolidatedIntelligenceRecord {
  domain: string;
  url: string;
  associatedComplaints: string[];
  indicators: string[];
  blacklistStatus: string;
  blacklistSource: string;
  domainIntelSummary: string;
  paymentMethods: string[];
  paymentGateways: string[];
  paymentIds: string[];
  paymentRiskScore: number;
  websiteClassification: string;
  redFlags: string[];
  overallRiskScore: number;
  riskSeverity: SeverityLevel;
  infrastructureLinks: string[];
  evidenceRefs: string[];
  sha256Hashes: string[];
  humanVerification: string;
  monitoringHistoryCount: number;
  latestMonitoringStatus: string;
}

export interface DomainCacheSummary {
  totalCached: number;
  cacheHits: number;
  ttlHours: number;
}

export interface AppState {
  investigator: InvestigatorProfile | null;
  complaints: Complaint[];
  indicators: Indicator[];
  workflows: CaseWorkflow[];
  domains: DomainRecord[];
  inspections: WebsiteInspectionRecord[];
  riskAssessments: RiskAssessmentRecord[];
  evidence: EvidenceItem[];
  watchlist: MonitoredWebsite[];
  notices: Section79Notice[];
  auditLogs: AuditLogEntry[];
  reportBriefs: Record<string, string>;
}
