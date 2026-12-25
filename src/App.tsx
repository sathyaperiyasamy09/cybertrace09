import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  AppState,
  AuditLogEntry,
  BlacklistEntry,
  CaseWorkflow,
  Complaint,
  ComplaintStatus,
  DomainCacheSummary,
  DomainRecord,
  EvidenceItem,
  Indicator,
  IndicatorType,
  InvestigationJob,
  InvestigatorProfile,
  MonitoredWebsite,
  NavModuleId,
  RiskAssessmentRecord,
  RiskFactorInput,
  Section79Notice,
  SeverityLevel,
  WebsiteInspectionRecord,
} from './types/cybertrace';
import type { NormalizedNcrpRow } from './utils/intelligence';
import { EMPTY_STATE } from './data/seedData';
import {
  setApiDatabaseId,
  setApiDataMode,
  withDataMode,
  type DatabaseCatalogEntry,
  type DatabaseId,
  type DataMode,
} from './utils/apiMode';
import {
  calculateRiskAssessment,
  extractIndicators,
  mapRawToIndicators,
  nowTimestamp,
} from './utils/cybertrace';
import { Sidebar } from './components/layout/Sidebar';
import { TopHeader } from './components/layout/TopHeader';
import { InvestigationStatusBar } from './components/layout/InvestigationStatusBar';
import { InvestigatorRegistrationModal } from './components/modals/InvestigatorRegistrationModal';
import { DashboardView } from './components/views/DashboardView';
import { ComplaintsView } from './components/views/ComplaintsView';
import { AIInvestigationView } from './components/views/AIInvestigationView';
import { IndicatorExtractionView } from './components/views/IndicatorExtractionView';
import { DomainIntelligenceView } from './components/views/DomainIntelligenceView';
import { WebsiteInspectionView } from './components/views/WebsiteInspectionView';
import { ConnectionDetectionView } from './components/views/ConnectionDetectionView';
import { RiskAssessmentView } from './components/views/RiskAssessmentView';
import { EvidenceManagementView } from './components/views/EvidenceManagementView';
import { WebsiteMonitoringView } from './components/views/WebsiteMonitoringView';
import { InvestigationReportsView } from './components/views/InvestigationReportsView';
import { Section79NoticesView } from './components/views/Section79NoticesView';
import { AuditLogsView } from './components/views/AuditLogsView';

const DEFAULT_ACTOR = 'Unregistered Investigator';
const MODE_PREF_KEY = 'cybertrace_db_mode';
const DB_PREF_KEY = 'cybertrace_db_id';

function readPreferredMode(): DataMode {
  try {
    return window.sessionStorage.getItem(MODE_PREF_KEY) === 'test' ? 'test' : 'production';
  } catch {
    return 'production';
  }
}

function readPreferredDbId(): DatabaseId {
  try {
    const val = window.sessionStorage.getItem(DB_PREF_KEY);
    if (val === 'banking_fraud' || val === 'digital_arrest' || val === 'infra_ransomware') {
      return val;
    }
    return 'default';
  } catch {
    return 'default';
  }
}

function nextCaseNumber(complaints: Complaint[]): number {
  let max = 0;
  for (const c of complaints) {
    const match = c.id.match(/(\d+)$/);
    if (match) {
      const n = Number(match[1]);
      if (Number.isFinite(n) && n > max) max = n;
    }
  }
  return max + 1;
}

function syncEntityToDb(
  mode: DataMode,
  dbId: DatabaseId,
  entity: string,
  items: unknown[],
  onDone?: () => void
) {
  fetch(withDataMode('/api/db/sync', mode, dbId), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ dataMode: mode, dbId, entity, items }),
  })
    .then(() => {
      if (onDone) onDone();
    })
    .catch(() => {
      // Server errors are surfaced on next explicit load/action
    });
}

function buildAuditEntry(
  action: AuditLogEntry['action'],
  summary: string,
  caseId?: string,
  investigator?: InvestigatorProfile | null,
  roleOverride?: string
): AuditLogEntry {
  const actor = investigator ? investigator.fullName : DEFAULT_ACTOR;
  const role = roleOverride || (investigator ? investigator.designation : 'Investigator');
  return {
    id: `AUD-${Date.now().toString().slice(-6)}-${Math.floor(Math.random() * 90 + 10)}`,
    timestamp: nowTimestamp(),
    actor,
    role,
    action,
    caseId,
    summary,
  };
}

function createInitialWorkflow(caseId: string, iocCount: number): CaseWorkflow {
  const ts = nowTimestamp().slice(11);
  return {
    caseId,
    lastRunAt: nowTimestamp(),
    steps: [
      {
        id: `w-${caseId}-1`,
        order: 1,
        name: 'Complaint Ingestion Agent',
        role: 'Parses narrative, timestamps, financial loss, and station metadata.',
        status: 'Completed',
        startedAt: ts,
        completedAt: ts,
        durationSec: 1,
        summary: 'Complaint record ingested and normalized into case docket.',
        findings: ['Mandatory fields validated and timestamped.'],
      },
      {
        id: `w-${caseId}-2`,
        order: 2,
        name: 'Indicator Extraction Agent',
        role: 'Extracts URLs, domains, IPv4 addresses, phone numbers, emails, and UPI handles.',
        status: iocCount > 0 ? 'Completed' : 'Requires human review',
        startedAt: ts,
        completedAt: iocCount > 0 ? ts : undefined,
        summary:
          iocCount > 0
            ? `Deterministic parser extracted ${iocCount} unique indicator(s).`
            : 'No automated indicators found. Review narrative or add indicators manually.',
        findings:
          iocCount > 0
            ? [`${iocCount} IOC(s) indexed into Indicator Extraction module.`]
            : ['Manual inspection recommended to identify obfuscated handles.'],
      },
      {
        id: `w-${caseId}-3`,
        order: 3,
        name: 'Domain Intelligence Agent',
        role: 'Reviews registration age, ASN, DNS structure, and TLS certificate issuer.',
        status: 'Pending',
        summary: 'Queued for background job execution.',
        findings: [],
      },
      {
        id: `w-${caseId}-4`,
        order: 4,
        name: 'Website Inspection Agent',
        role: 'Checks redirect chains, credential forms, security headers, and brand clones.',
        status: 'Pending',
        summary: 'Queued for website inspection.',
        findings: [],
      },
      {
        id: `w-${caseId}-5`,
        order: 5,
        name: 'Connection Detection Agent',
        role: 'Links overlapping IPs, phone numbers, registrars, and payment handles across cases.',
        status: 'Pending',
        summary: 'Queued for cross-case infrastructure correlation.',
        findings: [],
      },
      {
        id: `w-${caseId}-6`,
        order: 6,
        name: 'Risk Assessment Agent',
        role: 'Computes transparent weighted risk score and assigns official severity.',
        status: 'Pending',
        summary: 'Baseline score initialized; awaiting background job.',
        findings: [],
      },
      {
        id: `w-${caseId}-7`,
        order: 7,
        name: 'Notice Drafting Agent',
        role: 'Prepares statutory Section 79(3)(b) takedown draft pending officer sign-off.',
        status: 'Pending',
        summary: 'Will stage statutory notice draft only when warranted.',
        findings: [],
      },
    ],
  };
}

export default function App() {
  const [activeDbId, setActiveDbId] = useState<DatabaseId>(() => {
    const id = readPreferredDbId();
    setApiDatabaseId(id);
    return id;
  });
  const [dataMode, setDataMode] = useState<DataMode>(() => {
    const db = readPreferredDbId();
    const m = db === 'default' ? readPreferredMode() : 'production';
    setApiDataMode(m);
    return m;
  });
  const [databases, setDatabases] = useState<DatabaseCatalogEntry[]>([]);
  const [state, setState] = useState<AppState>(EMPTY_STATE);
  const [loadingDb, setLoadingDb] = useState(true);
  const [dbError, setDbError] = useState<string | null>(null);
  const [dbPathLabel, setDbPathLabel] = useState<string>('SQLite (data/cybertrace.db)');
  const [testActionBusy, setTestActionBusy] = useState(false);
  const [testBannerMessage, setTestBannerMessage] = useState<string | null>(null);
  const [activeModule, setActiveModule] = useState<NavModuleId>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [selectedCaseId, setSelectedCaseId] = useState<string>('');
  const [openUploadOnComplaints, setOpenUploadOnComplaints] = useState(false);

  // Track which database + mode pair has finished hydrating so stale renders never cross-sync
  const hydratedKeyRef = useRef<string | null>(null);
  const lastSyncedSnapshotRef = useRef<Record<string, unknown>>({});

  // Investigator Registration Modal
  const [investigatorModalOpen, setInvestigatorModalOpen] = useState(false);
  const [investigatorReason, setInvestigatorReason] = useState<string | undefined>(undefined);

  // Persistent Server-Side Background Jobs (independent of current module/page!)
  const [jobs, setJobs] = useState<InvestigationJob[]>([]);
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);
  const [domainCache, setDomainCache] = useState<DomainCacheSummary>({
    totalCached: 0,
    cacheHits: 0,
    ttlHours: 24,
  });
  const [statusBarOpen, setStatusBarOpen] = useState(false);
  const syncedJobVersionsRef = useRef<Map<string, string>>(new Map());

  // Server-backed Blacklist, Evidence Vault, and Monitoring Scheduler state
  const [blacklist, setBlacklist] = useState<BlacklistEntry[]>([]);
  const [serverEvidence, setServerEvidence] = useState<EvidenceItem[]>([]);
  const [monitoringMeta, setMonitoringMeta] = useState<{
    schedulerRunning: boolean;
    schedulerStartedAt?: string;
    lastTickAt?: string | null;
    items: MonitoredWebsite[];
  }>({ schedulerRunning: false, items: [] });

  const fetchDatabaseList = useCallback(async () => {
    try {
      const res = await fetch('/api/db/list');
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.databases)) {
        setDatabases(data.databases);
      }
    } catch {
      // ignore transient list refresh failure
    }
  }, []);

  const applyWorkspaceSnapshot = useCallback(
    (
      dbId: DatabaseId,
      mode: DataMode,
      data: {
        state?: Partial<AppState>;
        blacklist?: BlacklistEntry[];
        jobs?: InvestigationJob[];
        domainCache?: DomainCacheSummary;
        dbSummary?: { databasePath?: string; databaseLabel?: string; isArchive?: boolean };
      }
    ) => {
      const nextState: AppState = {
        ...EMPTY_STATE,
        ...(data.state || {}),
        investigator: data.state?.investigator ?? null,
        complaints: Array.isArray(data.state?.complaints) ? data.state.complaints : [],
        indicators: Array.isArray(data.state?.indicators) ? data.state.indicators : [],
        domains: Array.isArray(data.state?.domains) ? data.state.domains : [],
        inspections: Array.isArray(data.state?.inspections) ? data.state.inspections : [],
        workflows: Array.isArray(data.state?.workflows) ? data.state.workflows : [],
        riskAssessments: Array.isArray(data.state?.riskAssessments) ? data.state.riskAssessments : [],
        evidence: Array.isArray(data.state?.evidence) ? data.state.evidence : [],
        watchlist: Array.isArray(data.state?.watchlist) ? data.state.watchlist : [],
        notices: Array.isArray(data.state?.notices) ? data.state.notices : [],
        auditLogs: Array.isArray(data.state?.auditLogs) ? data.state.auditLogs : [],
        reportBriefs: data.state?.reportBriefs || {},
      };
      lastSyncedSnapshotRef.current = {
        complaints: nextState.complaints,
        indicators: nextState.indicators,
        domains: nextState.domains,
        inspections: nextState.inspections,
        riskAssessments: nextState.riskAssessments,
        evidence: nextState.evidence,
        notices: nextState.notices,
        auditLogs: nextState.auditLogs,
      };
      syncedJobVersionsRef.current.clear();
      setState(nextState);
      setBlacklist(Array.isArray(data.blacklist) ? data.blacklist : []);
      setJobs(Array.isArray(data.jobs) ? data.jobs : []);
      setServerEvidence(nextState.evidence.filter((e) => e.storedOnServer));
      setMonitoringMeta((prev) => ({ ...prev, items: nextState.watchlist }));
      if (data.domainCache) setDomainCache(data.domainCache);
      if (data.dbSummary?.databasePath) {
        setDbPathLabel(`SQLite (${data.dbSummary.databasePath})`);
      }
      setSelectedCaseId(nextState.complaints[0]?.id || '');
      setSelectedJobId(Array.isArray(data.jobs) && data.jobs[0] ? data.jobs[0].jobId : null);
      hydratedKeyRef.current = `${dbId}:${mode}`;
    },
    []
  );

  const fetchBlacklist = useCallback(
    async (mode: DataMode = dataMode, dbId: DatabaseId = activeDbId) => {
      try {
        const res = await fetch(withDataMode('/api/blacklist', mode, dbId));
        if (!res.ok) return;
        const data = await res.json();
        if (Array.isArray(data.entries)) setBlacklist(data.entries);
      } catch {
        // ignore transient error
      }
    },
    [dataMode, activeDbId]
  );

  const fetchServerEvidence = useCallback(
    async (mode: DataMode = dataMode, dbId: DatabaseId = activeDbId) => {
      try {
        const res = await fetch(withDataMode('/api/evidence', mode, dbId));
        if (!res.ok) return;
        const data = await res.json();
        if (Array.isArray(data.items)) setServerEvidence(data.items);
      } catch {
        // ignore transient error
      }
    },
    [dataMode, activeDbId]
  );

  const fetchMonitoring = useCallback(
    async (mode: DataMode = dataMode, dbId: DatabaseId = activeDbId) => {
      try {
        const res = await fetch(withDataMode('/api/monitoring', mode, dbId));
        if (!res.ok) return;
        const data = await res.json();
        if (Array.isArray(data.items)) {
          setMonitoringMeta({
            schedulerRunning: Boolean(data.schedulerRunning),
            schedulerStartedAt: data.schedulerStartedAt,
            lastTickAt: data.lastTickAt,
            items: data.items,
          });
        }
      } catch {
        // ignore transient error
      }
    },
    [dataMode, activeDbId]
  );

  // Hydrate full workspace snapshot from SQLite whenever active database or mode changes
  useEffect(() => {
    let cancelled = false;
    setApiDatabaseId(activeDbId);
    setApiDataMode(dataMode);
    hydratedKeyRef.current = null;
    setLoadingDb(true);
    setDbError(null);
    setTestBannerMessage(null);
    (async () => {
      try {
        const res = await fetch(withDataMode('/api/db/state', dataMode, activeDbId));
        if (!res.ok) {
          throw new Error('Could not load database state from the server.');
        }
        const data = await res.json();
        if (cancelled) return;
        applyWorkspaceSnapshot(activeDbId, dataMode, data);
        fetchDatabaseList();
        fetchMonitoring(dataMode, activeDbId);
        fetchServerEvidence(dataMode, activeDbId);
      } catch (err) {
        if (!cancelled) {
          setDbError(err instanceof Error ? err.message : 'Service unavailable: SQLite database could not be read.');
        }
      } finally {
        if (!cancelled) setLoadingDb(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [activeDbId, dataMode, applyWorkspaceSnapshot, fetchDatabaseList, fetchMonitoring, fetchServerEvidence]);

  // Persist changed entity collections into SQLite (strictly scoped to current hydrated database + mode)
  useEffect(() => {
    if (hydratedKeyRef.current !== `${activeDbId}:${dataMode}`) return;
    const entities = [
      'complaints',
      'indicators',
      'domains',
      'inspections',
      'riskAssessments',
      'evidence',
      'notices',
      'auditLogs',
    ] as const;
    for (const key of entities) {
      if (lastSyncedSnapshotRef.current[key] !== state[key]) {
        lastSyncedSnapshotRef.current[key] = state[key];
        syncEntityToDb(
          dataMode,
          activeDbId,
          key,
          state[key],
          key === 'complaints' ? fetchDatabaseList : undefined
        );
      }
    }
  }, [
    activeDbId,
    dataMode,
    fetchDatabaseList,
    state.complaints,
    state.indicators,
    state.domains,
    state.inspections,
    state.riskAssessments,
    state.evidence,
    state.notices,
    state.auditLogs,
  ]);

  const handleSwitchDatabase = (nextDbId: DatabaseId) => {
    if (nextDbId === activeDbId && dataMode === 'production') return;
    try {
      window.sessionStorage.setItem(DB_PREF_KEY, nextDbId);
      if (nextDbId !== 'default') {
        window.sessionStorage.setItem(MODE_PREF_KEY, 'production');
      }
    } catch {
      // ignore storage errors
    }
    setApiDatabaseId(nextDbId);
    setActiveDbId(nextDbId);
    if (nextDbId !== 'default' && dataMode !== 'production') {
      setApiDataMode('production');
      setDataMode('production');
    }
  };

  const handleSwitchDataMode = (nextMode: DataMode) => {
    if (nextMode === dataMode && activeDbId === 'default') return;
    try {
      window.sessionStorage.setItem(DB_PREF_KEY, 'default');
      window.sessionStorage.setItem(MODE_PREF_KEY, nextMode);
    } catch {
      // ignore storage errors
    }
    setApiDatabaseId('default');
    setActiveDbId('default');
    setApiDataMode(nextMode);
    setDataMode(nextMode);
  };

  const handleLoadTestFixture = async () => {
    if (dataMode !== 'test' || activeDbId !== 'default') return;
    setTestActionBusy(true);
    setTestBannerMessage(null);
    try {
      const res = await fetch(withDataMode('/api/db/test/load-fixture', 'test', 'default'), {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load synthetic test fixture.');
      if (data.snapshot) applyWorkspaceSnapshot('default', 'test', data.snapshot);
      fetchDatabaseList();
      fetchMonitoring('test', 'default');
      fetchServerEvidence('test', 'default');
      setTestBannerMessage(
        'Loaded [SYNTHETIC TEST] fixture into isolated Test Mode only. Live DB remains untouched.'
      );
    } catch (err) {
      setTestBannerMessage(err instanceof Error ? err.message : 'Unable to load test fixture.');
    } finally {
      setTestActionBusy(false);
    }
  };

  const handlePurgeTestData = async () => {
    if (dataMode !== 'test' || activeDbId !== 'default') return;
    setTestActionBusy(true);
    setTestBannerMessage(null);
    try {
      const res = await fetch(withDataMode('/api/db/test/purge', 'test', 'default'), {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to purge test records.');
      if (data.snapshot) applyWorkspaceSnapshot('default', 'test', data.snapshot);
      fetchDatabaseList();
      fetchMonitoring('test', 'default');
      fetchServerEvidence('test', 'default');
      setTestBannerMessage(
        `Purged ${data.deletedRows ?? 0} test row(s) and ${data.removedFiles ?? 0} test file(s). Test Mode is now empty.`
      );
    } catch (err) {
      setTestBannerMessage(err instanceof Error ? err.message : 'Unable to purge test records.');
    } finally {
      setTestActionBusy(false);
    }
  };

  // Synchronize completed backend job results back into connected modules (IOCs, Risk, Notices, Briefs)
  const syncJobsIntoAppState = useCallback((latestJobs: InvestigationJob[]) => {
    const updates = latestJobs.filter((j) => {
      const prevVer = syncedJobVersionsRef.current.get(j.jobId);
      const currVer = `${j.updatedAt}:${j.completedStages}:${j.status}`;
      if (prevVer === currVer) return false;
      syncedJobVersionsRef.current.set(j.jobId, currVer);
      return j.extractedIndicators.length > 0 || Boolean(j.riskResult) || Boolean(j.noticeDraft);
    });

    if (updates.length === 0) return;

    setState((prev) => {
      let indicators = prev.indicators;
      let complaints = prev.complaints;
      let riskAssessments = prev.riskAssessments;
      let notices = prev.notices;
      const reportBriefs = { ...prev.reportBriefs };
      let changed = false;

      for (const job of updates) {
        // Merge extracted indicators uniquely
        const existingKeys = new Set(
          indicators
            .filter((i) => i.caseId === job.caseId)
            .map((i) => `${i.type}:${i.value.toLowerCase()}`)
        );
        const newRaw = job.extractedIndicators.filter(
          (i) => !existingKeys.has(`${i.type}:${i.value.toLowerCase()}`)
        );
        if (newRaw.length > 0) {
          const mapped = mapRawToIndicators(
            newRaw,
            job.caseId,
            job.startedAt.slice(0, 10),
            newRaw[0].source || 'Deterministic Parser',
            indicators.length + 1
          );
          indicators = [...mapped, ...indicators];
          changed = true;
        }

        // Update risk score & severity when Stage 6 produced a real calculation
        if (job.riskResult) {
          const { calculatedScore, calculatedSeverity, factors, aiSummary } = job.riskResult;
          complaints = complaints.map((c) =>
            c.id === job.caseId
              ? {
                  ...c,
                  riskScore: calculatedScore,
                  severity: calculatedSeverity,
                  status:
                    job.status === 'Requires human review'
                      ? 'Awaiting Review'
                      : job.status === 'Completed'
                        ? 'Under Investigation'
                        : c.status,
                }
              : c
          );
          const riskRec: RiskAssessmentRecord = {
            caseId: job.caseId,
            factors,
            calculatedScore,
            calculatedSeverity,
            assessedBy: `${job.investigator.fullName} (Job ${job.jobId})`,
            assessedAt: nowTimestamp(),
          };
          riskAssessments = riskAssessments.some((r) => r.caseId === job.caseId)
            ? riskAssessments.map((r) => (r.caseId === job.caseId ? riskRec : r))
            : [riskRec, ...riskAssessments];
          if (aiSummary) {
            reportBriefs[job.caseId] = aiSummary;
          }
          changed = true;
        }

        // Sync drafted Section 79 notice if created by Stage 7
        if (
          job.noticeDraft &&
          !notices.some((n) => n.referenceNumber === job.noticeDraft?.referenceNumber)
        ) {
          const createdNotice: Section79Notice = {
            id: `NTC-${job.jobId.slice(-4)}`,
            caseId: job.caseId,
            referenceNumber: job.noticeDraft.referenceNumber,
            intermediaryName: job.noticeDraft.intermediaryName,
            intermediaryEmail: 'nodal@intermediary.example',
            intermediaryType: 'Domain Registrar',
            targetUrls: job.noticeDraft.targetUrls,
            legalGrounds: `Findings from background investigation ${job.jobId} assigned to ${job.investigator.fullName}.`,
            complianceHours: job.noticeDraft.complianceHours,
            issuingOfficer: `${job.investigator.fullName}, ${job.investigator.designation}`,
            issuingUnit: `${job.investigator.station}, ${job.investigator.district}`,
            status: 'Under Review',
            createdAt: nowTimestamp(),
            updatedAt: nowTimestamp(),
            body: job.noticeDraft.body,
          };
          notices = [createdNotice, ...notices];
          changed = true;
        }
      }

      if (!changed) return prev;
      return {
        ...prev,
        complaints,
        indicators,
        riskAssessments,
        notices,
        reportBriefs,
      };
    });
  }, []);

  // Poll backend jobs independent of active page/module
  const fetchJobs = useCallback(async () => {
    try {
      const res = await fetch(withDataMode('/api/jobs', dataMode, activeDbId));
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.jobs)) {
        setJobs(data.jobs);
        syncJobsIntoAppState(data.jobs);
        if (
          data.jobs.some(
            (j: InvestigationJob) => j.status === 'Running' || j.status === 'Queued'
          )
        ) {
          setStatusBarOpen(true);
        }
      }
      if (data.domainCache) {
        setDomainCache(data.domainCache);
      }
    } catch {
      // Transient polling errors ignored quietly
    }
  }, [dataMode, activeDbId, syncJobsIntoAppState]);

  const combinedEvidence = useMemo(() => {
    const ids = new Set(serverEvidence.map((e) => e.id));
    return [...serverEvidence, ...state.evidence.filter((e) => !ids.has(e.id))];
  }, [serverEvidence, state.evidence]);

  const hasActiveJobs = useMemo(
    () => jobs.some((j) => j.status === 'Running' || j.status === 'Queued'),
    [jobs]
  );

  useEffect(() => {
    if (!hasActiveJobs) return;
    const timer = window.setInterval(fetchJobs, 1200);
    return () => window.clearInterval(timer);
  }, [hasActiveJobs, fetchJobs]);

  const handleSaveInvestigator = (profile: InvestigatorProfile) => {
    fetch(withDataMode('/api/db/investigator', dataMode, activeDbId), {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ profile, dbId: activeDbId }),
    }).catch(() => {});
    setState((prev) => ({
      ...prev,
      investigator: profile,
      auditLogs: [
        buildAuditEntry(
          'Complaint Registered',
          `Investigator profile ${prev.investigator ? 'updated' : 'registered'}: ${profile.fullName} (${profile.designation}, ${profile.station}, Ref: ${profile.referenceNumber}).`,
          undefined,
          profile
        ),
        ...prev.auditLogs,
      ],
    }));
    setInvestigatorModalOpen(false);
    setInvestigatorReason(undefined);
  };

  const handleStartBackgroundJob = async (
    caseId: string,
    requestedStages: number[]
  ): Promise<{ job?: InvestigationJob; deduplicated?: boolean; error?: string }> => {
    if (!state.investigator) {
      setInvestigatorReason(
        'Register your Investigator Profile before starting an investigation.'
      );
      setInvestigatorModalOpen(true);
      return { error: 'Investigator registration required.' };
    }

    const complaint = state.complaints.find((c) => c.id === caseId);
    if (!complaint) return { error: 'Selected complaint was not found in database.' };

    try {
      const response = await fetch(withDataMode('/api/jobs/start', dataMode, activeDbId), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          dataMode,
          dbId: activeDbId,
          caseId: complaint.id,
          caseTitle: complaint.title,
          caseCategory: complaint.category,
          amountInr: complaint.amountInr,
          narrative: complaint.narrative,
          investigator: state.investigator,
          existingIndicators: state.indicators.map((i) => ({
            caseId: i.caseId,
            type: i.type,
            value: i.value,
          })),
          existingDomains: state.domains.map((d) => ({
            domain: d.domain,
            ipAddress: d.ipAddress,
            registrar: d.registrar,
            caseIds: d.caseIds,
          })),
          requestedStages,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        return { error: data.error || 'Could not start background investigation.' };
      }

      const job: InvestigationJob = data.job;
      setSelectedJobId(job.jobId);
      setStatusBarOpen(true);
      setJobs((prev) => {
        const exists = prev.some((j) => j.jobId === job.jobId);
        return exists
          ? prev.map((j) => (j.jobId === job.jobId ? job : j))
          : [job, ...prev];
      });
      if (!data.deduplicated) {
        setState((prev) => ({
          ...prev,
          auditLogs: [
            buildAuditEntry(
              'AI Investigation',
              `Started persistent background job ${job.jobId} for ${job.caseId} (Stages: ${requestedStages.join(', ')}).`,
              job.caseId,
              prev.investigator
            ),
            ...prev.auditLogs,
          ],
        }));
      }
      // Schedule immediate refresh to capture fast deterministic stages
      window.setTimeout(fetchJobs, 250);
      return { job, deduplicated: Boolean(data.deduplicated) };
    } catch {
      return { error: 'Network error reaching the background job service.' };
    }
  };

  const handleResumeJob = async (
    jobId: string,
    acceptDeterministicRisk = false
  ) => {
    const targetJob = jobs.find((j) => j.jobId === jobId);
    const complaint = state.complaints.find((c) => c.id === targetJob?.caseId);
    try {
      const response = await fetch(
        withDataMode(`/api/jobs/${encodeURIComponent(jobId)}/resume`, dataMode, activeDbId),
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            acceptDeterministicRisk,
            narrative: complaint?.narrative,
            dbId: activeDbId,
          }),
        }
      );
      if (!response.ok) return;
      const data = await response.json();
      if (data.job) {
        setJobs((prev) => prev.map((j) => (j.jobId === jobId ? data.job : j)));
        setStatusBarOpen(true);
        setState((prev) => ({
          ...prev,
          auditLogs: [
            buildAuditEntry(
              'AI Investigation',
              acceptDeterministicRisk
                ? `Accepted deterministic risk score and resumed job ${jobId}.`
                : `Resumed failed background job ${jobId} from last incomplete stage.`,
              data.job.caseId,
              prev.investigator
            ),
            ...prev.auditLogs,
          ],
        }));
        window.setTimeout(fetchJobs, 300);
      }
    } catch {
      // Ignore transient failure
    }
  };

  const handleReviewStage = async (
    jobId: string,
    order: number,
    decision: 'approve' | 'flag',
    note: string
  ) => {
    if (!state.investigator) {
      setInvestigatorReason('Register your Investigator Profile before signing off on investigation stages.');
      setInvestigatorModalOpen(true);
      return;
    }
    try {
      const response = await fetch(
        withDataMode(
          `/api/jobs/${encodeURIComponent(jobId)}/stages/${order}/review`,
          dataMode,
          activeDbId
        ),
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            decision,
            reviewer: state.investigator,
            note,
            dbId: activeDbId,
          }),
        }
      );
      if (!response.ok) return;
      const data = await response.json();
      if (data.job) {
        setJobs((prev) => prev.map((j) => (j.jobId === jobId ? data.job : j)));
        syncJobsIntoAppState([data.job]);
        setState((prev) => ({
          ...prev,
          auditLogs: [
            buildAuditEntry(
              'Human Review Decision',
              `${decision === 'approve' ? 'Approved' : 'Flagged'} Stage ${order} on job ${jobId}${
                note.trim() ? ` — ${note.trim()}` : '.'
              }`,
              data.job.caseId,
              prev.investigator
            ),
            ...prev.auditLogs,
          ],
        }));
      }
    } catch {
      // Ignore transient failure
    }
  };

  const indicatorCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const ind of state.indicators) {
      counts[ind.caseId] = (counts[ind.caseId] || 0) + 1;
    }
    return counts;
  }, [state.indicators]);

  const pendingReviewCount = useMemo(() => {
    return jobs.filter((j) => j.status === 'Requires human review').length;
  }, [jobs]);

  const handleRegisterComplaint = (payload: {
    title: string;
    category: Complaint['category'];
    complainant: string;
    station: string;
    amountInr: number;
    narrative: string;
    sourceFile?: string;
  }): Complaint => {
    const nextNum = nextCaseNumber(state.complaints);
    const caseId = `CT-2026-${String(nextNum).padStart(4, '0')}`;
    const rawIocs = extractIndicators(payload.narrative);
    const newIndicators = mapRawToIndicators(
      rawIocs,
      caseId,
      nowTimestamp().slice(0, 10),
      'Deterministic Parser',
      1
    );

    const factors: RiskFactorInput = {
      domainAgeRisk: rawIocs.some((i) => i.type === 'Domain' || i.type === 'URL') ? 68 : 20,
      phishingSignalScore: /kyc|login|verify|otp|bank|bill|customs/i.test(payload.narrative)
        ? 76
        : 35,
      financialFraudScore:
        payload.amountInr >= 100000 ? 85 : payload.amountInr >= 25000 ? 60 : payload.amountInr > 0 ? 40 : 15,
      infrastructureOverlapScore: 30,
      multiVictimReportsScore: 35,
    };
    const riskResult = calculateRiskAssessment(factors);

    const newComplaint: Complaint = {
      id: caseId,
      title: payload.title,
      category: payload.category,
      complainant: payload.complainant,
      station: payload.station,
      reportedAt: nowTimestamp(),
      amountInr: payload.amountInr,
      status: 'Open',
      severity: riskResult.severity,
      riskScore: riskResult.score,
      assignedTo: state.investigator ? state.investigator.fullName : DEFAULT_ACTOR,
      narrative: payload.narrative,
      sourceFile: payload.sourceFile,
    };

    const newRisk: RiskAssessmentRecord = {
      caseId,
      factors,
      calculatedScore: riskResult.score,
      calculatedSeverity: riskResult.severity,
      assessedBy: state.investigator ? state.investigator.fullName : 'Deterministic Engine',
      assessedAt: nowTimestamp(),
    };

    const newWorkflow = createInitialWorkflow(caseId, newIndicators.length);

    setState((prev) => ({
      ...prev,
      complaints: [newComplaint, ...prev.complaints],
      indicators: [...newIndicators, ...prev.indicators],
      riskAssessments: [newRisk, ...prev.riskAssessments],
      workflows: [newWorkflow, ...prev.workflows],
      auditLogs: [
        buildAuditEntry(
          'Complaint Registered',
          `Registered ${caseId} (${payload.title}) with ${newIndicators.length} auto-extracted indicator(s).`,
          caseId,
          prev.investigator
        ),
        ...prev.auditLogs,
      ],
    }));
    setSelectedCaseId(caseId);
    return newComplaint;
  };

  const handleImportComplaints = (rows: NormalizedNcrpRow[], sourceFile: string): number => {
    if (!rows.length) return 0;
    let added = 0;
    setState((prev) => {
      const baseNum = nextCaseNumber(prev.complaints);
      const newComplaints: Complaint[] = [];
      const newIndicators: Indicator[] = [];
      const newRisks: RiskAssessmentRecord[] = [];
      const newWorkflows: CaseWorkflow[] = [];

      rows.forEach((row, idx) => {
        const caseId = `CT-2026-${String(baseNum + idx).padStart(4, '0')}`;
        const rawIocs = extractIndicators(`${row.title}\n${row.narrative}`);
        const mapped = mapRawToIndicators(
          rawIocs,
          caseId,
          nowTimestamp().slice(0, 10),
          'Deterministic Parser',
          newIndicators.length + 1
        );
        newIndicators.push(...mapped);

        const factors: RiskFactorInput = {
          domainAgeRisk: rawIocs.some((i) => i.type === 'Domain' || i.type === 'URL') ? 65 : 18,
          phishingSignalScore: /kyc|login|verify|otp|bank|bill|customs/i.test(row.narrative) ? 74 : 30,
          financialFraudScore:
            row.amountInr >= 100000 ? 85 : row.amountInr >= 25000 ? 60 : row.amountInr > 0 ? 40 : 15,
          infrastructureOverlapScore: 25,
          multiVictimReportsScore: 30,
        };
        const riskRes = calculateRiskAssessment(factors);
        newComplaints.push({
          id: caseId,
          title: row.title,
          category: row.category,
          complainant: row.complainant,
          station: row.station,
          reportedAt: row.reportedAt,
          amountInr: row.amountInr,
          status: 'Open',
          severity: riskRes.severity,
          riskScore: riskRes.score,
          assignedTo: prev.investigator ? prev.investigator.fullName : DEFAULT_ACTOR,
          narrative: row.narrative,
          sourceFile,
          ncrpAckNo: row.ncrpAckNo,
          crimeAdditionalInfo: row.crimeAdditionalInfo,
          suspectDetails: row.suspectDetails,
          stateName: row.stateName,
          districtName: row.districtName,
          sourcePlatform: row.sourcePlatform,
        });
        newRisks.push({
          caseId,
          factors,
          calculatedScore: riskRes.score,
          calculatedSeverity: riskRes.severity,
          assessedBy: prev.investigator ? prev.investigator.fullName : 'NCRP Bulk Importer',
          assessedAt: nowTimestamp(),
        });
        newWorkflows.push(createInitialWorkflow(caseId, mapped.length));
      });

      added = newComplaints.length;
      return {
        ...prev,
        complaints: [...newComplaints, ...prev.complaints],
        indicators: [...newIndicators, ...prev.indicators],
        riskAssessments: [...newRisks, ...prev.riskAssessments],
        workflows: [...newWorkflows, ...prev.workflows],
        auditLogs: [
          buildAuditEntry(
            'Complaint Registered',
            `Imported ${newComplaints.length} NCRP complaint(s) from ${sourceFile} with ${newIndicators.length} auto-extracted indicator(s).`,
            newComplaints[0]?.id,
            prev.investigator
          ),
          ...prev.auditLogs,
        ],
      };
    });
    return added;
  };

  const handleUpdateComplaintStatus = (caseId: string, status: ComplaintStatus) => {
    setState((prev) => ({
      ...prev,
      complaints: prev.complaints.map((c) =>
        c.id === caseId ? { ...c, status } : c
      ),
      auditLogs: [
        buildAuditEntry(
          'Complaint Registered',
          `Updated complaint status for ${caseId} to ${status}.`,
          caseId,
          prev.investigator
        ),
        ...prev.auditLogs,
      ],
    }));
  };

  const handleAddIndicators = (
    caseId: string,
    raw: Array<{ type: IndicatorType; value: string; confidence: 'High' | 'Medium' | 'Low' }>,
    source: Indicator['source']
  ): number => {
    let added = 0;
    setState((prev) => {
      const existingKeys = new Set(
        prev.indicators
          .filter((i) => i.caseId === caseId)
          .map((i) => `${i.type}:${i.value.toLowerCase()}`)
      );
      const uniqueNew = raw.filter(
        (r) => !existingKeys.has(`${r.type}:${r.value.toLowerCase()}`)
      );
      added = uniqueNew.length;
      if (added === 0) return prev;
      const mapped = mapRawToIndicators(
        uniqueNew,
        caseId,
        nowTimestamp().slice(0, 10),
        source,
        prev.indicators.length + 1
      );
      return {
        ...prev,
        indicators: [...mapped, ...prev.indicators],
        auditLogs: [
          buildAuditEntry(
            'Indicator Extracted',
            `Added ${mapped.length} indicator(s) to ${caseId} via ${source}.`,
            caseId,
            prev.investigator
          ),
          ...prev.auditLogs,
        ],
      };
    });
    return added;
  };

  const handleUpdateIndicatorStatus = (id: string, status: Indicator['status']) => {
    setState((prev) => ({
      ...prev,
      indicators: prev.indicators.map((i) => (i.id === id ? { ...i, status } : i)),
    }));
  };

  const handleUpdateDomainStatus = (id: string, status: DomainRecord['status']) => {
    setState((prev) => ({
      ...prev,
      domains: prev.domains.map((d) => (d.id === id ? { ...d, status } : d)),
    }));
  };

  const handleAddInspection = (record: WebsiteInspectionRecord) => {
    setState((prev) => {
      const exists = prev.inspections.some((i) => i.id === record.id);
      const next = exists
        ? prev.inspections.map((i) => (i.id === record.id ? record : i))
        : [record, ...prev.inspections];
      return {
        ...prev,
        inspections: next,
        auditLogs: [
          buildAuditEntry(
            'Website Inspected',
            `Inspected ${record.domain} (${record.verdict}, ${record.score}/100).`,
            record.caseId,
            prev.investigator
          ),
          ...prev.auditLogs,
        ],
      };
    });
  };

  const handleSaveRiskAssessment = (
    record: RiskAssessmentRecord,
    updatedScore: number,
    updatedSeverity: SeverityLevel
  ) => {
    setState((prev) => ({
      ...prev,
      riskAssessments: prev.riskAssessments.map((r) =>
        r.caseId === record.caseId ? record : r
      ),
      complaints: prev.complaints.map((c) =>
        c.id === record.caseId
          ? { ...c, riskScore: updatedScore, severity: updatedSeverity }
          : c
      ),
      auditLogs: [
        buildAuditEntry(
          record.overrideScore !== undefined ? 'Risk Override' : 'AI Investigation',
          `Updated risk score for ${record.caseId} to ${updatedScore}/100 (${updatedSeverity})${
            record.overrideReason ? ` — ${record.overrideReason}` : ''
          }.`,
          record.caseId,
          prev.investigator
        ),
        ...prev.auditLogs,
      ],
    }));
  };

  const handleAddEvidence = (item: EvidenceItem) => {
    const attributed: EvidenceItem = {
      ...item,
      collectedBy: state.investigator ? state.investigator.fullName : item.collectedBy,
    };
    setState((prev) => ({
      ...prev,
      evidence: [attributed, ...prev.evidence],
      auditLogs: [
        buildAuditEntry(
          'Evidence Uploaded',
          `Uploaded ${attributed.fileName} (${attributed.id}) with SHA-256 ${attributed.sha256.slice(0, 12)}….`,
          attributed.caseId,
          prev.investigator
        ),
        ...prev.auditLogs,
      ],
    }));
  };

  const handleVerifyEvidence = (id: string) => {
    setState((prev) => {
      const target = prev.evidence.find((e) => e.id === id);
      return {
        ...prev,
        evidence: prev.evidence.map((e) =>
          e.id === id
            ? { ...e, custodyStatus: 'Sealed', verifiedAt: nowTimestamp() }
            : e
        ),
        auditLogs: [
          buildAuditEntry(
            'Evidence Verified',
            `Verified and sealed evidence ${id} (${target?.fileName || ''}).`,
            target?.caseId,
            prev.investigator
          ),
          ...prev.auditLogs,
        ],
      };
    });
  };

  const handleAddMonitor = (item: MonitoredWebsite) => {
    setState((prev) => ({
      ...prev,
      watchlist: [item, ...prev.watchlist],
      auditLogs: [
        buildAuditEntry(
          'Monitoring Updated',
          `Added ${item.domain} to watchlist (${item.cadence}).`,
          item.caseId,
          prev.investigator
        ),
        ...prev.auditLogs,
      ],
    }));
  };

  const handleUpdateMonitor = (id: string, patch: Partial<MonitoredWebsite>) => {
    setState((prev) => ({
      ...prev,
      watchlist: prev.watchlist.map((w) => (w.id === id ? { ...w, ...patch } : w)),
    }));
  };

  const handleAddNotice = (notice: Section79Notice) => {
    const attributed: Section79Notice = {
      ...notice,
      issuingOfficer: state.investigator
        ? `${state.investigator.fullName}, ${state.investigator.designation}`
        : notice.issuingOfficer,
      issuingUnit: state.investigator
        ? `${state.investigator.station}, ${state.investigator.district}`
        : notice.issuingUnit,
    };
    setState((prev) => ({
      ...prev,
      notices: [attributed, ...prev.notices],
      auditLogs: [
        buildAuditEntry(
          'Notice Drafted',
          `Drafted Section 79(3)(b) notice ${attributed.referenceNumber} for ${attributed.intermediaryName}.`,
          attributed.caseId,
          prev.investigator
        ),
        ...prev.auditLogs,
      ],
    }));
  };

  const handleUpdateNotice = (
    id: string,
    patch: Partial<Section79Notice>,
    auditMsg?: string
  ) => {
    setState((prev) => {
      const target = prev.notices.find((n) => n.id === id);
      return {
        ...prev,
        notices: prev.notices.map((n) => (n.id === id ? { ...n, ...patch } : n)),
        auditLogs: auditMsg
          ? [
              buildAuditEntry(
                'Notice Status Updated',
                auditMsg,
                target?.caseId,
                prev.investigator
              ),
              ...prev.auditLogs,
            ]
          : prev.auditLogs,
      };
    });
  };

  const handleSaveBrief = (caseId: string, brief: string) => {
    setState((prev) => ({
      ...prev,
      reportBriefs: { ...prev.reportBriefs, [caseId]: brief },
      auditLogs: [
        buildAuditEntry(
          'Report Generated',
          `Generated executive investigation brief for ${caseId}.`,
          caseId,
          prev.investigator
        ),
        ...prev.auditLogs,
      ],
    }));
  };

  const handleExportAudit = (summary: string) => {
    setState((prev) => ({
      ...prev,
      auditLogs: [
        buildAuditEntry('Data Exported', summary, undefined, prev.investigator),
        ...prev.auditLogs,
      ],
    }));
  };

  const renderView = () => {
    switch (activeModule) {
      case 'dashboard':
        return (
          <DashboardView
            state={{ ...state, evidence: combinedEvidence }}
            blacklist={blacklist}
            jobs={jobs}
            onNavigate={setActiveModule}
            onSelectCase={setSelectedCaseId}
            onOpenNewComplaint={() => {
              setOpenUploadOnComplaints(true);
              setActiveModule('complaints');
            }}
          />
        );
      case 'complaints':
        return (
          <ComplaintsView
            complaints={state.complaints}
            indicatorCounts={indicatorCounts}
            onRegisterComplaint={handleRegisterComplaint}
            onImportComplaints={handleImportComplaints}
            onUpdateStatus={handleUpdateComplaintStatus}
            onOpenInvestigation={(caseId) => {
              setSelectedCaseId(caseId);
              const existing = jobs.find((j) => j.caseId === caseId);
              setSelectedJobId(existing?.jobId || null);
              setActiveModule('ai-investigation');
            }}
            onNavigate={setActiveModule}
            showUploadModalInitially={openUploadOnComplaints}
            onCloseInitialUpload={() => setOpenUploadOnComplaints(false)}
            onExportAudit={handleExportAudit}
          />
        );
      case 'ai-investigation':
        return (
          <AIInvestigationView
            complaints={state.complaints}
            workflows={state.workflows}
            jobs={jobs}
            domainCache={domainCache}
            investigator={state.investigator}
            selectedCaseId={selectedCaseId}
            selectedJobId={selectedJobId}
            onSelectCase={setSelectedCaseId}
            onSelectJob={setSelectedJobId}
            onRequestInvestigatorRegistration={(reason) => {
              setInvestigatorReason(reason);
              setInvestigatorModalOpen(true);
            }}
            onStartJob={handleStartBackgroundJob}
            onResumeJob={handleResumeJob}
            onReviewStage={handleReviewStage}
          />
        );
      case 'indicator-extraction':
        return (
          <IndicatorExtractionView
            complaints={state.complaints}
            indicators={state.indicators}
            onAddIndicators={handleAddIndicators}
            onUpdateIndicatorStatus={handleUpdateIndicatorStatus}
            onExportAudit={handleExportAudit}
          />
        );
      case 'domain-intelligence':
        return (
          <DomainIntelligenceView
            domains={state.domains}
            blacklist={blacklist}
            investigatorName={state.investigator?.fullName}
            onRefreshBlacklist={fetchBlacklist}
            onUpdateDomainStatus={handleUpdateDomainStatus}
          />
        );
      case 'website-inspection':
        return (
          <WebsiteInspectionView
            complaints={state.complaints}
            inspections={state.inspections}
            jobs={jobs}
            investigatorName={state.investigator?.fullName}
            onAddInspection={(record) => {
              handleAddInspection(record);
              if (record.screenshotEvidenceId) {
                fetchServerEvidence();
              }
            }}
          />
        );
      case 'connection-detection':
        return (
          <ConnectionDetectionView
            complaints={state.complaints}
            domains={state.domains}
            indicators={state.indicators}
            inspections={state.inspections}
          />
        );
      case 'risk-assessment':
        return (
          <RiskAssessmentView
            complaints={state.complaints}
            riskAssessments={state.riskAssessments}
            inspections={state.inspections}
            domains={state.domains}
            blacklist={blacklist}
            investigatorName={state.investigator?.fullName}
            onSaveRiskAssessment={handleSaveRiskAssessment}
          />
        );
      case 'evidence-management':
        return (
          <EvidenceManagementView
            complaints={state.complaints}
            evidence={combinedEvidence}
            jobs={jobs}
            investigatorName={state.investigator?.fullName}
            onRefreshEvidence={fetchServerEvidence}
            onAddEvidence={handleAddEvidence}
            onVerifyEvidence={handleVerifyEvidence}
            onAudit={(msg, caseId) => {
              setState((prev) => ({
                ...prev,
                auditLogs: [
                  buildAuditEntry('Evidence Verified', msg, caseId, prev.investigator),
                  ...prev.auditLogs,
                ],
              }));
            }}
          />
        );
      case 'website-monitoring':
        return (
          <WebsiteMonitoringView
            complaints={state.complaints}
            watchlist={monitoringMeta.items.length > 0 ? monitoringMeta.items : state.watchlist}
            schedulerRunning={monitoringMeta.schedulerRunning}
            lastTickAt={monitoringMeta.lastTickAt}
            onRefreshMonitoring={fetchMonitoring}
            onAddMonitor={handleAddMonitor}
            onUpdateMonitor={handleUpdateMonitor}
          />
        );
      case 'investigation-reports':
        return (
          <InvestigationReportsView
            state={{
              ...state,
              evidence: combinedEvidence,
              watchlist: monitoringMeta.items.length > 0 ? monitoringMeta.items : state.watchlist,
            }}
            blacklist={blacklist}
            jobs={jobs}
            selectedCaseId={selectedCaseId}
            onSelectCase={setSelectedCaseId}
            onSaveBrief={handleSaveBrief}
            onExportAudit={handleExportAudit}
          />
        );
      case 'section-79-notices':
        return (
          <Section79NoticesView
            complaints={state.complaints}
            indicators={state.indicators}
            notices={state.notices}
            investigatorName={state.investigator?.fullName}
            investigatorUnit={
              state.investigator
                ? `${state.investigator.station}, ${state.investigator.district}`
                : undefined
            }
            onAddNotice={handleAddNotice}
            onUpdateNotice={handleUpdateNotice}
          />
        );
      case 'audit-logs':
        return (
          <AuditLogsView
            logs={state.auditLogs}
            onExportAudit={handleExportAudit}
          />
        );
      default:
        return null;
    }
  };

  return (
    <div className="min-h-screen flex bg-[#F5F7FA] text-[#263445]">
      <Sidebar
        active={activeModule}
        onSelect={setActiveModule}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        pendingReviewCount={pendingReviewCount}
      />
      <div className="flex-1 flex flex-col min-w-0">
        <TopHeader
          activeModule={activeModule}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          investigator={state.investigator}
          onOpenInvestigatorModal={() => {
            setInvestigatorReason(undefined);
            setInvestigatorModalOpen(true);
          }}
          jobs={jobs}
          onToggleStatusBar={() => setStatusBarOpen((o) => !o)}
          statusBarOpen={statusBarOpen}
          dataMode={dataMode}
          onSwitchDataMode={handleSwitchDataMode}
          databases={databases}
          activeDatabaseId={activeDbId}
          onSwitchDatabase={handleSwitchDatabase}
          dbLabel={dbPathLabel}
        />
        {activeDbId !== 'default' && (
          <div className="bg-[#EEF3F8] border-b border-[#C9D9E8] px-4 sm:px-6 lg:px-8 py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5 sm:gap-4 text-xs text-[#183153] no-print">
            <div className="flex-1 min-w-0 leading-relaxed">
              <strong className="font-semibold">
                {databases.find((d) => d.id === activeDbId)?.label || 'Public Case Archive'}
              </strong>{' '}
              — SQLite file{' '}
              <span className="font-mono text-[#356A9A]">
                {databases.find((d) => d.id === activeDbId)?.path || `data/${activeDbId}.db`}
              </span>
              . Verified publicly documented cases; no fabricated contact indicators.
            </div>
            <button
              type="button"
              onClick={() => handleSwitchDatabase('default')}
              className="self-start sm:self-auto px-3 py-1 rounded border border-[#B5C8DC] bg-white text-[#183153] font-medium hover:bg-[#F5F7FA] cursor-pointer whitespace-nowrap shrink-0"
            >
              Return to Live DB
            </button>
          </div>
        )}
        {activeDbId === 'default' && dataMode === 'test' && (
          <div className="bg-[#FDF5E6] border-b border-[#E6C78A] px-4 sm:px-6 lg:px-8 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs text-[#8F5A0B] no-print">
            <div className="min-w-0">
              <strong className="font-semibold">Isolated Test Mode</strong> — Records created or loaded here are tagged <span className="font-mono">[SYNTHETIC TEST]</span> and never enter the Live DB.
              {testBannerMessage && <span className="ml-2 text-[#263445]">{testBannerMessage}</span>}
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={testActionBusy}
                onClick={handleLoadTestFixture}
                className="px-2.5 py-1 rounded border border-[#D69E2E] bg-white text-[#8F5A0B] font-medium hover:bg-[#FEFBF3] cursor-pointer disabled:opacity-60"
              >
                Load Synthetic Test Fixture
              </button>
              <button
                type="button"
                disabled={testActionBusy}
                onClick={handlePurgeTestData}
                className="px-2.5 py-1 rounded border border-[#E5B8B8] bg-white text-[#9B2C2C] font-medium hover:bg-[#FBECEC] cursor-pointer disabled:opacity-60"
              >
                Purge All Test Records
              </button>
            </div>
          </div>
        )}
        <InvestigationStatusBar
          jobs={jobs}
          selectedJobId={selectedJobId}
          visible={statusBarOpen}
          onDismiss={() => setStatusBarOpen(false)}
          onOpenJob={(job) => {
            setSelectedCaseId(job.caseId);
            setSelectedJobId(job.jobId);
            setActiveModule('ai-investigation');
          }}
          onResumeJob={(jobId) => handleResumeJob(jobId, false)}
        />
        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {loadingDb ? (
            <div className="ct-card p-10 text-center text-sm text-[#52677F]">
              Loading persistent SQLite workspace (
              {activeDbId === 'default'
                ? dataMode === 'test'
                  ? 'Test Mode'
                  : 'Live DB'
                : databases.find((d) => d.id === activeDbId)?.shortLabel || activeDbId}
              )...
            </div>
          ) : dbError ? (
            <div className="ct-card p-8 text-center space-y-2 border-[#E5B8B8] bg-[#FBECEC]">
              <h2 className="text-base font-semibold text-[#9B2C2C]">Database Service Unavailable</h2>
              <p className="text-sm text-[#263445]">{dbError}</p>
            </div>
          ) : (
            renderView()
          )}
        </main>
      </div>

      <InvestigatorRegistrationModal
        open={investigatorModalOpen}
        existingProfile={state.investigator}
        reasonMessage={investigatorReason}
        onClose={() => {
          setInvestigatorModalOpen(false);
          setInvestigatorReason(undefined);
        }}
        onSave={handleSaveInvestigator}
      />
    </div>
  );
}
