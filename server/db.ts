import fs from 'fs';
import path from 'path';
import { AsyncLocalStorage } from 'node:async_hooks';
import { DatabaseSync } from 'node:sqlite';
import type {
  AppState,
  AuditLogEntry,
  BlacklistEntry,
  Complaint,
  DomainCacheSummary,
  DomainRecord,
  EvidenceItem,
  Indicator,
  InvestigationJob,
  InvestigatorProfile,
  MonitoredWebsite,
  RiskAssessmentRecord,
  Section79Notice,
  WebsiteInspectionRecord,
} from '../src/types/cybertrace';

export type DataMode = 'production' | 'test';
export type DatabaseId = 'default' | 'banking_fraud' | 'digital_arrest' | 'infra_ransomware';

export interface DatabaseRegistryEntry {
  id: DatabaseId;
  label: string;
  shortLabel: string;
  fileName: string;
  description: string;
  isArchive: boolean;
}

export const DB_REGISTRY: Record<DatabaseId, DatabaseRegistryEntry> = {
  default: {
    id: 'default',
    label: 'Live DB (Operational)',
    shortLabel: 'Live DB',
    fileName: 'cybertrace.db',
    description: 'Primary empty operational SQLite database for uploaded NCRP complaints.',
    isArchive: false,
  },
  banking_fraud: {
    id: 'banking_fraud',
    label: 'Banking & Financial Fraud Archive',
    shortLabel: 'Banking Fraud DB',
    fileName: 'banking_fraud.db',
    description: 'Publicly documented banking, SWIFT, and digital-asset heist cases (Cosmos Bank, Union Bank, WazirX).',
    isArchive: true,
  },
  digital_arrest: {
    id: 'digital_arrest',
    label: 'Digital Arrest & Impersonation Archive',
    shortLabel: 'Digital Arrest DB',
    fileName: 'digital_arrest.db',
    description: 'Publicly documented digital arrest and tech-support impersonation cases (SP Oswal, CBI Operation Chakra-II).',
    isArchive: true,
  },
  infra_ransomware: {
    id: 'infra_ransomware',
    label: 'Critical Infra & Data Breach Archive',
    shortLabel: 'Infra & Breach DB',
    fileName: 'infra_ransomware.db',
    description: 'Publicly documented ransomware, network intrusion, and data breach cases (AIIMS Delhi, Kudankulam NPP, BigBasket).',
    isArchive: true,
  },
};

export const DATABASE_IDS: DatabaseId[] = [
  'default',
  'banking_fraud',
  'digital_arrest',
  'infra_ransomware',
];

const DATA_DIR = path.resolve(process.cwd(), 'data');
const EVIDENCE_DIR = path.join(DATA_DIR, 'evidence-files');
const SCREENSHOT_DIR = path.join(DATA_DIR, 'screenshots');

const dbInstances = new Map<DatabaseId, DatabaseSync>();
const dbContext = new AsyncLocalStorage<DatabaseId>();

export function normalizeDataMode(raw: unknown): DataMode {
  return String(raw || '').toLowerCase() === 'test' ? 'test' : 'production';
}

export function normalizeDatabaseId(raw: unknown): DatabaseId {
  const val = String(raw || '').trim().toLowerCase();
  if (val === 'banking_fraud' || val === 'digital_arrest' || val === 'infra_ransomware') {
    return val;
  }
  return 'default';
}

export function getActiveDatabaseId(): DatabaseId {
  return dbContext.getStore() ?? 'default';
}

export function runWithDatabase<T>(dbId: DatabaseId, fn: () => T): T {
  return dbContext.run(normalizeDatabaseId(dbId), fn);
}

export function getDatabaseMeta(dbId: DatabaseId = getActiveDatabaseId()): DatabaseRegistryEntry {
  return DB_REGISTRY[normalizeDatabaseId(dbId)];
}

function initSchema(db: DatabaseSync): void {
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS complaints (
      id TEXT NOT NULL,
      data_mode TEXT NOT NULL DEFAULT 'production',
      ncrp_ack_no TEXT,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      complainant TEXT NOT NULL,
      station TEXT NOT NULL,
      amount_inr REAL NOT NULL DEFAULT 0,
      status TEXT NOT NULL,
      severity TEXT NOT NULL,
      risk_score REAL NOT NULL DEFAULT 0,
      reported_at TEXT NOT NULL,
      source_file_name TEXT,
      updated_at TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      PRIMARY KEY (id, data_mode)
    );

    CREATE TABLE IF NOT EXISTS indicators (
      id TEXT NOT NULL,
      data_mode TEXT NOT NULL DEFAULT 'production',
      case_id TEXT NOT NULL,
      type TEXT NOT NULL,
      value TEXT NOT NULL,
      source TEXT NOT NULL,
      first_seen TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      PRIMARY KEY (id, data_mode)
    );
    CREATE INDEX IF NOT EXISTS idx_indicators_mode_case ON indicators (data_mode, case_id);

    CREATE TABLE IF NOT EXISTS domains (
      id TEXT NOT NULL,
      data_mode TEXT NOT NULL DEFAULT 'production',
      domain TEXT NOT NULL,
      ip_address TEXT,
      last_queried TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      PRIMARY KEY (id, data_mode)
    );

    CREATE TABLE IF NOT EXISTS inspections (
      id TEXT NOT NULL,
      data_mode TEXT NOT NULL DEFAULT 'production',
      case_id TEXT NOT NULL,
      url TEXT NOT NULL,
      inspected_at TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      PRIMARY KEY (id, data_mode)
    );

    CREATE TABLE IF NOT EXISTS risk_assessments (
      case_id TEXT NOT NULL,
      data_mode TEXT NOT NULL DEFAULT 'production',
      updated_at TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      PRIMARY KEY (case_id, data_mode)
    );

    CREATE TABLE IF NOT EXISTS evidence (
      id TEXT NOT NULL,
      data_mode TEXT NOT NULL DEFAULT 'production',
      case_id TEXT NOT NULL,
      investigation_id TEXT,
      sha256 TEXT NOT NULL,
      stored_file_name TEXT,
      collected_at TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      PRIMARY KEY (id, data_mode)
    );

    CREATE TABLE IF NOT EXISTS notices (
      id TEXT NOT NULL,
      data_mode TEXT NOT NULL DEFAULT 'production',
      case_id TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      PRIMARY KEY (id, data_mode)
    );

    CREATE TABLE IF NOT EXISTS monitoring_sites (
      id TEXT NOT NULL,
      data_mode TEXT NOT NULL DEFAULT 'production',
      case_id TEXT NOT NULL,
      domain TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      PRIMARY KEY (id, data_mode)
    );

    CREATE TABLE IF NOT EXISTS blacklist (
      id TEXT NOT NULL,
      data_mode TEXT NOT NULL DEFAULT 'production',
      indicator TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      PRIMARY KEY (id, data_mode)
    );

    CREATE TABLE IF NOT EXISTS jobs (
      job_id TEXT NOT NULL,
      data_mode TEXT NOT NULL DEFAULT 'production',
      case_id TEXT NOT NULL,
      status TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      PRIMARY KEY (job_id, data_mode)
    );

    CREATE TABLE IF NOT EXISTS domain_cache (
      domain TEXT PRIMARY KEY,
      cached_at TEXT NOT NULL,
      raw_json TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT NOT NULL,
      data_mode TEXT NOT NULL DEFAULT 'production',
      timestamp TEXT NOT NULL,
      case_id TEXT,
      action TEXT NOT NULL,
      raw_json TEXT NOT NULL,
      PRIMARY KEY (id, data_mode)
    );

    CREATE TABLE IF NOT EXISTS investigator_profiles (
      id TEXT PRIMARY KEY,
      is_active INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL,
      raw_json TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);
}

export function getDb(explicitId?: DatabaseId): DatabaseSync {
  const id = normalizeDatabaseId(explicitId ?? getActiveDatabaseId());
  const existing = dbInstances.get(id);
  if (existing) return existing;

  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(EVIDENCE_DIR)) fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
  if (!fs.existsSync(SCREENSHOT_DIR)) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

  const entry = DB_REGISTRY[id];
  const resolved = path.resolve(DATA_DIR, entry.fileName);
  if (!resolved.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Refused SQLite database path outside data directory.');
  }

  const db = new DatabaseSync(resolved);
  initSchema(db);
  dbInstances.set(id, db);
  return db;
}

function parseJsonRows<T>(rows: Array<Record<string, unknown>>, col = 'raw_json'): T[] {
  const out: T[] = [];
  for (const row of rows) {
    try {
      out.push(JSON.parse(String(row[col])) as T);
    } catch {
      // Skip malformed row without crashing
    }
  }
  return out;
}

export function getMeta(key: string): string | null {
  const row = getDb().prepare('SELECT value FROM meta WHERE key = ?').get(key) as { value?: string } | undefined;
  return row?.value ?? null;
}

export function setMeta(key: string, value: string): void {
  getDb()
    .prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
    .run(key, value);
}

export function getActiveInvestigator(): InvestigatorProfile | null {
  const row = getDb()
    .prepare('SELECT raw_json FROM investigator_profiles WHERE is_active = 1 ORDER BY updated_at DESC LIMIT 1')
    .get() as { raw_json?: string } | undefined;
  if (!row?.raw_json) return null;
  try {
    return JSON.parse(row.raw_json) as InvestigatorProfile;
  } catch {
    return null;
  }
}

export function saveActiveInvestigator(profile: InvestigatorProfile | null): InvestigatorProfile | null {
  const db = getDb();
  db.prepare('UPDATE investigator_profiles SET is_active = 0').run();
  if (!profile) return null;
  const id = profile.referenceNumber.trim() || profile.fullName.trim() || 'active';
  db.prepare(
    `INSERT INTO investigator_profiles (id, is_active, updated_at, raw_json)
     VALUES (?, 1, ?, ?)
     ON CONFLICT(id) DO UPDATE SET is_active = 1, updated_at = excluded.updated_at, raw_json = excluded.raw_json`
  ).run(id, new Date().toISOString(), JSON.stringify(profile));
  return profile;
}

export function listComplaints(mode: DataMode): Complaint[] {
  const rows = getDb()
    .prepare('SELECT raw_json FROM complaints WHERE data_mode = ? ORDER BY updated_at DESC, rowid DESC')
    .all(mode) as Array<Record<string, unknown>>;
  return parseJsonRows<Complaint>(rows);
}

export function getComplaintById(mode: DataMode, id: string): Complaint | null {
  const row = getDb()
    .prepare('SELECT raw_json FROM complaints WHERE data_mode = ? AND id = ?')
    .get(mode, id) as { raw_json?: string } | undefined;
  if (!row?.raw_json) return null;
  try {
    return JSON.parse(row.raw_json) as Complaint;
  } catch {
    return null;
  }
}

export function upsertComplaint(mode: DataMode, c: Complaint): void {
  getDb()
    .prepare(
      `INSERT INTO complaints (id, data_mode, ncrp_ack_no, title, category, complainant, station, amount_inr, status, severity, risk_score, reported_at, source_file_name, updated_at, raw_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id, data_mode) DO UPDATE SET
         ncrp_ack_no = excluded.ncrp_ack_no,
         title = excluded.title,
         category = excluded.category,
         complainant = excluded.complainant,
         station = excluded.station,
         amount_inr = excluded.amount_inr,
         status = excluded.status,
         severity = excluded.severity,
         risk_score = excluded.risk_score,
         reported_at = excluded.reported_at,
         source_file_name = excluded.source_file_name,
         updated_at = excluded.updated_at,
         raw_json = excluded.raw_json`
    )
    .run(
      c.id,
      mode,
      c.ncrpAckNo ?? null,
      c.title,
      c.category,
      c.complainant,
      c.station,
      Number(c.amountInr) || 0,
      c.status,
      c.severity,
      Number(c.riskScore) || 0,
      c.reportedAt,
      (c as Complaint & { sourceFileName?: string }).sourceFileName ?? null,
      new Date().toISOString(),
      JSON.stringify(c)
    );
}

export function listIndicators(mode: DataMode): Indicator[] {
  const rows = getDb()
    .prepare('SELECT raw_json FROM indicators WHERE data_mode = ? ORDER BY rowid DESC')
    .all(mode) as Array<Record<string, unknown>>;
  return parseJsonRows<Indicator>(rows);
}

export function upsertIndicator(mode: DataMode, ind: Indicator): void {
  getDb()
    .prepare(
      `INSERT INTO indicators (id, data_mode, case_id, type, value, source, first_seen, raw_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id, data_mode) DO UPDATE SET
         case_id = excluded.case_id,
         type = excluded.type,
         value = excluded.value,
         source = excluded.source,
         first_seen = excluded.first_seen,
         raw_json = excluded.raw_json`
    )
    .run(ind.id, mode, ind.caseId, ind.type, ind.value, ind.source, ind.firstSeen, JSON.stringify(ind));
}

export function listDomains(mode: DataMode): DomainRecord[] {
  const rows = getDb()
    .prepare('SELECT raw_json FROM domains WHERE data_mode = ? ORDER BY last_queried DESC, rowid DESC')
    .all(mode) as Array<Record<string, unknown>>;
  return parseJsonRows<DomainRecord>(rows);
}

export function upsertDomain(mode: DataMode, d: DomainRecord): void {
  getDb()
    .prepare(
      `INSERT INTO domains (id, data_mode, domain, ip_address, last_queried, raw_json)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(id, data_mode) DO UPDATE SET
         domain = excluded.domain,
         ip_address = excluded.ip_address,
         last_queried = excluded.last_queried,
         raw_json = excluded.raw_json`
    )
    .run(d.id, mode, d.domain.toLowerCase(), d.ipAddress || '', d.lastQueried, JSON.stringify(d));
}

export function listInspections(mode: DataMode): WebsiteInspectionRecord[] {
  const rows = getDb()
    .prepare('SELECT raw_json FROM inspections WHERE data_mode = ? ORDER BY inspected_at DESC, rowid DESC')
    .all(mode) as Array<Record<string, unknown>>;
  return parseJsonRows<WebsiteInspectionRecord>(rows);
}

export function upsertInspection(mode: DataMode, ins: WebsiteInspectionRecord): void {
  getDb()
    .prepare(
      `INSERT INTO inspections (id, data_mode, case_id, url, inspected_at, raw_json)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(id, data_mode) DO UPDATE SET
         case_id = excluded.case_id,
         url = excluded.url,
         inspected_at = excluded.inspected_at,
         raw_json = excluded.raw_json`
    )
    .run(ins.id, mode, ins.caseId, ins.url, ins.inspectedAt, JSON.stringify(ins));
}

export function listRiskAssessments(mode: DataMode): RiskAssessmentRecord[] {
  const rows = getDb()
    .prepare('SELECT raw_json FROM risk_assessments WHERE data_mode = ? ORDER BY updated_at DESC')
    .all(mode) as Array<Record<string, unknown>>;
  return parseJsonRows<RiskAssessmentRecord>(rows);
}

export function upsertRiskAssessment(mode: DataMode, r: RiskAssessmentRecord): void {
  getDb()
    .prepare(
      `INSERT INTO risk_assessments (case_id, data_mode, updated_at, raw_json)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(case_id, data_mode) DO UPDATE SET
         updated_at = excluded.updated_at,
         raw_json = excluded.raw_json`
    )
    .run(r.caseId, mode, r.assessedAt || new Date().toISOString(), JSON.stringify(r));
}

export interface StoredEvidenceRow extends EvidenceItem {
  storedFileName?: string;
}

export function listEvidenceRows(mode: DataMode): StoredEvidenceRow[] {
  const rows = getDb()
    .prepare('SELECT raw_json, stored_file_name FROM evidence WHERE data_mode = ? ORDER BY collected_at DESC, rowid DESC')
    .all(mode) as Array<{ raw_json: string; stored_file_name?: string | null }>;
  const out: StoredEvidenceRow[] = [];
  for (const row of rows) {
    try {
      const parsed = JSON.parse(row.raw_json) as StoredEvidenceRow;
      if (row.stored_file_name) parsed.storedFileName = row.stored_file_name;
      out.push(parsed);
    } catch {
      // skip
    }
  }
  return out;
}

export function getEvidenceRow(mode: DataMode, id: string): StoredEvidenceRow | null {
  const row = getDb()
    .prepare('SELECT raw_json, stored_file_name FROM evidence WHERE data_mode = ? AND id = ?')
    .get(mode, id) as { raw_json?: string; stored_file_name?: string | null } | undefined;
  if (!row?.raw_json) return null;
  try {
    const parsed = JSON.parse(row.raw_json) as StoredEvidenceRow;
    if (row.stored_file_name) parsed.storedFileName = row.stored_file_name;
    return parsed;
  } catch {
    return null;
  }
}

export function upsertEvidenceRow(mode: DataMode, e: StoredEvidenceRow): void {
  const { storedFileName, ...pub } = e;
  getDb()
    .prepare(
      `INSERT INTO evidence (id, data_mode, case_id, investigation_id, sha256, stored_file_name, collected_at, raw_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id, data_mode) DO UPDATE SET
         case_id = excluded.case_id,
         investigation_id = excluded.investigation_id,
         sha256 = excluded.sha256,
         stored_file_name = excluded.stored_file_name,
         collected_at = excluded.collected_at,
         raw_json = excluded.raw_json`
    )
    .run(
      e.id,
      mode,
      e.caseId,
      e.investigationId ?? null,
      e.sha256,
      storedFileName ?? null,
      e.collectedAt,
      JSON.stringify(pub)
    );
}

export function listNotices(mode: DataMode): Section79Notice[] {
  const rows = getDb()
    .prepare('SELECT raw_json FROM notices WHERE data_mode = ? ORDER BY updated_at DESC, rowid DESC')
    .all(mode) as Array<Record<string, unknown>>;
  return parseJsonRows<Section79Notice>(rows);
}

export function upsertNotice(mode: DataMode, n: Section79Notice): void {
  getDb()
    .prepare(
      `INSERT INTO notices (id, data_mode, case_id, updated_at, raw_json)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(id, data_mode) DO UPDATE SET
         case_id = excluded.case_id,
         updated_at = excluded.updated_at,
         raw_json = excluded.raw_json`
    )
    .run(n.id, mode, n.caseId, n.updatedAt || new Date().toISOString(), JSON.stringify(n));
}

export function listMonitoringSites(mode: DataMode): MonitoredWebsite[] {
  const rows = getDb()
    .prepare('SELECT raw_json FROM monitoring_sites WHERE data_mode = ? ORDER BY rowid DESC')
    .all(mode) as Array<Record<string, unknown>>;
  return parseJsonRows<MonitoredWebsite>(rows);
}

export function upsertMonitoringSite(mode: DataMode, m: MonitoredWebsite): void {
  getDb()
    .prepare(
      `INSERT INTO monitoring_sites (id, data_mode, case_id, domain, raw_json)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(id, data_mode) DO UPDATE SET
         case_id = excluded.case_id,
         domain = excluded.domain,
         raw_json = excluded.raw_json`
    )
    .run(m.id, mode, m.caseId, m.domain.toLowerCase(), JSON.stringify(m));
}

export function listBlacklistRows(mode: DataMode): BlacklistEntry[] {
  const rows = getDb()
    .prepare('SELECT raw_json FROM blacklist WHERE data_mode = ? ORDER BY rowid DESC')
    .all(mode) as Array<Record<string, unknown>>;
  return parseJsonRows<BlacklistEntry>(rows);
}

export function upsertBlacklistRow(mode: DataMode, b: BlacklistEntry): void {
  getDb()
    .prepare(
      `INSERT INTO blacklist (id, data_mode, indicator, raw_json)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(id, data_mode) DO UPDATE SET
         indicator = excluded.indicator,
         raw_json = excluded.raw_json`
    )
    .run(b.id, mode, b.indicator.toLowerCase(), JSON.stringify(b));
}

export function deleteBlacklistRow(mode: DataMode, id: string): boolean {
  const res = getDb().prepare('DELETE FROM blacklist WHERE data_mode = ? AND id = ?').run(mode, id);
  return Number(res.changes) > 0;
}

export function listJobRows(mode: DataMode): InvestigationJob[] {
  const rows = getDb()
    .prepare('SELECT raw_json FROM jobs WHERE data_mode = ? ORDER BY updated_at DESC')
    .all(mode) as Array<Record<string, unknown>>;
  return parseJsonRows<InvestigationJob>(rows);
}

export function upsertJobRow(mode: DataMode, job: InvestigationJob): void {
  getDb()
    .prepare(
      `INSERT INTO jobs (job_id, data_mode, case_id, status, updated_at, raw_json)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(job_id, data_mode) DO UPDATE SET
         case_id = excluded.case_id,
         status = excluded.status,
         updated_at = excluded.updated_at,
         raw_json = excluded.raw_json`
    )
    .run(job.jobId, mode, job.caseId, job.status, job.updatedAt, JSON.stringify(job));
}

export function listAuditLogs(mode: DataMode): AuditLogEntry[] {
  const rows = getDb()
    .prepare('SELECT raw_json FROM audit_logs WHERE data_mode = ? ORDER BY timestamp DESC, rowid DESC LIMIT 500')
    .all(mode) as Array<Record<string, unknown>>;
  return parseJsonRows<AuditLogEntry>(rows);
}

export function insertAuditLog(mode: DataMode, entry: AuditLogEntry): void {
  getDb()
    .prepare(
      `INSERT INTO audit_logs (id, data_mode, timestamp, case_id, action, raw_json)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(id, data_mode) DO NOTHING`
    )
    .run(entry.id, mode, entry.timestamp, entry.caseId ?? null, entry.action, JSON.stringify(entry));
}

export function listAllDomainCache(): Record<string, unknown> {
  const rows = getDb().prepare('SELECT domain, raw_json FROM domain_cache').all() as Array<{
    domain: string;
    raw_json: string;
  }>;
  const out: Record<string, unknown> = {};
  for (const r of rows) {
    try {
      out[r.domain] = JSON.parse(r.raw_json);
    } catch {
      // skip
    }
  }
  return out;
}

export function upsertDomainCacheEntry(domain: string, cachedAt: string, entry: unknown): void {
  getDb()
    .prepare(
      `INSERT INTO domain_cache (domain, cached_at, raw_json)
       VALUES (?, ?, ?)
       ON CONFLICT(domain) DO UPDATE SET cached_at = excluded.cached_at, raw_json = excluded.raw_json`
    )
    .run(domain.toLowerCase(), cachedAt, JSON.stringify(entry));
}

export function getDomainCacheStats(): DomainCacheSummary {
  const row = getDb().prepare('SELECT COUNT(*) as cnt FROM domain_cache').get() as { cnt?: number };
  const hits = Number(getMeta('domain_cache_hits') || 0);
  return {
    totalCached: Number(row?.cnt || 0),
    cacheHits: hits,
    ttlHours: 24,
  };
}

export function incrementDomainCacheHits(): void {
  const current = Number(getMeta('domain_cache_hits') || 0);
  setMeta('domain_cache_hits', String(current + 1));
}

export function getDatabaseSummary(mode: DataMode, explicitId?: DatabaseId) {
  const id = normalizeDatabaseId(explicitId ?? getActiveDatabaseId());
  const meta = DB_REGISTRY[id];
  const db = getDb(id);
  const count = (table: string) =>
    Number((db.prepare(`SELECT COUNT(*) as cnt FROM ${table} WHERE data_mode = ?`).get(mode) as { cnt?: number })?.cnt || 0);
  return {
    engine: 'SQLite (WAL, persistent local file)',
    databaseId: meta.id,
    databaseLabel: meta.label,
    databaseShortLabel: meta.shortLabel,
    databaseFileName: meta.fileName,
    databasePath: `data/${meta.fileName}`,
    databaseDescription: meta.description,
    isArchive: meta.isArchive,
    dataMode: mode,
    productionComplaints: Number(
      (db.prepare(`SELECT COUNT(*) as cnt FROM complaints WHERE data_mode = 'production'`).get() as { cnt?: number })?.cnt || 0
    ),
    testComplaints: Number(
      (db.prepare(`SELECT COUNT(*) as cnt FROM complaints WHERE data_mode = 'test'`).get() as { cnt?: number })?.cnt || 0
    ),
    counts: {
      complaints: count('complaints'),
      indicators: count('indicators'),
      domains: count('domains'),
      inspections: count('inspections'),
      riskAssessments: count('risk_assessments'),
      evidence: count('evidence'),
      notices: count('notices'),
      monitoring: count('monitoring_sites'),
      blacklist: count('blacklist'),
      jobs: count('jobs'),
      auditLogs: count('audit_logs'),
    },
  };
}

export function listDatabases() {
  return DATABASE_IDS.map((id) => {
    const meta = DB_REGISTRY[id];
    const db = getDb(id);
    const prodCount = (table: string) =>
      Number((db.prepare(`SELECT COUNT(*) as cnt FROM ${table} WHERE data_mode = 'production'`).get() as { cnt?: number })?.cnt || 0);
    const testComplaints = Number(
      (db.prepare(`SELECT COUNT(*) as cnt FROM complaints WHERE data_mode = 'test'`).get() as { cnt?: number })?.cnt || 0
    );
    return {
      id: meta.id,
      label: meta.label,
      shortLabel: meta.shortLabel,
      fileName: meta.fileName,
      path: `data/${meta.fileName}`,
      description: meta.description,
      isArchive: meta.isArchive,
      counts: {
        complaints: prodCount('complaints'),
        testComplaints,
        indicators: prodCount('indicators'),
        riskAssessments: prodCount('risk_assessments'),
        jobs: prodCount('jobs'),
        auditLogs: prodCount('audit_logs'),
      },
    };
  });
}

export function loadWorkspaceSnapshot(mode: DataMode): {
  state: AppState;
  blacklist: BlacklistEntry[];
  jobs: InvestigationJob[];
  domainCache: DomainCacheSummary;
  dbSummary: ReturnType<typeof getDatabaseSummary>;
} {
  const complaints = listComplaints(mode);
  const indicators = listIndicators(mode);
  const domains = listDomains(mode);
  const inspections = listInspections(mode);
  const riskAssessments = listRiskAssessments(mode);
  const evidence = listEvidenceRows(mode).map(({ storedFileName: _s, ...pub }) => pub);
  const watchlist = listMonitoringSites(mode);
  const notices = listNotices(mode);
  const auditLogs = listAuditLogs(mode);
  const jobs = listJobRows(mode);
  const blacklist = listBlacklistRows(mode);
  const investigator = getActiveInvestigator();

  const workflows = jobs.map((j) => ({
    caseId: j.caseId,
    lastRunAt: j.updatedAt.slice(0, 16).replace('T', ' '),
    steps: j.stages
      .filter((s) => s.required)
      .map((s) => ({
        id: `${j.jobId}-${s.order}`,
        order: s.order,
        name: s.name,
        role: s.role,
        status: s.status === 'Skipped' ? 'Pending' : s.status,
        startedAt: s.startedAt?.slice(11, 19),
        completedAt: s.completedAt?.slice(11, 19),
        durationSec: s.durationMs ? Math.max(0.1, Number((s.durationMs / 1000).toFixed(1))) : undefined,
        summary: s.summary,
        findings: s.findings,
        reviewNote: s.reviewNote,
      })),
  }));

  return {
    state: {
      investigator,
      complaints,
      indicators,
      domains,
      inspections,
      workflows,
      riskAssessments,
      evidence,
      watchlist,
      notices,
      auditLogs,
      reportBriefs: {},
    },
    blacklist,
    jobs,
    domainCache: getDomainCacheStats(),
    dbSummary: getDatabaseSummary(mode),
  };
}

export function replaceCollectionForMode(
  mode: DataMode,
  entity:
    | 'complaints'
    | 'indicators'
    | 'domains'
    | 'inspections'
    | 'riskAssessments'
    | 'evidence'
    | 'notices'
    | 'auditLogs',
  items: unknown[]
): void {
  const db = getDb();
  if (entity === 'complaints') {
    db.exec('BEGIN');
    try {
      for (const item of items as Complaint[]) {
        upsertComplaint(mode, item);
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return;
  }
  if (entity === 'indicators') {
    db.exec('BEGIN');
    try {
      for (const item of items as Indicator[]) upsertIndicator(mode, item);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return;
  }
  if (entity === 'domains') {
    db.exec('BEGIN');
    try {
      for (const item of items as DomainRecord[]) upsertDomain(mode, item);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return;
  }
  if (entity === 'inspections') {
    db.exec('BEGIN');
    try {
      for (const item of items as WebsiteInspectionRecord[]) upsertInspection(mode, item);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return;
  }
  if (entity === 'riskAssessments') {
    db.exec('BEGIN');
    try {
      for (const item of items as RiskAssessmentRecord[]) upsertRiskAssessment(mode, item);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return;
  }
  if (entity === 'notices') {
    db.exec('BEGIN');
    try {
      for (const item of items as Section79Notice[]) upsertNotice(mode, item);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return;
  }
  if (entity === 'auditLogs') {
    db.exec('BEGIN');
    try {
      for (const item of items as AuditLogEntry[]) insertAuditLog(mode, item);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return;
  }
  if (entity === 'evidence') {
    db.exec('BEGIN');
    try {
      for (const item of items as StoredEvidenceRow[]) {
        const existing = getEvidenceRow(mode, item.id);
        upsertEvidenceRow(mode, {
          ...item,
          storedFileName: item.storedFileName ?? existing?.storedFileName,
        });
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }
}

export function deleteComplaint(mode: DataMode, id: string): boolean {
  const db = getDb();
  const res = db.prepare('DELETE FROM complaints WHERE data_mode = ? AND id = ?').run(mode, id);
  if (Number(res.changes) > 0) {
    db.prepare('DELETE FROM indicators WHERE data_mode = ? AND case_id = ?').run(mode, id);
    db.prepare('DELETE FROM risk_assessments WHERE data_mode = ? AND case_id = ?').run(mode, id);
    return true;
  }
  return false;
}

export function purgeTestData(): { deletedRows: number; removedFiles: number } {
  const db = getDb();
  let deletedRows = 0;
  let removedFiles = 0;

  // Delete any binary files stored solely for test evidence
  const testEvidence = listEvidenceRows('test');
  for (const row of testEvidence) {
    if (row.storedFileName) {
      const fp = path.resolve(EVIDENCE_DIR, path.basename(row.storedFileName));
      if (fp.startsWith(EVIDENCE_DIR + path.sep) && fs.existsSync(fp)) {
        fs.unlinkSync(fp);
        removedFiles++;
      }
    }
  }
  const testInspections = listInspections('test');
  for (const ins of testInspections) {
    if (ins.screenshotFileName) {
      const fp = path.resolve(SCREENSHOT_DIR, path.basename(ins.screenshotFileName));
      if (fp.startsWith(SCREENSHOT_DIR + path.sep) && fs.existsSync(fp)) {
        fs.unlinkSync(fp);
        removedFiles++;
      }
    }
  }

  const tables = [
    'complaints',
    'indicators',
    'domains',
    'inspections',
    'risk_assessments',
    'evidence',
    'notices',
    'monitoring_sites',
    'blacklist',
    'jobs',
    'audit_logs',
  ];
  db.exec('BEGIN');
  try {
    for (const table of tables) {
      const res = db.prepare(`DELETE FROM ${table} WHERE data_mode = 'test'`).run();
      deletedRows += Number(res.changes || 0);
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return { deletedRows, removedFiles };
}

export function clearLegacyJsonDemoFiles(): void {
  const legacyFiles = [
    'blacklist.json',
    'monitoring.json',
    'jobs.json',
    'domain-cache.json',
    'evidence-ledger.json',
  ];
  for (const name of legacyFiles) {
    const fp = path.resolve(DATA_DIR, name);
    if (fp.startsWith(DATA_DIR + path.sep) && fs.existsSync(fp)) {
      fs.unlinkSync(fp);
    }
  }
}

export function seedSyntheticTestFixture(): { insertedComplaints: number; insertedIndicators: number } {
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const testComplaints: Complaint[] = [
    {
      id: 'TEST-2026-0001',
      ncrpAckNo: 'SYNTHETIC-TEST-0001',
      title: '[SYNTHETIC TEST] Example KYC Phishing Simulation',
      category: 'Phishing Portal',
      complainant: '[SYNTHETIC TEST] Test Citizen A',
      station: '[SYNTHETIC TEST] Sandbox Cyber Lab',
      reportedAt: now,
      amountInr: 10000,
      status: 'Open',
      severity: 'Medium',
      riskScore: 0,
      assignedTo: 'Testing Sandbox',
      crimeAdditionalInfo:
        '[SYNTHETIC TEST RECORD — NOT A REAL COMPLAINT] Simulated message referencing https://example.com/verify and test handle @synthetic_test_bot.',
      suspectDetails: 'Simulated test phone +91 90000 00001, test UPI synthetic.test@ybl.',
      narrative:
        '[SYNTHETIC TEST RECORD — NOT A REAL COMPLAINT] Simulated message referencing https://example.com/verify, Telegram: @synthetic_test_bot, phone +91 90000 00001, and UPI synthetic.test@ybl.',
      sourcePlatform: 'Synthetic Test Fixture',
    },
    {
      id: 'TEST-2026-0002',
      ncrpAckNo: 'SYNTHETIC-TEST-0002',
      title: '[SYNTHETIC TEST] Repeated Indicator Correlation Check',
      category: 'UPI / Financial Fraud',
      complainant: '[SYNTHETIC TEST] Test Citizen B',
      station: '[SYNTHETIC TEST] Sandbox Cyber Lab',
      reportedAt: now,
      amountInr: 5000,
      status: 'Open',
      severity: 'Medium',
      riskScore: 0,
      assignedTo: 'Testing Sandbox',
      crimeAdditionalInfo:
        '[SYNTHETIC TEST RECORD — NOT A REAL COMPLAINT] Second synthetic record reusing UPI synthetic.test@ybl to test cross-case correlation.',
      suspectDetails: 'Simulated test UPI synthetic.test@ybl.',
      narrative:
        '[SYNTHETIC TEST RECORD — NOT A REAL COMPLAINT] Second synthetic record reusing UPI synthetic.test@ybl and https://example.org/test-pay to test correlation and payment analysis.',
      sourcePlatform: 'Synthetic Test Fixture',
    },
  ];

  const testIndicators: Indicator[] = [
    {
      id: 'TEST-IND-001',
      caseId: 'TEST-2026-0001',
      type: 'URL',
      value: 'https://example.com/verify',
      confidence: 'High',
      source: 'Deterministic Parser',
      status: 'Active',
      firstSeen: now.slice(0, 10),
    },
    {
      id: 'TEST-IND-002',
      caseId: 'TEST-2026-0001',
      type: 'UPI ID',
      value: 'synthetic.test@ybl',
      confidence: 'High',
      source: 'Deterministic Parser',
      status: 'Active',
      firstSeen: now.slice(0, 10),
    },
    {
      id: 'TEST-IND-003',
      caseId: 'TEST-2026-0002',
      type: 'UPI ID',
      value: 'synthetic.test@ybl',
      confidence: 'High',
      source: 'Deterministic Parser',
      status: 'Active',
      firstSeen: now.slice(0, 10),
    },
    {
      id: 'TEST-IND-004',
      caseId: 'TEST-2026-0001',
      type: 'Social Media',
      value: 'Telegram: @synthetic_test_bot',
      confidence: 'High',
      source: 'Deterministic Parser',
      status: 'Active',
      firstSeen: now.slice(0, 10),
    },
  ];

  for (const c of testComplaints) upsertComplaint('test', c);
  for (const i of testIndicators) upsertIndicator('test', i);
  insertAuditLog('test', {
    id: `TEST-AUD-${Date.now()}`,
    timestamp: now,
    actor: 'Testing Sandbox',
    role: 'Evaluator',
    action: 'Complaint Registered',
    summary: 'Loaded 2 clearly labelled [SYNTHETIC TEST] fixture complaints in isolated test database.',
  });

  return {
    insertedComplaints: testComplaints.length,
    insertedIndicators: testIndicators.length,
  };
}
