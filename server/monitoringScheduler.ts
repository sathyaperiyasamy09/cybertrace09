import crypto from 'crypto';
import dns from 'dns/promises';
import type { MonitoredWebsite, MonitoringSnapshot } from '../src/types/cybertrace';
import { isSafePublicHostname } from '../src/utils/jobHelpers';
import { analyzePaymentIntelligence } from '../src/utils/intelligence';
import {
  getMeta,
  listMonitoringSites,
  setMeta,
  upsertMonitoringSite,
  type DataMode,
} from './db';
import { matchBlacklist } from './blacklistStore';
import { inspectTlsCertificate, validateSafeRemoteUrl } from './passiveInspector';

const CADENCE_MS: Record<MonitoredWebsite['cadence'], number> = {
  'Every 15 min': 15 * 60 * 1000,
  Hourly: 60 * 60 * 1000,
  'Every 6 hours': 6 * 60 * 60 * 1000,
  Daily: 24 * 60 * 60 * 1000,
};

let schedulerTimer: NodeJS.Timeout | null = null;
let ticking = false;

export function getMonitoringState(mode: DataMode = 'production') {
  return {
    schedulerRunning: Boolean(schedulerTimer),
    schedulerStartedAt: getMeta('scheduler_started_at') || new Date().toISOString(),
    lastTickAt: getMeta('scheduler_last_tick_at'),
    items: listMonitoringSites(mode),
  };
}

export function addMonitoredSite(
  input: {
    caseId: string;
    url: string;
    cadence: MonitoredWebsite['cadence'];
  },
  mode: DataMode = 'production'
): MonitoredWebsite {
  const raw = input.url.trim();
  const normalized = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  const parsed = new URL(normalized);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http/https URLs can be monitored.');
  }
  const domain = parsed.hostname.toLowerCase();
  const existing = listMonitoringSites(mode).find((i) => i.domain.toLowerCase() === domain);
  if (existing) return existing;

  const item: MonitoredWebsite = {
    id: `MON-${Date.now().toString().slice(-6)}`,
    caseId: input.caseId || 'UNASSIGNED',
    domain,
    url: parsed.toString(),
    cadence: input.cadence || 'Hourly',
    availability: 'Offline',
    httpCode: 0,
    contentChangeAlert: false,
    monitoringStatus: 'Active Monitoring',
    lastChecked: 'Not yet live-checked',
    history: [],
    changeAlerts: [],
  };
  upsertMonitoringSite(mode, item);
  return item;
}

export function updateMonitoredSite(
  id: string,
  patch: Partial<MonitoredWebsite>,
  mode: DataMode = 'production'
): MonitoredWebsite {
  const target = listMonitoringSites(mode).find((i) => i.id === id);
  if (!target) throw new Error(`Monitored item ${id} not found.`);
  if (patch.cadence) target.cadence = patch.cadence;
  if (patch.monitoringStatus) target.monitoringStatus = patch.monitoringStatus;
  if (patch.availability) target.availability = patch.availability;
  upsertMonitoringSite(mode, target);
  return target;
}

function diffSnapshots(
  prev: MonitoringSnapshot,
  curr: MonitoringSnapshot,
  detectedAt: string
): Array<{ field: string; previous: string; current: string; detectedAt: string }> {
  const alerts: Array<{ field: string; previous: string; current: string; detectedAt: string }> = [];
  const compare = (field: string, a: string, b: string) => {
    if (a !== b) alerts.push({ field, previous: a || '—', current: b || '—', detectedAt });
  };
  compare('Availability', prev.availability, curr.availability);
  compare('HTTP Status', String(prev.httpCode), String(curr.httpCode));
  compare('Resolved IPs', prev.resolvedIps.slice().sort().join(', '), curr.resolvedIps.slice().sort().join(', '));
  compare('Nameservers', prev.nsRecords.slice().sort().join(', '), curr.nsRecords.slice().sort().join(', '));
  compare('Hosting Info', prev.hostingInfo, curr.hostingInfo);
  compare('SSL Certificate', `${prev.sslIssuer} (${prev.sslValid})`, `${curr.sslIssuer} (${curr.sslValid})`);
  compare('Content Hash', prev.contentSha256.slice(0, 12), curr.contentSha256.slice(0, 12));
  compare('Payment IDs', prev.paymentIds.slice().sort().join(', '), curr.paymentIds.slice().sort().join(', '));
  compare('Payment Gateways', prev.paymentGateways.slice().sort().join(', '), curr.paymentGateways.slice().sort().join(', '));
  compare('Blacklist Status', prev.blacklistListed ? 'Listed' : 'Clean', curr.blacklistListed ? 'Listed' : 'Clean');
  return alerts;
}

export async function runLiveMonitoringCheck(
  id: string,
  mode: DataMode = 'production'
): Promise<MonitoredWebsite> {
  const target = listMonitoringSites(mode).find((i) => i.id === id);
  if (!target) throw new Error(`Monitored item ${id} not found.`);

  const checkedAt = new Date().toISOString().slice(0, 16).replace('T', ' ');
  let resolvedIps: string[] = [];
  let nsRecords: string[] = [];
  let httpCode = 0;
  let availability: MonitoredWebsite['availability'] = 'Offline';
  let hostingInfo = 'Unavailable';
  let sslIssuer = 'Unavailable';
  let sslValid: boolean | null = null;
  let contentSha256 = '';
  let paymentIds: string[] = [];
  let paymentGateways: string[] = [];
  let note = '';

  const blacklistHit = matchBlacklist(target.domain, mode);

  if (isSafePublicHostname(target.domain)) {
    const [aRes, nsRes] = await Promise.allSettled([
      dns.resolve4(target.domain),
      dns.resolveNs(target.domain),
    ]);
    if (aRes.status === 'fulfilled') {
      resolvedIps = aRes.value;
      hostingInfo = resolvedIps.length > 0 ? `IPv4 ${resolvedIps[0]}` : 'No A record';
    }
    if (nsRes.status === 'fulfilled') {
      nsRecords = nsRes.value;
    }

    const urlCheck = await validateSafeRemoteUrl(target.url);
    if (urlCheck.ok) {
      try {
        const resp = await fetch(urlCheck.parsed.toString(), {
          method: 'GET',
          redirect: 'manual',
          signal: AbortSignal.timeout(6500),
          headers: { 'User-Agent': 'CYBERTRACE-Monitor/2.0 (Passive Snapshot)' },
        });
        httpCode = resp.status;
        if (httpCode === 403 || httpCode === 451) availability = 'HTTP 403 / Blocked';
        else if (httpCode === 404 || httpCode === 410) availability = 'Taken Down';
        else if (httpCode >= 200 && httpCode < 400) availability = 'Online';
        else availability = 'Offline';

        const serverHdr = resp.headers.get('server');
        if (serverHdr) hostingInfo = `${hostingInfo} · ${serverHdr}`;

        const ct = resp.headers.get('content-type') || '';
        if (/text\/html|text\/plain/i.test(ct)) {
          const html = (await resp.text()).slice(0, 120_000);
          const text = html.replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
          contentSha256 = crypto.createHash('sha256').update(text).digest('hex');
          const pay = analyzePaymentIntelligence(text, { html, url: target.url });
          paymentIds = [...pay.upiIds, ...pay.paymentLinks.slice(0, 3)];
          paymentGateways = pay.paymentGateways;
        }
        note = `Live check completed (HTTP ${httpCode}).`;
      } catch (err) {
        note = `Service unavailable: ${err instanceof Error ? err.message : 'unreachable'}`;
      }

      if (urlCheck.parsed.protocol === 'https:') {
        const tlsInfo = await inspectTlsCertificate(urlCheck.parsed.hostname);
        sslIssuer = tlsInfo.issuer;
        sslValid = tlsInfo.valid;
      }
    } else {
      note = urlCheck.reason;
    }
  } else {
    note = `Skipped live probe: "${target.domain}" is not a safe public hostname.`;
  }

  const currSnapshot: MonitoringSnapshot = {
    checkedAt,
    availability,
    httpCode,
    resolvedIps,
    nsRecords,
    hostingInfo,
    sslIssuer,
    sslValid,
    contentSha256,
    paymentIds,
    paymentGateways,
    blacklistListed: Boolean(blacklistHit),
    note,
  };

  const prevSnapshot = target.currentSnapshot;
  const newAlerts = prevSnapshot ? diffSnapshots(prevSnapshot, currSnapshot, checkedAt) : [];

  target.previousSnapshot = prevSnapshot;
  target.currentSnapshot = currSnapshot;
  target.history = [currSnapshot, ...(target.history || [])].slice(0, 20);
  target.availability = availability;
  target.httpCode = httpCode;
  target.dnsSummary = nsRecords;
  target.ipAddress = resolvedIps[0] || undefined;
  target.hostingInfo = hostingInfo;
  target.sslIssuer = sslIssuer;
  target.sslValid = sslValid ?? undefined;
  target.contentHash = contentSha256 || undefined;
  target.paymentIds = paymentIds;
  target.paymentGateways = paymentGateways;
  target.blacklistListed = Boolean(blacklistHit);
  target.lastChecked = checkedAt;
  target.lastError = httpCode === 0 ? note : undefined;

  if (newAlerts.length > 0) {
    target.contentChangeAlert = true;
    target.changeAlerts = [...newAlerts, ...(target.changeAlerts || [])].slice(0, 25);
    target.lastChangeNote = `${newAlerts.length} change(s): ${newAlerts.map((a) => a.field).join(', ')}`;
  } else {
    target.lastChangeNote = prevSnapshot ? 'No changes detected since previous snapshot.' : note;
  }

  upsertMonitoringSite(mode, target);
  return target;
}

async function schedulerTick() {
  if (ticking) return;
  ticking = true;
  try {
    const now = Date.now();
    setMeta('scheduler_last_tick_at', new Date(now).toISOString());
    for (const mode of ['production', 'test'] as DataMode[]) {
      const items = listMonitoringSites(mode);
      for (const item of items) {
        if (item.monitoringStatus !== 'Active Monitoring') continue;
        const lastIso = item.currentSnapshot?.checkedAt
          ? Date.parse(item.currentSnapshot.checkedAt.replace(' ', 'T') + ':00Z')
          : 0;
        const interval = CADENCE_MS[item.cadence] || CADENCE_MS.Hourly;
        if (!Number.isFinite(lastIso) || lastIso === 0 || now - lastIso >= interval) {
          await runLiveMonitoringCheck(item.id, mode).catch(() => {});
        }
      }
    }
  } finally {
    ticking = false;
  }
}

export function startMonitoringScheduler() {
  if (!getMeta('scheduler_started_at')) {
    setMeta('scheduler_started_at', new Date().toISOString());
  }
  if (schedulerTimer) return;
  schedulerTimer = setInterval(() => {
    void schedulerTick();
  }, 60_000);
  if (typeof schedulerTimer.unref === 'function') schedulerTimer.unref();
}
