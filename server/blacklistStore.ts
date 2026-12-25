import type { BlacklistEntry, ExternalIntelStatus, SeverityLevel } from '../src/types/cybertrace';
import {
  deleteBlacklistRow,
  listBlacklistRows,
  upsertBlacklistRow,
  type DataMode,
} from './db';

export function listBlacklist(mode: DataMode = 'production'): BlacklistEntry[] {
  return listBlacklistRows(mode);
}

export function addBlacklistEntry(
  input: {
    indicator: string;
    indicatorType: BlacklistEntry['indicatorType'];
    source: string;
    reason: string;
    severity: SeverityLevel;
    addedBy: string;
  },
  mode: DataMode = 'production'
): BlacklistEntry {
  const clean = input.indicator.trim().toLowerCase();
  if (!clean) throw new Error('Indicator value is required.');
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const existing = listBlacklistRows(mode).find((e) => e.indicator.toLowerCase() === clean);
  if (existing) {
    const updated: BlacklistEntry = {
      ...existing,
      reason: input.reason.trim() || existing.reason,
      source: input.source.trim() || existing.source,
      severity: input.severity,
      lastChecked: now,
    };
    upsertBlacklistRow(mode, updated);
    return updated;
  }
  const entry: BlacklistEntry = {
    id: `BL-${Date.now().toString().slice(-6)}`,
    indicator: clean,
    indicatorType: input.indicatorType,
    source: input.source.trim() || 'Investigator Entry (Internal SQLite DB)',
    reason: input.reason.trim() || 'Flagged during active investigation.',
    severity: input.severity,
    addedBy: input.addedBy.trim() || 'Investigator',
    addedAt: now,
    lastChecked: now,
  };
  upsertBlacklistRow(mode, entry);
  return entry;
}

export function removeBlacklistEntry(id: string, mode: DataMode = 'production'): boolean {
  return deleteBlacklistRow(mode, id);
}

export function matchBlacklist(
  indicatorOrDomain: string,
  mode: DataMode = 'production'
): BlacklistEntry | null {
  const target = indicatorOrDomain.trim().toLowerCase();
  if (!target) return null;
  const entries = listBlacklistRows(mode);
  const hit =
    entries.find((e) => e.indicator.toLowerCase() === target) ||
    entries.find(
      (e) =>
        e.indicatorType === 'Domain' &&
        (target === e.indicator.toLowerCase() || target.endsWith(`.${e.indicator.toLowerCase()}`))
    ) ||
    null;
  if (hit) {
    const updated = {
      ...hit,
      lastChecked: new Date().toISOString().slice(0, 16).replace('T', ' '),
    };
    upsertBlacklistRow(mode, updated);
    return updated;
  }
  return null;
}

export async function checkExternalThreatIntel(indicator: string): Promise<ExternalIntelStatus[]> {
  const checkedAt = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const results: ExternalIntelStatus[] = [];

  // 1. VirusTotal
  const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!vtKey) {
    results.push({
      provider: 'VirusTotal',
      configured: false,
      status: 'Not Configured',
      detail: 'Service unavailable — configure VIRUSTOTAL_API_KEY on the server to query live VirusTotal records.',
      checkedAt,
    });
  } else {
    try {
      const domain = indicator.replace(/^https?:\/\//i, '').split('/')[0];
      const resp = await fetch(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`, {
        headers: { 'x-apikey': vtKey },
        signal: AbortSignal.timeout(8000),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const json = await resp.json();
      const stats = json?.data?.attributes?.last_analysis_stats || {};
      const malicious = Number(stats.malicious || 0);
      results.push({
        provider: 'VirusTotal',
        configured: true,
        status: malicious > 0 ? 'Flagged' : 'Clean',
        detail: `Externally sourced from VirusTotal: ${malicious} engine(s) flagged malicious; ${Number(stats.suspicious || 0)} suspicious.`,
        checkedAt,
      });
    } catch (err) {
      results.push({
        provider: 'VirusTotal',
        configured: true,
        status: 'Error',
        detail: `Service unavailable: ${err instanceof Error ? err.message : 'VirusTotal query failed.'}`,
        checkedAt,
      });
    }
  }

  // 2. AbuseIPDB
  const abuseKey = process.env.ABUSEIPDB_API_KEY?.trim();
  if (!abuseKey) {
    results.push({
      provider: 'AbuseIPDB',
      configured: false,
      status: 'Not Configured',
      detail: 'Service unavailable — configure ABUSEIPDB_API_KEY on the server to query live IP abuse records.',
      checkedAt,
    });
  } else if (/^\d{1,3}(\.\d{1,3}){3}$/.test(indicator.trim())) {
    try {
      const resp = await fetch(
        `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(indicator.trim())}`,
        { headers: { Key: abuseKey, Accept: 'application/json' }, signal: AbortSignal.timeout(8000) }
      );
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const json = await resp.json();
      const score = Number(json?.data?.abuseConfidenceScore || 0);
      results.push({
        provider: 'AbuseIPDB',
        configured: true,
        status: score >= 25 ? 'Flagged' : 'Clean',
        detail: `Externally sourced from AbuseIPDB: ${score}% confidence score across ${Number(json?.data?.totalReports || 0)} report(s).`,
        checkedAt,
      });
    } catch (err) {
      results.push({
        provider: 'AbuseIPDB',
        configured: true,
        status: 'Error',
        detail: `Service unavailable: ${err instanceof Error ? err.message : 'AbuseIPDB query failed.'}`,
        checkedAt,
      });
    }
  } else {
    results.push({
      provider: 'AbuseIPDB',
      configured: true,
      status: 'Clean',
      detail: 'AbuseIPDB checks apply to IPv4 indicators (supply an IPv4 address to query).',
      checkedAt,
    });
  }

  // 3. Google Safe Browsing
  const gsbKey = process.env.SAFE_BROWSING_API_KEY?.trim();
  if (!gsbKey) {
    results.push({
      provider: 'Google Safe Browsing',
      configured: false,
      status: 'Not Configured',
      detail: 'Service unavailable — configure SAFE_BROWSING_API_KEY on the server to query Safe Browsing.',
      checkedAt,
    });
  } else {
    try {
      const targetUrl = /^https?:\/\//i.test(indicator) ? indicator : `https://${indicator}`;
      const resp = await fetch(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(gsbKey)}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: AbortSignal.timeout(8000),
          body: JSON.stringify({
            client: { clientId: 'cybertrace', clientVersion: '2.0.0' },
            threatInfo: {
              threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
              platformTypes: ['ANY_PLATFORM'],
              threatEntryTypes: ['URL'],
              threatEntries: [{ url: targetUrl }],
            },
          }),
        }
      );
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const json = await resp.json();
      const matches = Array.isArray(json?.matches) ? json.matches : [];
      results.push({
        provider: 'Google Safe Browsing',
        configured: true,
        status: matches.length > 0 ? 'Flagged' : 'Clean',
        detail:
          matches.length > 0
            ? `Externally sourced from Google Safe Browsing: ${matches.map((m: { threatType?: string }) => m.threatType).join(', ')}.`
            : 'Externally sourced from Google Safe Browsing: No threats matched.',
        checkedAt,
      });
    } catch (err) {
      results.push({
        provider: 'Google Safe Browsing',
        configured: true,
        status: 'Error',
        detail: `Service unavailable: ${err instanceof Error ? err.message : 'Safe Browsing query failed.'}`,
        checkedAt,
      });
    }
  }

  return results;
}
