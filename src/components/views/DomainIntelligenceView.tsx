import React, { useMemo, useState } from 'react';
import { Search, Globe2, Lock, AlertTriangle, ShieldBan, Plus, Trash2, Radar } from 'lucide-react';
import type { BlacklistEntry, DomainRecord, ExternalIntelStatus, SeverityLevel } from '../../types/cybertrace';
import {
  EmptyState,
  InlineAlert,
  PaginationBar,
  SeverityIndicator,
  StatusTag,
} from '../ui/BadgesAndControls';
import { paginateItems } from '../../utils/cybertrace';
import { detectLookalikeDomain } from '../../utils/intelligence';
import { getApiDataMode, withDataMode } from '../../utils/apiMode';

interface DomainIntelligenceViewProps {
  domains: DomainRecord[];
  blacklist?: BlacklistEntry[];
  investigatorName?: string;
  onRefreshBlacklist?: () => void;
  onUpdateDomainStatus: (id: string, status: DomainRecord['status']) => void;
}

export function DomainIntelligenceView({
  domains,
  blacklist = [],
  investigatorName,
  onRefreshBlacklist,
  onUpdateDomainStatus,
}: DomainIntelligenceViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'All' | DomainRecord['status']>('All');
  const [page, setPage] = useState(1);
  const [selectedId, setSelectedId] = useState<string>(domains[0]?.id || '');

  // Blacklist & External Threat-Intel Check state
  const [blIndicator, setBlIndicator] = useState('');
  const [blType, setBlType] = useState<BlacklistEntry['indicatorType']>('Domain');
  const [blReason, setBlReason] = useState('');
  const [blSeverity, setBlSeverity] = useState<SeverityLevel>('High');
  const [tiQuery, setTiQuery] = useState('');
  const [tiChecking, setTiChecking] = useState(false);
  const [tiResult, setTiResult] = useState<{
    indicator: string;
    blacklistMatch: { listed: boolean; source: string; reason: string; lastChecked: string };
    external: ExternalIntelStatus[];
  } | null>(null);
  const [blAlert, setBlAlert] = useState<{ tone: 'success' | 'error'; message: string } | null>(null);

  const handleAddBlacklist = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!blIndicator.trim()) return;
    setBlAlert(null);
    try {
      const res = await fetch(withDataMode('/api/blacklist'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          dataMode: getApiDataMode(),
          indicator: blIndicator.trim(),
          indicatorType: blType,
          source: 'Internal Cyber Cell Blacklist',
          reason: blReason.trim() || 'Added during domain intelligence review.',
          severity: blSeverity,
          addedBy: investigatorName || 'Investigator',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to add entry.');
      setBlIndicator('');
      setBlReason('');
      onRefreshBlacklist?.();
      setBlAlert({ tone: 'success', message: `Added "${data.entry.indicator}" to internal blacklist.` });
    } catch (err) {
      setBlAlert({ tone: 'error', message: err instanceof Error ? err.message : 'Unable to save entry.' });
    }
  };

  const handleDeleteBlacklist = async (id: string) => {
    try {
      const res = await fetch(withDataMode(`/api/blacklist/${encodeURIComponent(id)}`), { method: 'DELETE' });
      if (res.ok) onRefreshBlacklist?.();
    } catch {
      // ignore
    }
  };

  const handleThreatIntelCheck = async (indicatorValue?: string) => {
    const q = (indicatorValue ?? tiQuery).trim();
    if (!q) return;
    setTiQuery(q);
    setTiChecking(true);
    setBlAlert(null);
    try {
      const res = await fetch(withDataMode('/api/threat-intel/check'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ indicator: q, dataMode: getApiDataMode() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Threat intel lookup failed.');
      setTiResult(data);
    } catch (err) {
      setBlAlert({ tone: 'error', message: err instanceof Error ? err.message : 'Lookup failed.' });
    } finally {
      setTiChecking(false);
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return domains.filter((d) => {
      if (statusFilter !== 'All' && d.status !== statusFilter) return false;
      if (!q) return true;
      return (
        d.domain.toLowerCase().includes(q) ||
        d.registrar.toLowerCase().includes(q) ||
        d.ipAddress.toLowerCase().includes(q) ||
        d.asn.toLowerCase().includes(q) ||
        d.hostingProvider.toLowerCase().includes(q)
      );
    });
  }, [domains, search, statusFilter]);

  const paginated = paginateItems(filtered, page, 6);
  const selected =
    domains.find((d) => d.id === selectedId) || filtered[0] || null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
          Domain Intelligence
        </h1>
        <p className="text-sm text-[#697586] mt-1">
          WHOIS registration profile, hosting ASN, IP resolution, DNS records, and TLS issuer metadata for investigated domains.
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6 items-start">
        <div className="ct-card overflow-hidden xl:col-span-2">
          <div className="p-4 border-b border-[#DCE3EA] flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1 min-w-0">
              <Search
                className="w-4 h-4 text-[#697586] absolute left-3 top-1/2 -translate-y-1/2"
                aria-hidden="true"
              />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search domain, IP, ASN, registrar, or host..."
                aria-label="Search domain intelligence"
                className="ct-input pl-9"
              />
            </div>
            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as 'All' | DomainRecord['status']);
                setPage(1);
              }}
              aria-label="Filter by domain status"
              className="ct-input w-auto min-w-[150px]"
            >
              <option value="All">All Statuses</option>
              <option value="Active">Active</option>
              <option value="Under Review">Under Review</option>
              <option value="Suspended">Suspended</option>
              <option value="Sinkholed">Sinkholed</option>
            </select>
          </div>

          {paginated.items.length === 0 ? (
            <EmptyState
              title="No domains match your query"
              description="Clear search filters to inspect tracked domain intelligence records."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse">
                <thead>
                  <tr>
                    <th className="ct-th">Domain</th>
                    <th className="ct-th">IP / ASN</th>
                    <th className="ct-th text-right">Age (days)</th>
                    <th className="ct-th">Risk</th>
                    <th className="ct-th">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {paginated.items.map((d) => {
                    const isSelected = selected?.id === d.id;
                    return (
                      <tr
                        key={d.id}
                        className={`transition-colors cursor-pointer ${
                          isSelected ? 'bg-[#EDF2F7]' : 'hover:bg-[#F9FAFC]'
                        }`}
                        onClick={() => setSelectedId(d.id)}
                      >
                        <td className="ct-td min-w-[200px]">
                          <div className="font-mono text-xs font-medium text-[#183153]">
                            {d.domain}
                          </div>
                          <div className="text-xs text-[#697586] mt-0.5">
                            {d.registrar}
                          </div>
                        </td>
                        <td className="ct-td font-mono text-xs whitespace-nowrap">
                          <div>{d.ipAddress}</div>
                          <div className="text-[#697586]">
                            {d.asn} · {d.country}
                          </div>
                        </td>
                        <td className="ct-td text-right font-mono text-xs tabular-nums">
                          {d.ageDays}
                        </td>
                        <td className="ct-td">
                          <SeverityIndicator level={d.riskLevel} />
                        </td>
                        <td className="ct-td">
                          <StatusTag
                            status={d.status}
                            tone={
                              d.status === 'Active'
                                ? 'danger'
                                : d.status === 'Under Review'
                                  ? 'warning'
                                  : 'success'
                            }
                          />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          <PaginationBar
            totalItems={filtered.length}
            startIndex={paginated.startIndex}
            endIndex={paginated.endIndex}
            currentPage={paginated.currentPage}
            totalPages={paginated.totalPages}
            onPageChange={setPage}
          />
        </div>

        {/* Selected Domain WHOIS & DNS Panel */}
        <div className="ct-card p-5 space-y-5">
          {selected ? (
            <>
              <div className="flex items-start justify-between gap-2 pb-3 border-b border-[#DCE3EA]">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-xs text-[#52677F]">
                    <Globe2 className="w-3.5 h-3.5" aria-hidden="true" />
                    Domain Profile
                  </div>
                  <h2 className="text-sm font-mono font-semibold text-[#183153] break-all mt-1">
                    {selected.domain}
                  </h2>
                </div>
                <SeverityIndicator level={selected.riskLevel} />
              </div>

              <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs">
                <div>
                  <dt className="text-[#697586]">Registrar</dt>
                  <dd className="font-medium text-[#263445] mt-0.5">{selected.registrar}</dd>
                </div>
                <div>
                  <dt className="text-[#697586]">Created Date</dt>
                  <dd className="font-mono text-[#263445] mt-0.5 tabular-nums">
                    {selected.createdDate} ({selected.ageDays}d)
                  </dd>
                </div>
                <div>
                  <dt className="text-[#697586]">Hosting Provider</dt>
                  <dd className="font-medium text-[#263445] mt-0.5">{selected.hostingProvider}</dd>
                </div>
                <div>
                  <dt className="text-[#697586]">Linked Cases</dt>
                  <dd className="font-mono text-[#183153] mt-0.5">
                    {selected.caseIds.join(', ')}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-[#697586]">TLS Certificate</dt>
                  <dd className="mt-0.5 flex items-center gap-1.5 font-medium text-[#263445]">
                    {selected.sslValid ? (
                      <Lock className="w-3.5 h-3.5 text-[#1F6E4A]" aria-hidden="true" />
                    ) : (
                      <AlertTriangle className="w-3.5 h-3.5 text-[#9B2C2C]" aria-hidden="true" />
                    )}
                    {selected.sslIssuer} · {selected.sslValid ? 'Valid' : 'Expired / Invalid'}
                  </dd>
                </div>
              </dl>

              <div className="border-t border-[#DCE3EA] pt-4 space-y-2.5">
                <h3 className="text-xs font-semibold text-[#52677F]">
                  DNS Records
                </h3>
                {(['A', 'NS', 'MX', 'TXT'] as const).map((rtype) => (
                  <div key={rtype} className="text-xs">
                    <span className="inline-block w-10 font-mono font-semibold text-[#183153]">
                      {rtype}
                    </span>
                    <span className="font-mono text-[#52677F] break-all">
                      {selected.dnsRecords[rtype].length > 0
                        ? selected.dnsRecords[rtype].join(', ')
                        : '— None'}
                    </span>
                  </div>
                ))}
              </div>

              {(() => {
                const lk = detectLookalikeDomain(selected.domain);
                const blHit = blacklist.find(
                  (b) =>
                    b.indicator.toLowerCase() === selected.domain.toLowerCase() ||
                    b.indicator.toLowerCase() === selected.ipAddress.toLowerCase()
                );
                return (
                  <div className="border-t border-[#DCE3EA] pt-4 space-y-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-[#52677F]">Blacklist &amp; Lookalike</span>
                      <button
                        type="button"
                        onClick={() => handleThreatIntelCheck(selected.domain)}
                        className="text-[#356A9A] hover:underline font-medium cursor-pointer"
                      >
                        Run Threat Intel
                      </button>
                    </div>
                    {blHit ? (
                      <div className="bg-[#FBECEC] border border-[#E5B8B8] rounded p-2.5 text-[#9B2C2C]">
                        <div className="font-semibold">Blacklisted ({blHit.severity}) — {blHit.source}</div>
                        <div className="mt-0.5">{blHit.reason}</div>
                        <div className="text-[11px] mt-0.5 font-mono">Last checked: {blHit.lastChecked}</div>
                      </div>
                    ) : (
                      <div className="text-[#697586]">Not listed on internal blacklist.</div>
                    )}
                    {lk && (
                      <div className="bg-[#FDF5E6] border border-[#E6C78A] rounded p-2.5 text-[#8F5A0B]">
                        <div className="font-semibold">{lk.variationType} ({lk.similarity}%) — {lk.matchedBrand}</div>
                        <div className="mt-0.5 text-[#263445]">{lk.reason}</div>
                      </div>
                    )}
                    {selected.historicalIps && selected.historicalIps.length > 0 && (
                      <div>
                        <div className="font-semibold text-[#52677F] mb-1">Historical IPs</div>
                        <div className="font-mono text-[11px] text-[#263445] space-y-0.5">
                          {selected.historicalIps.map((h, idx) => (
                            <div key={idx}>{h.ip} ({h.seenAt} · {h.source})</div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })()}

              <div className="border-t border-[#DCE3EA] pt-4">
                <label
                  htmlFor="dom-status-update"
                  className="block text-xs font-medium text-[#52677F] mb-1.5"
                >
                  Administrative Status
                </label>
                <select
                  id="dom-status-update"
                  value={selected.status}
                  onChange={(e) =>
                    onUpdateDomainStatus(
                      selected.id,
                      e.target.value as DomainRecord['status']
                    )
                  }
                  className="ct-input"
                >
                  <option value="Active">Active</option>
                  <option value="Under Review">Under Review</option>
                  <option value="Suspended">Suspended</option>
                  <option value="Sinkholed">Sinkholed</option>
                </select>
              </div>
            </>
          ) : (
            <p className="text-sm text-[#697586]">Select a domain row to view intelligence details.</p>
          )}
        </div>
      </div>

      {/* Internal Blacklist & Configurable External Threat Intel */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6 items-start">
        <div className="ct-card p-5 space-y-4">
          <div className="flex items-center gap-2">
            <ShieldBan className="w-4 h-4 text-[#9B2C2C]" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold text-[#183153]">
                Internal Blacklist Database ({blacklist.length})
              </h2>
              <p className="text-xs text-[#697586]">
                Persistent cyber patrolling blocklist with source, reason, and last-checked timestamp.
              </p>
            </div>
          </div>

          {blAlert && (
            <InlineAlert tone={blAlert.tone} message={blAlert.message} onDismiss={() => setBlAlert(null)} />
          )}

          <form onSubmit={handleAddBlacklist} className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end">
            <div className="sm:col-span-5">
              <input
                type="text"
                value={blIndicator}
                onChange={(e) => setBlIndicator(e.target.value)}
                placeholder="domain, IP, UPI ID, or phone"
                aria-label="Blacklist indicator"
                className="ct-input font-mono text-xs"
                required
              />
            </div>
            <div className="sm:col-span-3">
              <select
                value={blType}
                onChange={(e) => setBlType(e.target.value as BlacklistEntry['indicatorType'])}
                aria-label="Blacklist type"
                className="ct-input text-xs"
              >
                <option value="Domain">Domain</option>
                <option value="URL">URL</option>
                <option value="IPv4">IPv4</option>
                <option value="UPI ID">UPI ID</option>
                <option value="Phone">Phone</option>
              </select>
            </div>
            <div className="sm:col-span-2">
              <select
                value={blSeverity}
                onChange={(e) => setBlSeverity(e.target.value as SeverityLevel)}
                aria-label="Blacklist severity"
                className="ct-input text-xs"
              >
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
              </select>
            </div>
            <div className="sm:col-span-2">
              <button type="submit" className="ct-btn-primary w-full text-xs">
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                Add
              </button>
            </div>
            <div className="sm:col-span-12">
              <input
                type="text"
                value={blReason}
                onChange={(e) => setBlReason(e.target.value)}
                placeholder="Matching reason / source case reference..."
                aria-label="Blacklist reason"
                className="ct-input text-xs"
              />
            </div>
          </form>

          <div className="max-h-60 overflow-y-auto border border-[#DCE3EA] rounded-md divide-y divide-[#EEF2F6]">
            {blacklist.length === 0 ? (
              <div className="px-4 py-6 text-center text-xs text-[#697586]">
                No entries in the internal blacklist database yet.
              </div>
            ) : (
              blacklist.map((entry) => (
                <div key={entry.id} className="px-3.5 py-2.5 flex items-start justify-between gap-3 text-xs">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-[#183153] break-all">{entry.indicator}</span>
                      <StatusTag status={entry.indicatorType} tone="neutral" />
                      <SeverityIndicator level={entry.severity} />
                    </div>
                    <div className="text-[#263445] mt-0.5">{entry.reason}</div>
                    <div className="text-[11px] text-[#697586] mt-0.5">
                      {entry.source} · Last checked: {entry.lastChecked}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleDeleteBlacklist(entry.id)}
                    aria-label={`Remove ${entry.indicator} from blacklist`}
                    className="p-1 text-[#697586] hover:text-[#9B2C2C] cursor-pointer shrink-0"
                  >
                    <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="ct-card p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Radar className="w-4 h-4 text-[#356A9A]" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold text-[#183153]">
                External Threat-Intelligence Checks
              </h2>
              <p className="text-xs text-[#697586]">
                Server-side checks across internal blacklist and configurable providers (VirusTotal, AbuseIPDB, Google Safe Browsing).
              </p>
            </div>
          </div>

          <div className="flex gap-2.5">
            <input
              type="text"
              value={tiQuery}
              onChange={(e) => setTiQuery(e.target.value)}
              placeholder="Enter domain, URL, IPv4, or UPI ID..."
              aria-label="Threat intelligence lookup query"
              className="ct-input font-mono text-xs"
            />
            <button
              type="button"
              disabled={tiChecking || !tiQuery.trim()}
              onClick={() => handleThreatIntelCheck()}
              className="ct-btn-primary shrink-0"
            >
              {tiChecking ? 'Checking...' : 'Check'}
            </button>
          </div>

          {tiResult ? (
            <div className="space-y-3 text-xs">
              <div className={`rounded border p-3 ${tiResult.blacklistMatch.listed ? 'bg-[#FBECEC] border-[#E5B8B8] text-[#9B2C2C]' : 'bg-[#F9FAFC] border-[#DCE3EA] text-[#263445]'}`}>
                <div className="font-semibold">
                  Internal Blacklist: {tiResult.blacklistMatch.listed ? 'MATCHED' : 'Not Listed'}
                </div>
                <div className="mt-0.5">{tiResult.blacklistMatch.reason}</div>
                <div className="text-[11px] opacity-80 mt-0.5">
                  Source: {tiResult.blacklistMatch.source} · Checked: {tiResult.blacklistMatch.lastChecked}
                </div>
              </div>
              <div className="space-y-2">
                {tiResult.external.map((ext) => (
                  <div key={ext.provider} className="border border-[#DCE3EA] rounded p-3 bg-white">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-[#183153]">{ext.provider}</span>
                      <StatusTag
                        status={ext.status}
                        tone={
                          ext.status === 'Flagged'
                            ? 'danger'
                            : ext.status === 'Clean'
                              ? 'success'
                              : ext.status === 'Not Configured'
                                ? 'neutral'
                                : 'warning'
                        }
                      />
                    </div>
                    <div className="text-[#52677F] mt-1">{ext.detail}</div>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <p className="text-xs text-[#697586] bg-[#F9FAFC] border border-[#DCE3EA] rounded p-4">
              Submit an indicator above or click &ldquo;Run Threat Intel&rdquo; on any selected domain to verify internal blacklist status and external provider configuration. Unconfigured API keys honestly report <strong>Not Configured</strong>.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
