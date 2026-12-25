import React, { useState } from 'react';
import { Plus, RefreshCw, AlertTriangle, GitCompare } from 'lucide-react';
import type { Complaint, MonitoredWebsite } from '../../types/cybertrace';
import { InlineAlert, ModalShell, StatusTag } from '../ui/BadgesAndControls';
import { getApiDataMode, withDataMode } from '../../utils/apiMode';

interface WebsiteMonitoringViewProps {
  complaints: Complaint[];
  watchlist: MonitoredWebsite[];
  schedulerRunning?: boolean;
  lastTickAt?: string | null;
  onRefreshMonitoring?: () => void;
  onAddMonitor: (item: MonitoredWebsite) => void;
  onUpdateMonitor: (id: string, patch: Partial<MonitoredWebsite>) => void;
}

export function WebsiteMonitoringView({
  complaints,
  watchlist,
  schedulerRunning = false,
  lastTickAt,
  onRefreshMonitoring,
  onAddMonitor,
  onUpdateMonitor,
}: WebsiteMonitoringViewProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [diffItem, setDiffItem] = useState<MonitoredWebsite | null>(null);
  const [checkingId, setCheckingId] = useState<string | null>(null);
  const [url, setUrl] = useState('');
  const [caseId, setCaseId] = useState(complaints[0]?.id || '');
  const [cadence, setCadence] = useState<MonitoredWebsite['cadence']>('Hourly');
  const [alert, setAlert] = useState<{ tone: 'success' | 'info' | 'error'; message: string } | null>(null);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = url.trim();
    if (!cleaned) return;
    try {
      const res = await fetch(withDataMode('/api/monitoring'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ dataMode: getApiDataMode(), caseId: caseId || 'UNASSIGNED', url: cleaned, cadence }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unable to add website.');
      onAddMonitor(data.item);
      onRefreshMonitoring?.();
      setUrl('');
      setModalOpen(false);
      setAlert({ tone: 'success', message: `Added ${data.item.domain} to backend monitoring scheduler (${cadence}).` });
    } catch (err) {
      setAlert({ tone: 'error', message: err instanceof Error ? err.message : 'Failed to add site.' });
    }
  };

  const handleRunCheck = async (item: MonitoredWebsite) => {
    setCheckingId(item.id);
    try {
      const res = await fetch(withDataMode(`/api/monitoring/${encodeURIComponent(item.id)}/check`), {
        method: 'POST',
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Live check failed.');
      onRefreshMonitoring?.();
      setAlert({
        tone: data.item.lastError ? 'info' : 'success',
        message: `Live server snapshot recorded for ${item.domain}: ${data.item.availability} (HTTP ${data.item.httpCode}). ${data.item.lastChangeNote || ''}`,
      });
    } catch (err) {
      setAlert({ tone: 'error', message: err instanceof Error ? err.message : 'Check failed.' });
    } finally {
      setCheckingId(null);
    }
  };

  const availTone = (a: MonitoredWebsite['availability']) => {
    if (a === 'Taken Down') return 'success';
    if (a === 'HTTP 403 / Blocked') return 'warning';
    if (a === 'Offline') return 'neutral';
    return 'danger';
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            Website Monitoring
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            Track availability, redirect modifications, and post-notice takedown compliance across flagged domains.
          </p>
        </div>
        <button type="button" onClick={() => setModalOpen(true)} className="ct-btn-primary">
          <Plus className="w-4 h-4" aria-hidden="true" />
          Add to Watchlist
        </button>
      </div>

      {alert && (
        <InlineAlert
          tone={alert.tone}
          message={alert.message}
          onDismiss={() => setAlert(null)}
        />
      )}

      <div className="ct-card px-5 py-3 flex flex-wrap items-center justify-between gap-3 text-xs bg-[#F9FAFC]">
        <div className="flex flex-wrap items-center gap-3">
          <StatusTag
            status={schedulerRunning ? 'Backend Scheduler: Active (60s poll)' : 'Backend Scheduler: Standby'}
            tone={schedulerRunning ? 'success' : 'neutral'}
          />
          <span className="text-[#697586]">
            Tracks availability, DNS, IP, hosting, SSL, content hash, payment IDs/gateways &amp; blacklist status
          </span>
        </div>
        <span className="font-mono text-[#52677F]">
          Last tick: {lastTickAt ? lastTickAt.slice(0, 19).replace('T', ' ') : 'Awaiting first tick'}
        </span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="ct-card p-4">
          <div className="text-xs text-[#697586]">Actively Monitored</div>
          <div className="text-2xl font-semibold text-[#183153] tabular-nums mt-1">
            {watchlist.filter((w) => w.monitoringStatus === 'Active Monitoring').length}
          </div>
        </div>
        <div className="ct-card p-4">
          <div className="text-xs text-[#697586]">Content / Infra Change Alerts</div>
          <div className="text-2xl font-semibold text-[#8F5A0B] tabular-nums mt-1">
            {watchlist.filter((w) => w.contentChangeAlert).length}
          </div>
        </div>
        <div className="ct-card p-4">
          <div className="text-xs text-[#697586]">Confirmed Taken Down</div>
          <div className="text-2xl font-semibold text-[#1F6E4A] tabular-nums mt-1">
            {watchlist.filter((w) => w.availability === 'Taken Down').length}
          </div>
        </div>
      </div>

      <div className="ct-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse">
            <thead>
              <tr>
                <th className="ct-th">Domain &amp; Case</th>
                <th className="ct-th">Cadence</th>
                <th className="ct-th">Availability</th>
                <th className="ct-th">Alerts</th>
                <th className="ct-th">Monitoring State</th>
                <th className="ct-th">Last Checked</th>
                <th className="ct-th text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {watchlist.length === 0 ? (
                <tr>
                  <td colSpan={7} className="ct-td py-10 text-center text-sm text-[#697586]">
                    No websites are currently on the monitoring watchlist. Add a target URL to start scheduled checks.
                  </td>
                </tr>
              ) : (
                watchlist.map((item) => (
                <tr key={item.id} className="hover:bg-[#F9FAFC]">
                  <td className="ct-td min-w-[220px]">
                    <div className="font-mono text-xs font-medium text-[#183153]">
                      {item.domain}
                    </div>
                    <div className="text-xs text-[#697586] mt-0.5 font-mono">
                      {item.caseId}
                      {item.lastChangeNote ? ` · ${item.lastChangeNote}` : ''}
                    </div>
                  </td>
                  <td className="ct-td text-xs text-[#52677F] whitespace-nowrap">
                    {item.cadence}
                  </td>
                  <td className="ct-td">
                    {!item.currentSnapshot && item.httpCode === 0 && item.lastChecked === 'Not yet live-checked' ? (
                      <StatusTag status="Awaiting Check" tone="neutral" />
                    ) : (
                      <StatusTag
                        status={item.httpCode > 0 ? `${item.availability} (${item.httpCode})` : item.availability}
                        tone={availTone(item.availability)}
                      />
                    )}
                  </td>
                  <td className="ct-td text-xs whitespace-nowrap">
                    {item.contentChangeAlert ? (
                      <span className="inline-flex items-center gap-1 text-[#8F5A0B] font-medium">
                        <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                        Modified
                      </span>
                    ) : (
                      <span className="text-[#697586]">None</span>
                    )}
                  </td>
                  <td className="ct-td">
                    <select
                      value={item.monitoringStatus}
                      onChange={(e) => {
                        const status = e.target.value as MonitoredWebsite['monitoringStatus'];
                        onUpdateMonitor(item.id, {
                          monitoringStatus: status,
                          availability:
                            status === 'Taken Down' ? 'Taken Down' : item.availability,
                          httpCode: status === 'Taken Down' ? 410 : item.httpCode,
                        });
                      }}
                      aria-label={`Monitoring status for ${item.domain}`}
                      className="text-xs bg-white border border-[#DCE3EA] rounded px-2 py-1 text-[#263445]"
                    >
                      <option value="Active Monitoring">Active Monitoring</option>
                      <option value="Paused">Paused</option>
                      <option value="Taken Down">Taken Down</option>
                    </select>
                  </td>
                  <td className="ct-td font-mono text-xs text-[#697586] tabular-nums whitespace-nowrap">
                    {item.lastChecked}
                  </td>
                  <td className="ct-td text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleRunCheck(item)}
                        disabled={checkingId === item.id}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#DCE3EA] bg-white text-xs font-medium text-[#183153] hover:bg-[#EDF2F7] cursor-pointer"
                      >
                        <RefreshCw className={`w-3.5 h-3.5 ${checkingId === item.id ? 'animate-spin' : ''}`} aria-hidden="true" />
                        {checkingId === item.id ? 'Checking...' : 'Check Now'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setDiffItem(item)}
                        aria-label={`View snapshots for ${item.domain}`}
                        className="p-1.5 rounded border border-[#DCE3EA] bg-white text-[#52677F] hover:text-[#183153] hover:bg-[#EDF2F7] cursor-pointer"
                      >
                        <GitCompare className="w-3.5 h-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <ModalShell
        open={modalOpen}
        title="Add Domain to Monitoring Watchlist"
        subtitle="Track status changes and compliance following Section 79(3)(b) notices."
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleAdd} className="space-y-4">
          <div>
            <label htmlFor="mon-url" className="block text-xs font-medium text-[#263445] mb-1">
              Target Domain or URL *
            </label>
            <input
              id="mon-url"
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example-phish.xyz"
              className="ct-input font-mono text-xs"
              required
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="mon-case" className="block text-xs font-medium text-[#263445] mb-1">
                Linked Case
              </label>
              <select
                id="mon-case"
                value={caseId}
                onChange={(e) => setCaseId(e.target.value)}
                className="ct-input"
              >
                {complaints.length === 0 ? (
                  <option value="UNASSIGNED">UNASSIGNED</option>
                ) : (
                  complaints.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.id}
                    </option>
                  ))
                )}
              </select>
            </div>
            <div>
              <label htmlFor="mon-cadence" className="block text-xs font-medium text-[#263445] mb-1">
                Check Cadence
              </label>
              <select
                id="mon-cadence"
                value={cadence}
                onChange={(e) => setCadence(e.target.value as MonitoredWebsite['cadence'])}
                className="ct-input"
              >
                <option value="Every 15 min">Every 15 min</option>
                <option value="Hourly">Hourly</option>
                <option value="Every 6 hours">Every 6 hours</option>
                <option value="Daily">Daily</option>
              </select>
            </div>
          </div>
          <div className="flex justify-end gap-2.5 pt-3 border-t border-[#DCE3EA]">
            <button type="button" onClick={() => setModalOpen(false)} className="ct-btn-secondary">
              Cancel
            </button>
            <button type="submit" className="ct-btn-primary">
              Add to Watchlist
            </button>
          </div>
        </form>
      </ModalShell>

      {/* Snapshot Diff Modal */}
      <ModalShell
        open={Boolean(diffItem)}
        title={diffItem ? `Monitoring Snapshots — ${diffItem.domain}` : ''}
        subtitle="Compares previous and current server snapshots across availability, DNS, IP, SSL, content hash, payment IDs, and blacklist status."
        onClose={() => setDiffItem(null)}
      >
        {diffItem && (
          <div className="space-y-4 text-xs">
            {diffItem.changeAlerts && diffItem.changeAlerts.length > 0 && (
              <div className="bg-[#FDF5E6] border border-[#E6C78A] rounded p-3 space-y-1">
                <div className="font-semibold text-[#8F5A0B]">Detected Change Alerts</div>
                {diffItem.changeAlerts.slice(0, 6).map((a, i) => (
                  <div key={i} className="text-[#263445]">
                    <strong>{a.field}:</strong> {a.previous} → {a.current}{' '}
                    <span className="text-[#697586] font-mono">({a.detectedAt})</span>
                  </div>
                ))}
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {[
                { label: 'Previous Snapshot', snap: diffItem.previousSnapshot },
                { label: 'Current Snapshot', snap: diffItem.currentSnapshot },
              ].map(({ label, snap }) => (
                <div key={label} className="border border-[#DCE3EA] rounded p-3 bg-[#F9FAFC] space-y-1.5">
                  <div className="font-semibold text-[#183153]">{label}</div>
                  {snap ? (
                    <div className="space-y-1 font-mono text-[11px] text-[#263445]">
                      <div>Time: {snap.checkedAt}</div>
                      <div>Status: {snap.availability} (HTTP {snap.httpCode})</div>
                      <div>IPs: {snap.resolvedIps.join(', ') || 'None'}</div>
                      <div>NS: {snap.nsRecords.join(', ') || 'None'}</div>
                      <div>Host: {snap.hostingInfo}</div>
                      <div>SSL: {snap.sslIssuer} ({snap.sslValid === null ? 'N/A' : snap.sslValid ? 'Valid' : 'Invalid'})</div>
                      <div>Content Hash: {snap.contentSha256 ? `${snap.contentSha256.slice(0, 16)}…` : 'None'}</div>
                      <div>Payments: {snap.paymentIds.join(', ') || 'None'}</div>
                      <div>Blacklist: {snap.blacklistListed ? 'Listed' : 'Clean'}</div>
                    </div>
                  ) : (
                    <div className="text-[#697586]">No snapshot recorded yet. Click &ldquo;Check Now&rdquo; to capture a live baseline.</div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </ModalShell>
    </div>
  );
}
