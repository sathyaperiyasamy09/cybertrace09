import React, { useMemo, useState } from 'react';
import { Printer, Download, Loader2, FileText, FileSpreadsheet } from 'lucide-react';
import type { AppState, BlacklistEntry, InvestigationJob } from '../../types/cybertrace';
import { buildCsvDocument, formatBytes, formatInr, nowTimestamp } from '../../utils/cybertrace';
import { buildConsolidatedIntelligenceRecords } from '../../utils/intelligence';
import { InlineAlert, SeverityIndicator } from '../ui/BadgesAndControls';

interface InvestigationReportsViewProps {
  state: AppState;
  blacklist?: BlacklistEntry[];
  jobs?: InvestigationJob[];
  selectedCaseId: string;
  onSelectCase: (caseId: string) => void;
  onSaveBrief: (caseId: string, brief: string) => void;
  onExportAudit: (summary: string) => void;
}

export function InvestigationReportsView({
  state,
  blacklist = [],
  jobs = [],
  selectedCaseId,
  onSelectCase,
  onSaveBrief,
  onExportAudit,
}: InvestigationReportsViewProps) {
  const complaint =
    state.complaints.find((c) => c.id === selectedCaseId) || state.complaints[0];
  const [generating, setGenerating] = useState(false);
  const [exportingXlsx, setExportingXlsx] = useState(false);
  const [alert, setAlert] = useState<{ tone: 'error' | 'success'; message: string } | null>(null);

  const consolidatedRecords = useMemo(
    () => buildConsolidatedIntelligenceRecords({ state, blacklist }),
    [state, blacklist]
  );

  if (!complaint) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            Investigation Reports
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            Compile structured case dossiers formatted for senior police review, evidentiary record keeping, and statutory proceedings.
          </p>
        </div>
        <div className="ct-card p-10 text-center space-y-2">
          <h2 className="text-base font-semibold text-[#183153]">
            No complaint records available. Upload an NCRP complaint file to begin.
          </h2>
          <p className="text-sm text-[#697586]">
            Investigation dossiers and consolidated intelligence exports are generated strictly from records stored in the database.
          </p>
        </div>
      </div>
    );
  }

  const caseIndicators = state.indicators.filter((i) => i.caseId === complaint.id);
  const caseEvidence = state.evidence.filter((e) => e.caseId === complaint.id);
  const caseNotices = state.notices.filter((n) => n.caseId === complaint.id);
  const caseInspection = state.inspections.find((i) => i.caseId === complaint.id);
  const caseJob = jobs.find((j) => j.caseId === complaint.id);
  const risk = state.riskAssessments.find((r) => r.caseId === complaint.id);
  const savedBrief = state.reportBriefs[complaint.id];

  const handleExportConsolidatedCsv = () => {
    const csv = buildCsvDocument(
      [
        'Domain',
        'URL',
        'Complaints',
        'Blacklist Status',
        'Payment Methods',
        'Payment Gateways',
        'Payment Risk Score',
        'Classification',
        'Overall Risk Score',
        'Severity',
        'Evidence Refs',
        'SHA-256 Hashes',
        'Human Verification',
        'Latest Monitoring',
      ],
      consolidatedRecords.map((r) => [
        r.domain,
        r.url,
        r.associatedComplaints.join('; '),
        r.blacklistStatus,
        r.paymentMethods.join('; '),
        r.paymentGateways.join('; '),
        r.paymentRiskScore,
        r.websiteClassification,
        r.overallRiskScore,
        r.riskSeverity,
        r.evidenceRefs.join('; '),
        r.sha256Hashes.join('; '),
        r.humanVerification,
        r.latestMonitoringStatus,
      ])
    );
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'CYBERTRACE_Consolidated_Intelligence.csv';
    a.click();
    URL.revokeObjectURL(url);
    onExportAudit(`Exported ${consolidatedRecords.length} consolidated intelligence record(s) to CSV.`);
  };

  const handleExportConsolidatedXlsx = async () => {
    setExportingXlsx(true);
    setAlert(null);
    try {
      const res = await fetch('/api/intelligence/export-xlsx', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ records: consolidatedRecords }),
      });
      if (!res.ok) throw new Error('XLSX export failed.');
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'CYBERTRACE_Consolidated_Intelligence.xlsx';
      a.click();
      URL.revokeObjectURL(url);
      onExportAudit(`Exported ${consolidatedRecords.length} consolidated intelligence record(s) to XLSX.`);
      setAlert({ tone: 'success', message: 'Consolidated Intelligence workbook downloaded (.xlsx).' });
    } catch (err) {
      setAlert({ tone: 'error', message: err instanceof Error ? err.message : 'Unable to export XLSX.' });
    } finally {
      setExportingXlsx(false);
    }
  };

  const handleGenerateBrief = async () => {
    setGenerating(true);
    setAlert(null);
    try {
      const response = await fetch('/api/generate-report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          complaint,
          indicators: caseIndicators,
          riskAssessment: risk,
          evidenceCount: caseEvidence.length,
          noticesCount: caseNotices.length,
        }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Failed to generate report brief.');
      onSaveBrief(complaint.id, data.brief);
      setAlert({ tone: 'success', message: 'Executive summary brief generated and attached to dossier.' });
    } catch (err) {
      setAlert({
        tone: 'error',
        message: err instanceof Error ? err.message : 'Unable to reach report generation endpoint.',
      });
    } finally {
      setGenerating(false);
    }
  };

  const handleDownloadJson = () => {
    const payload = {
      generatedAt: nowTimestamp(),
      case: complaint,
      executiveBrief: savedBrief || complaint.narrative,
      riskAssessment: risk,
      indicators: caseIndicators,
      evidence: caseEvidence,
      notices: caseNotices.map(({ id, referenceNumber, intermediaryName, status, targetUrls }) => ({
        id,
        referenceNumber,
        intermediaryName,
        status,
        targetUrls,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${complaint.id}_investigation_dossier.json`;
    a.click();
    URL.revokeObjectURL(url);
    onExportAudit(`Exported JSON dossier for ${complaint.id}.`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 no-print">
        <div>
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            Investigation Reports
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            Compile structured case dossiers formatted for senior police review, evidentiary record keeping, and statutory proceedings.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <select
            value={complaint.id}
            onChange={(e) => {
              onSelectCase(e.target.value);
              setAlert(null);
            }}
            aria-label="Select case dossier"
            className="ct-input w-auto min-w-[220px]"
          >
            {state.complaints.map((c) => (
              <option key={c.id} value={c.id}>
                {c.id} — {c.title.slice(0, 30)}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={handleGenerateBrief}
            disabled={generating}
            className="ct-btn-secondary"
          >
            {generating ? (
              <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
            ) : (
              <FileText className="w-4 h-4" aria-hidden="true" />
            )}
            {generating ? 'Drafting...' : 'AI Executive Brief'}
          </button>
          <button type="button" onClick={handleDownloadJson} className="ct-btn-secondary">
            <Download className="w-4 h-4" aria-hidden="true" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="ct-btn-primary"
          >
            <Printer className="w-4 h-4" aria-hidden="true" />
            Print / PDF
          </button>
        </div>
      </div>

      {alert && (
        <div className="no-print">
          <InlineAlert
            tone={alert.tone}
            message={alert.message}
            onDismiss={() => setAlert(null)}
          />
        </div>
      )}

      {/* Printable Official Report Document */}
      <article className="ct-card p-6 sm:p-10 space-y-8 print-only-full">
        <header className="border-b-2 border-[#183153] pb-5 flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div>
            <div className="text-xs font-semibold tracking-wider text-[#52677F]">
              STATE CYBER CRIME INVESTIGATION CELL
            </div>
            <h2 className="text-xl font-bold text-[#183153] mt-1">
              Preliminary Digital Investigation Dossier
            </h2>
            <p className="text-xs text-[#697586] mt-1">
              CYBERTRACE — Agentic AI-Powered Cyber Patrolling and Digital Intelligence System
            </p>
          </div>
          <div className="text-left sm:text-right text-xs font-mono text-[#263445] space-y-0.5 tabular-nums">
            <div>Case ID: <strong>{complaint.id}</strong></div>
            <div>Generated: {nowTimestamp()}</div>
            <div>Classification: Restricted — Official Use</div>
          </div>
        </header>

        {/* Case Metadata */}
        <section className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs bg-[#F9FAFC] border border-[#DCE3EA] rounded-md p-4">
          <div>
            <div className="text-[#697586]">Offence Category</div>
            <div className="font-semibold text-[#263445] mt-0.5">{complaint.category}</div>
          </div>
          <div>
            <div className="text-[#697586]">Reporting Station</div>
            <div className="font-semibold text-[#263445] mt-0.5">{complaint.station}</div>
          </div>
          <div>
            <div className="text-[#697586]">Reported Loss</div>
            <div className="font-mono font-semibold text-[#263445] mt-0.5 tabular-nums">
              {formatInr(complaint.amountInr)}
            </div>
          </div>
          <div>
            <div className="text-[#697586]">Risk Assessment</div>
            <div className="flex items-center gap-2 mt-0.5">
              <span className="font-mono font-semibold text-[#183153] tabular-nums">
                {risk?.overrideScore ?? risk?.calculatedScore ?? complaint.riskScore}/100
              </span>
              <SeverityIndicator level={complaint.severity} />
            </div>
          </div>
        </section>

        {/* 1. Executive Summary */}
        <section className="space-y-2">
          <h3 className="text-sm font-semibold text-[#183153] border-b border-[#DCE3EA] pb-1.5">
            1. Executive Summary
          </h3>
          <p className="text-sm text-[#263445] leading-relaxed whitespace-pre-line">
            {savedBrief || complaint.narrative}
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2 text-xs">
            <div className="bg-[#F9FAFC] border border-[#DCE3EA] rounded p-3">
              <div className="text-[#697586]">Payment Risk Score</div>
              <div className="font-mono font-semibold text-[#8F5A0B] mt-0.5">
                {caseInspection?.paymentIntelligence?.paymentRiskScore ?? risk?.paymentRiskScore ?? 0}/100
              </div>
            </div>
            <div className="bg-[#F9FAFC] border border-[#DCE3EA] rounded p-3">
              <div className="text-[#697586]">Website Classification</div>
              <div className="font-semibold text-[#183153] mt-0.5">
                {caseInspection?.fraudClassification?.category || caseInspection?.verdict || 'Not yet inspected'}
              </div>
            </div>
            <div className="bg-[#F9FAFC] border border-[#DCE3EA] rounded p-3">
              <div className="text-[#697586]">Orchestrator Status</div>
              <div className="font-semibold text-[#263445] mt-0.5">
                {caseJob?.orchestratorTrace ? `${caseJob.orchestratorTrace.plannerMode} (${caseJob.orchestratorTrace.aiStatus})` : 'Manual / Pending job'}
              </div>
            </div>
          </div>
        </section>

        {/* 2. Extracted Indicators */}
        <section className="space-y-2.5">
          <h3 className="text-sm font-semibold text-[#183153] border-b border-[#DCE3EA] pb-1.5">
            2. Extracted Indicators of Compromise ({caseIndicators.length})
          </h3>
          {caseIndicators.length === 0 ? (
            <p className="text-xs text-[#697586]">No indicators recorded for this case.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-xs">
                <thead>
                  <tr>
                    <th className="ct-th py-2">Type</th>
                    <th className="ct-th py-2">Value</th>
                    <th className="ct-th py-2">Confidence</th>
                    <th className="ct-th py-2">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {caseIndicators.map((ind) => (
                    <tr key={ind.id}>
                      <td className="ct-td py-2 font-medium text-[#52677F]">{ind.type}</td>
                      <td className="ct-td py-2 font-mono break-all">{ind.value}</td>
                      <td className="ct-td py-2">{ind.confidence}</td>
                      <td className="ct-td py-2">{ind.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* 3. Digital Evidence Integrity */}
        <section className="space-y-2.5">
          <h3 className="text-sm font-semibold text-[#183153] border-b border-[#DCE3EA] pb-1.5">
            3. Digital Evidence &amp; Chain of Custody ({caseEvidence.length})
          </h3>
          {caseEvidence.length === 0 ? (
            <p className="text-xs text-[#697586]">No sealed digital artifacts attached to this dossier yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-xs">
                <thead>
                  <tr>
                    <th className="ct-th py-2">ID</th>
                    <th className="ct-th py-2">File Name</th>
                    <th className="ct-th py-2">SHA-256 Hash</th>
                    <th className="ct-th py-2 text-right">Size</th>
                    <th className="ct-th py-2">Custody</th>
                  </tr>
                </thead>
                <tbody>
                  {caseEvidence.map((ev) => (
                    <tr key={ev.id}>
                      <td className="ct-td py-2 font-mono">{ev.id}</td>
                      <td className="ct-td py-2">{ev.fileName}</td>
                      <td className="ct-td py-2 font-mono text-[11px] break-all">{ev.sha256}</td>
                      <td className="ct-td py-2 text-right font-mono tabular-nums">
                        {formatBytes(ev.sizeBytes)}
                      </td>
                      <td className="ct-td py-2">{ev.custodyStatus}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* 4. Statutory Actions */}
        <section className="space-y-2.5">
          <h3 className="text-sm font-semibold text-[#183153] border-b border-[#DCE3EA] pb-1.5">
            4. Section 79(3)(b) Notices &amp; Recommendations
          </h3>
          {caseNotices.length > 0 ? (
            <ul className="space-y-1.5 text-xs text-[#263445]">
              {caseNotices.map((n) => (
                <li key={n.id}>
                  <span className="font-mono font-medium text-[#183153]">{n.referenceNumber}</span>{' '}
                  — {n.intermediaryName} ({n.intermediaryType}) · Status: <strong>{n.status}</strong>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-[#697586]">
              No statutory notices drafted for this case yet. Recommended action: verify target URLs and prepare a Section 79(3)(b) takedown notice.
            </p>
          )}
        </section>

        <footer className="pt-6 border-t border-[#DCE3EA] flex flex-col sm:flex-row sm:items-end justify-between gap-4 text-xs text-[#697586]">
          <div>
            <div>Investigating Officer: <strong className="text-[#263445]">{complaint.assignedTo}</strong></div>
            <div>Station: {complaint.station}</div>
          </div>
          <div className="sm:text-right">
            <div className="border-t border-[#C5D0DC] pt-1.5 w-52 sm:ml-auto text-center text-[#52677F]">
              Authorized Officer Signature
            </div>
          </div>
        </footer>
      </article>

      {/* Consolidated Website Intelligence Records */}
      <div className="ct-card overflow-hidden no-print">
        <div className="px-5 py-4 border-b border-[#DCE3EA] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#183153]">
              Consolidated Website Intelligence Records ({consolidatedRecords.length})
            </h2>
            <p className="text-xs text-[#697586] mt-0.5">
              One master intelligence record per investigated domain aggregating complaints, blacklist, payments, risk scores, links, evidence SHA-256 hashes, human verification, and monitoring history.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button type="button" onClick={handleExportConsolidatedCsv} className="ct-btn-secondary text-xs">
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              Export CSV
            </button>
            <button
              type="button"
              onClick={handleExportConsolidatedXlsx}
              disabled={exportingXlsx}
              className="ct-btn-primary text-xs"
            >
              <FileSpreadsheet className="w-3.5 h-3.5" aria-hidden="true" />
              {exportingXlsx ? 'Exporting...' : 'Export XLSX'}
            </button>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs border-collapse">
            <thead>
              <tr>
                <th className="ct-th">Domain</th>
                <th className="ct-th">Cases</th>
                <th className="ct-th">Blacklist</th>
                <th className="ct-th">Payment Risk</th>
                <th className="ct-th">Classification</th>
                <th className="ct-th">Overall Risk</th>
                <th className="ct-th">Evidence SHA-256</th>
                <th className="ct-th">Monitoring</th>
              </tr>
            </thead>
            <tbody>
              {consolidatedRecords.map((rec) => (
                <tr key={rec.domain} className="hover:bg-[#F9FAFC]">
                  <td className="ct-td font-mono font-medium text-[#183153] whitespace-nowrap">{rec.domain}</td>
                  <td className="ct-td font-mono whitespace-nowrap">{rec.associatedComplaints.join(', ')}</td>
                  <td className="ct-td whitespace-nowrap">{rec.blacklistStatus}</td>
                  <td className="ct-td font-mono tabular-nums">{rec.paymentRiskScore}/100</td>
                  <td className="ct-td">{rec.websiteClassification}</td>
                  <td className="ct-td whitespace-nowrap">
                    <span className="font-mono font-semibold mr-1.5">{rec.overallRiskScore}</span>
                    <SeverityIndicator level={rec.riskSeverity} />
                  </td>
                  <td className="ct-td font-mono text-[11px] max-w-[180px] truncate" title={rec.sha256Hashes.join(', ')}>
                    {rec.sha256Hashes.length > 0 ? `${rec.sha256Hashes.length} hash(es): ${rec.sha256Hashes[0].slice(0, 12)}…` : '—'}
                  </td>
                  <td className="ct-td text-[#52677F]">{rec.latestMonitoringStatus}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
