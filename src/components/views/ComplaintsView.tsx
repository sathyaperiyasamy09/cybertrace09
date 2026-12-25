import React, { useMemo, useState } from 'react';
import {
  Search,
  Plus,
  Upload,
  Eye,
  Workflow,
  Download,
  FileSpreadsheet,
} from 'lucide-react';
import type {
  Complaint,
  ComplaintStatus,
  NavModuleId,
  SeverityLevel,
} from '../../types/cybertrace';
import type { NormalizedNcrpRow } from '../../utils/intelligence';
import {
  buildCsvDocument,
  extractIndicators,
  formatInr,
  paginateItems,
} from '../../utils/cybertrace';
import {
  ComplaintStatusTag,
  EmptyState,
  InlineAlert,
  ModalShell,
  PaginationBar,
  SeverityIndicator,
} from '../ui/BadgesAndControls';

interface ComplaintsViewProps {
  complaints: Complaint[];
  indicatorCounts: Record<string, number>;
  onRegisterComplaint: (payload: {
    title: string;
    category: Complaint['category'];
    complainant: string;
    station: string;
    amountInr: number;
    narrative: string;
    sourceFile?: string;
  }) => Complaint;
  onImportComplaints?: (rows: NormalizedNcrpRow[], sourceFile: string) => number;
  onUpdateStatus: (caseId: string, status: ComplaintStatus) => void;
  onOpenInvestigation: (caseId: string) => void;
  onNavigate: (module: NavModuleId) => void;
  showUploadModalInitially?: boolean;
  onCloseInitialUpload?: () => void;
  onExportAudit: (summary: string) => void;
}

const CATEGORIES: Complaint['category'][] = [
  'Phishing Portal',
  'UPI / Financial Fraud',
  'Investment Scam',
  'Identity Impersonation',
  'Malware Distribution',
  'Job / Loan Fraud',
];

export function ComplaintsView({
  complaints,
  indicatorCounts,
  onRegisterComplaint,
  onImportComplaints,
  onUpdateStatus,
  onOpenInvestigation,
  onExportAudit,
  showUploadModalInitially = false,
  onCloseInitialUpload,
}: ComplaintsViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'All' | ComplaintStatus>('All');
  const [severityFilter, setSeverityFilter] = useState<'All' | SeverityLevel>('All');
  const [page, setPage] = useState(1);
  const [selectedComplaint, setSelectedComplaint] = useState<Complaint | null>(null);
  const [uploadOpen, setUploadOpen] = useState(showUploadModalInitially);
  const [ncrpOpen, setNcrpOpen] = useState(false);
  const [ncrpParsing, setNcrpParsing] = useState(false);
  const [ncrpError, setNcrpError] = useState<string | null>(null);
  const [ncrpFileName, setNcrpFileName] = useState('');
  const [ncrpPreviewRows, setNcrpPreviewRows] = useState<NormalizedNcrpRow[]>([]);
  const [ncrpReport, setNcrpReport] = useState<{
    format?: string;
    totalRows: number;
    validRows: number;
    skippedRows: number;
    missingFieldCounts: Record<string, number>;
    errors: string[];
  } | null>(null);
  const [feedback, setFeedback] = useState<{ tone: 'success' | 'error'; message: string } | null>(null);

  // Registration form state
  const [title, setTitle] = useState('');
  const [category, setCategory] = useState<Complaint['category']>('Phishing Portal');
  const [complainant, setComplainant] = useState('');
  const [station, setStation] = useState('Cyber Crime PS, Central Division');
  const [amountInr, setAmountInr] = useState('');
  const [narrative, setNarrative] = useState('');
  const [sourceFile, setSourceFile] = useState<string | undefined>(undefined);
  const [formError, setFormError] = useState<string | null>(null);

  React.useEffect(() => {
    if (showUploadModalInitially) {
      setUploadOpen(true);
    }
  }, [showUploadModalInitially]);

  const closeUpload = () => {
    setUploadOpen(false);
    setFormError(null);
    onCloseInitialUpload?.();
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return complaints.filter((c) => {
      if (statusFilter !== 'All' && c.status !== statusFilter) return false;
      if (severityFilter !== 'All' && c.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        c.id.toLowerCase().includes(q) ||
        c.title.toLowerCase().includes(q) ||
        c.complainant.toLowerCase().includes(q) ||
        c.station.toLowerCase().includes(q) ||
        c.category.toLowerCase().includes(q)
      );
    });
  }, [complaints, search, statusFilter, severityFilter]);

  const paginated = paginateItems(filtered, page, 6);
  const previewIocs = useMemo(() => extractIndicators(narrative), [narrative]);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      setNarrative(text.slice(0, 8000));
      setSourceFile(file.name);
      if (!title.trim()) {
        setTitle(file.name.replace(/\.[^.]+$/, '').replace(/[_-]+/g, ' '));
      }
      setFormError(null);
    } catch {
      setFormError('Could not read the selected file. Please upload plain text, CSV, JSON, or EML files.');
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (title.trim().length < 5) {
      setFormError('Enter a descriptive complaint title (at least 5 characters).');
      return;
    }
    if (complainant.trim().length < 2) {
      setFormError('Enter the complainant name or anonymized reference.');
      return;
    }
    if (narrative.trim().length < 15) {
      setFormError('Provide a complaint narrative (at least 15 characters) or upload a complaint file.');
      return;
    }
    const numericAmount = Math.max(0, Number(amountInr) || 0);
    const created = onRegisterComplaint({
      title: title.trim(),
      category,
      complainant: complainant.trim(),
      station: station.trim() || 'State Cyber Crime Cell',
      amountInr: numericAmount,
      narrative: narrative.trim(),
      sourceFile,
    });
    setFeedback({
      tone: 'success',
      message: `Complaint ${created.id} registered and ${previewIocs.length} indicator(s) extracted into the case docket.`,
    });
    setTitle('');
    setComplainant('');
    setAmountInr('');
    setNarrative('');
    setSourceFile(undefined);
    setPage(1);
    closeUpload();
  };

  const handleNcrpFileSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setNcrpError(null);
    setNcrpParsing(true);
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let bin = '';
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      const contentBase64 = btoa(bin);
      const res = await fetch('/api/ncrp/parse', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fileName: file.name, contentBase64 }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not parse NCRP file.');
      setNcrpFileName(file.name);
      const rows = Array.isArray(data.rows) ? data.rows : [];
      setNcrpPreviewRows(rows);
      setNcrpReport({
        format: data.format,
        totalRows: typeof data.totalRows === 'number' ? data.totalRows : rows.length,
        validRows: typeof data.validRows === 'number' ? data.validRows : rows.length,
        skippedRows: typeof data.skippedRows === 'number' ? data.skippedRows : 0,
        missingFieldCounts: data.missingFieldCounts && typeof data.missingFieldCounts === 'object' ? data.missingFieldCounts : {},
        errors: Array.isArray(data.errors) ? data.errors : [],
      });
    } catch (err) {
      setNcrpError(err instanceof Error ? err.message : 'Failed to read spreadsheet.');
      setNcrpPreviewRows([]);
      setNcrpReport(null);
    } finally {
      setNcrpParsing(false);
    }
  };

  const handleConfirmNcrpImport = () => {
    if (!onImportComplaints || ncrpPreviewRows.length === 0) return;
    const count = onImportComplaints(ncrpPreviewRows, ncrpFileName);
    setFeedback({
      tone: 'success',
      message: `Imported ${count} NCRP complaint(s) from ${ncrpFileName} into SQLite with automatic indicator extraction (missing fields kept as "Not provided").`,
    });
    setNcrpPreviewRows([]);
    setNcrpReport(null);
    setNcrpFileName('');
    setNcrpOpen(false);
    setPage(1);
  };

  const handleExportCsv = () => {
    const csv = buildCsvDocument(
      ['Case ID', 'Title', 'Category', 'Complainant', 'Station', 'Reported At', 'Loss (INR)', 'Severity', 'Risk Score', 'Status'],
      filtered.map((c) => [
        c.id,
        c.title,
        c.category,
        c.complainant,
        c.station,
        c.reportedAt,
        c.amountInr,
        c.severity,
        c.riskScore,
        c.status,
      ])
    );
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cybertrace_complaints.csv';
    a.click();
    URL.revokeObjectURL(url);
    onExportAudit(`Exported ${filtered.length} complaint record(s) to CSV.`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            Complaint Management
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            Register citizen complaints, upload case files, track assignment status, and initiate automated investigation.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button type="button" onClick={handleExportCsv} className="ct-btn-secondary">
            <Download className="w-4 h-4" aria-hidden="true" />
            Export CSV
          </button>
          {onImportComplaints && (
            <button type="button" onClick={() => setNcrpOpen(true)} className="ct-btn-secondary">
              <FileSpreadsheet className="w-4 h-4" aria-hidden="true" />
              Import NCRP File
            </button>
          )}
          <button
            type="button"
            onClick={() => setUploadOpen(true)}
            className="ct-btn-primary"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Register Complaint
          </button>
        </div>
      </div>

      {feedback && (
        <InlineAlert
          tone={feedback.tone}
          message={feedback.message}
          onDismiss={() => setFeedback(null)}
        />
      )}

      <div className="ct-card overflow-hidden">
        {/* Toolbar */}
        <div className="p-4 border-b border-[#DCE3EA] bg-[#FFFFFF] flex flex-col lg:flex-row lg:items-center gap-3">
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
              placeholder="Search by Case ID, title, complainant, or station..."
              aria-label="Search complaints"
              className="ct-input pl-9"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as 'All' | ComplaintStatus);
                setPage(1);
              }}
              aria-label="Filter by status"
              className="ct-input w-auto min-w-[160px]"
            >
              <option value="All">All Statuses</option>
              <option value="Open">Open</option>
              <option value="Under Investigation">Under Investigation</option>
              <option value="Awaiting Review">Awaiting Review</option>
              <option value="Notice Issued">Notice Issued</option>
              <option value="Closed">Closed</option>
            </select>
            <select
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value as 'All' | SeverityLevel);
                setPage(1);
              }}
              aria-label="Filter by severity"
              className="ct-input w-auto min-w-[140px]"
            >
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>
        </div>

        {/* Table */}
        {complaints.length === 0 ? (
          <EmptyState
            title="No complaint records available. Upload an NCRP complaint file to begin."
            description="No sample or placeholder cases are pre-loaded. Import an actual NCRP .xlsx, .csv, or .json export or register a complaint manually."
            action={
              <div className="flex flex-wrap items-center justify-center gap-2">
                {onImportComplaints && (
                  <button
                    type="button"
                    onClick={() => setNcrpOpen(true)}
                    className="ct-btn-primary"
                  >
                    <FileSpreadsheet className="w-4 h-4" aria-hidden="true" />
                    Upload NCRP File
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setUploadOpen(true)}
                  className="ct-btn-secondary"
                >
                  Register Complaint
                </button>
              </div>
            }
          />
        ) : paginated.items.length === 0 ? (
          <EmptyState
            title="No complaints match your filters"
            description="Adjust your search query or reset filters to view stored complaint records."
            action={
              <button
                type="button"
                onClick={() => {
                  setSearch('');
                  setStatusFilter('All');
                  setSeverityFilter('All');
                }}
                className="ct-btn-secondary"
              >
                Reset Filters
              </button>
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th className="ct-th">Case ID</th>
                  <th className="ct-th">Subject &amp; Station</th>
                  <th className="ct-th">Category</th>
                  <th className="ct-th text-right">Loss (INR)</th>
                  <th className="ct-th text-right">IOCs</th>
                  <th className="ct-th">Severity</th>
                  <th className="ct-th">Status</th>
                  <th className="ct-th text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {paginated.items.map((c) => (
                  <tr key={c.id} className="hover:bg-[#F9FAFC] transition-colors">
                    <td className="ct-td font-mono text-xs font-medium text-[#183153] whitespace-nowrap">
                      {c.id}
                    </td>
                    <td className="ct-td min-w-[230px]">
                      <div className="font-medium text-[#263445]">{c.title}</div>
                      <div className="text-xs text-[#697586] mt-0.5">
                        {c.complainant} · {c.station}
                      </div>
                    </td>
                    <td className="ct-td text-xs text-[#52677F] whitespace-nowrap">
                      {c.category}
                    </td>
                    <td className="ct-td text-right font-mono text-xs tabular-nums whitespace-nowrap">
                      {formatInr(c.amountInr)}
                    </td>
                    <td className="ct-td text-right font-mono text-xs tabular-nums">
                      {indicatorCounts[c.id] || 0}
                    </td>
                    <td className="ct-td">
                      <SeverityIndicator level={c.severity} />
                    </td>
                    <td className="ct-td">
                      <ComplaintStatusTag status={c.status} />
                    </td>
                    <td className="ct-td text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => setSelectedComplaint(c)}
                          aria-label={`View details for ${c.id}`}
                          className="p-1.5 rounded border border-[#DCE3EA] bg-white text-[#52677F] hover:text-[#183153] hover:bg-[#F5F7FA] cursor-pointer"
                        >
                          <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onOpenInvestigation(c.id)}
                          aria-label={`Investigate ${c.id}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#DCE3EA] bg-white text-xs font-medium text-[#183153] hover:bg-[#EDF2F7] cursor-pointer"
                        >
                          <Workflow className="w-3.5 h-3.5" aria-hidden="true" />
                          Investigate
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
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

      {/* Detail Modal */}
      <ModalShell
        open={Boolean(selectedComplaint)}
        title={selectedComplaint ? `${selectedComplaint.id} — ${selectedComplaint.title}` : ''}
        subtitle={
          selectedComplaint
            ? `${selectedComplaint.station} · Reported ${selectedComplaint.reportedAt}`
            : undefined
        }
        onClose={() => setSelectedComplaint(null)}
      >
        {selectedComplaint && (
          <div className="space-y-5">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pb-4 border-b border-[#DCE3EA] text-xs">
              <div>
                <div className="text-[#697586]">Complainant</div>
                <div className="font-medium text-[#263445] mt-0.5">
                  {selectedComplaint.complainant}
                </div>
              </div>
              <div>
                <div className="text-[#697586]">Category</div>
                <div className="font-medium text-[#263445] mt-0.5">
                  {selectedComplaint.category}
                </div>
              </div>
              <div>
                <div className="text-[#697586]">Reported Loss</div>
                <div className="font-mono font-medium text-[#263445] mt-0.5 tabular-nums">
                  {formatInr(selectedComplaint.amountInr)}
                </div>
              </div>
              <div>
                <div className="text-[#697586]">Assigned Officer</div>
                <div className="font-medium text-[#263445] mt-0.5">
                  {selectedComplaint.assignedTo}
                </div>
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold text-[#52677F] mb-1.5">
                Complaint Narrative
              </h3>
              <p className="text-sm text-[#263445] leading-relaxed bg-[#F9FAFC] border border-[#DCE3EA] rounded-md p-4">
                {selectedComplaint.narrative}
              </p>
              {selectedComplaint.sourceFile && (
                <p className="text-xs text-[#697586] mt-1.5">
                  Source attachment: <span className="font-mono">{selectedComplaint.sourceFile}</span>
                </p>
              )}
              {(selectedComplaint.ncrpAckNo || selectedComplaint.crimeAdditionalInfo || selectedComplaint.suspectDetails) && (
                <div className="mt-3 grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs border-t border-[#DCE3EA] pt-3">
                  {selectedComplaint.ncrpAckNo && (
                    <div>
                      <div className="text-[#697586]">NCRP Acknowledgement No.</div>
                      <div className="font-mono font-medium text-[#183153] mt-0.5">{selectedComplaint.ncrpAckNo}</div>
                    </div>
                  )}
                  {selectedComplaint.sourcePlatform && (
                    <div>
                      <div className="text-[#697586]">Source Platform</div>
                      <div className="font-medium text-[#263445] mt-0.5">{selectedComplaint.sourcePlatform}</div>
                    </div>
                  )}
                  {selectedComplaint.crimeAdditionalInfo && (
                    <div className="sm:col-span-2">
                      <div className="text-[#697586]">Crime Additional Information</div>
                      <div className="text-[#263445] mt-0.5 bg-[#F9FAFC] border border-[#DCE3EA] rounded p-2.5">{selectedComplaint.crimeAdditionalInfo}</div>
                    </div>
                  )}
                  {selectedComplaint.suspectDetails && (
                    <div className="sm:col-span-2">
                      <div className="text-[#697586]">Suspect Details</div>
                      <div className="text-[#263445] mt-0.5 bg-[#F9FAFC] border border-[#DCE3EA] rounded p-2.5">{selectedComplaint.suspectDetails}</div>
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-3 border-t border-[#DCE3EA]">
              <div className="flex items-center gap-2">
                <label
                  htmlFor="detail-status-select"
                  className="text-xs font-medium text-[#52677F]"
                >
                  Update Status:
                </label>
                <select
                  id="detail-status-select"
                  value={selectedComplaint.status}
                  onChange={(e) => {
                    const next = e.target.value as ComplaintStatus;
                    onUpdateStatus(selectedComplaint.id, next);
                    setSelectedComplaint({ ...selectedComplaint, status: next });
                  }}
                  className="ct-input w-auto"
                >
                  <option value="Open">Open</option>
                  <option value="Under Investigation">Under Investigation</option>
                  <option value="Awaiting Review">Awaiting Review</option>
                  <option value="Notice Issued">Notice Issued</option>
                  <option value="Closed">Closed</option>
                </select>
              </div>
              <button
                type="button"
                onClick={() => {
                  const id = selectedComplaint.id;
                  setSelectedComplaint(null);
                  onOpenInvestigation(id);
                }}
                className="ct-btn-primary"
              >
                Open AI Investigation
              </button>
            </div>
          </div>
        )}
      </ModalShell>

      {/* Register / Upload Modal */}
      <ModalShell
        open={uploadOpen}
        title="Register Complaint / Upload Case File"
        subtitle="Indicators (URLs, domains, IPs, phones, UPI handles) are automatically parsed on submission."
        onClose={closeUpload}
      >
        <form onSubmit={handleSubmit} className="space-y-4">
          {formError && <InlineAlert tone="error" message={formError} />}

          <div className="border border-dashed border-[#C5D0DC] rounded-md bg-[#F9FAFC] p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <div className="text-xs font-semibold text-[#183153]">
                Import from file (optional)
              </div>
              <div className="text-xs text-[#697586] mt-0.5">
                Supports .txt, .csv, .json, or .eml complaint exports.
                {sourceFile ? ` Loaded: ${sourceFile}` : ''}
              </div>
            </div>
            <label className="ct-btn-secondary cursor-pointer">
              <Upload className="w-4 h-4" aria-hidden="true" />
              Choose File
              <input
                type="file"
                accept=".txt,.csv,.json,.eml,.log"
                onChange={handleFileUpload}
                className="sr-only"
              />
            </label>
          </div>

          <div>
            <label htmlFor="cmp-title" className="block text-xs font-medium text-[#263445] mb-1">
              Complaint Title *
            </label>
            <input
              id="cmp-title"
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Fake Bank KYC Verification SMS Portal"
              className="ct-input"
              required
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="cmp-category" className="block text-xs font-medium text-[#263445] mb-1">
                Offence Category
              </label>
              <select
                id="cmp-category"
                value={category}
                onChange={(e) => setCategory(e.target.value as Complaint['category'])}
                className="ct-input"
              >
                {CATEGORIES.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="cmp-amount" className="block text-xs font-medium text-[#263445] mb-1">
                Reported Financial Loss (INR)
              </label>
              <input
                id="cmp-amount"
                type="number"
                min="0"
                step="100"
                value={amountInr}
                onChange={(e) => setAmountInr(e.target.value)}
                placeholder="0"
                className="ct-input tabular-nums"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="cmp-complainant" className="block text-xs font-medium text-[#263445] mb-1">
                Complainant Name / Ref *
              </label>
              <input
                id="cmp-complainant"
                type="text"
                value={complainant}
                onChange={(e) => setComplainant(e.target.value)}
                placeholder="e.g. V. Deshpande"
                className="ct-input"
                required
              />
            </div>
            <div>
              <label htmlFor="cmp-station" className="block text-xs font-medium text-[#263445] mb-1">
                Reporting Police Station / Unit
              </label>
              <input
                id="cmp-station"
                type="text"
                value={station}
                onChange={(e) => setStation(e.target.value)}
                className="ct-input"
              />
            </div>
          </div>

          <div>
            <label htmlFor="cmp-narrative" className="block text-xs font-medium text-[#263445] mb-1">
              Complaint Narrative *
            </label>
            <textarea
              id="cmp-narrative"
              rows={5}
              value={narrative}
              onChange={(e) => setNarrative(e.target.value)}
              placeholder="Paste incident narrative, URLs, suspicious domains, IPv4 addresses, phone numbers, email addresses, or UPI handles..."
              className="ct-input leading-relaxed"
              required
            />
            <div className="text-xs text-[#697586] mt-1.5 tabular-nums">
              Live parser preview: <strong className="text-[#183153]">{previewIocs.length}</strong> indicator(s) detected in text.
            </div>
          </div>

          <div className="flex items-center justify-end gap-2.5 pt-3 border-t border-[#DCE3EA]">
            <button type="button" onClick={closeUpload} className="ct-btn-secondary">
              Cancel
            </button>
            <button type="submit" className="ct-btn-primary">
              Register &amp; Extract Indicators
            </button>
          </div>
        </form>
      </ModalShell>

      {/* NCRP Bulk Import Modal */}
      <ModalShell
        open={ncrpOpen}
        title="Import NCRP Complaint Export (.xlsx / .csv / .json)"
        subtitle="Validates rows and maps Acknowledgement No., Crime Additional Information, Suspect Details, Fraud Amount, and Station metadata without inventing missing fields."
        onClose={() => {
          setNcrpOpen(false);
          setNcrpError(null);
        }}
      >
        <div className="space-y-4">
          {ncrpError && <InlineAlert tone="error" message={ncrpError} />}
          <div className="border border-dashed border-[#C5D0DC] rounded-md bg-[#F9FAFC] p-5 text-center space-y-2">
            <label className="ct-btn-secondary cursor-pointer">
              <Upload className="w-4 h-4" aria-hidden="true" />
              {ncrpParsing ? 'Validating File...' : 'Select NCRP .xlsx, .csv, or .json File'}
              <input
                type="file"
                accept=".xlsx,.csv,.json"
                onChange={handleNcrpFileSelect}
                className="sr-only"
              />
            </label>
            <p className="text-[11px] text-[#697586]">
              Supports up to 500 complaints per upload (max 8 MB). Missing fields are honestly marked as &ldquo;Not provided&rdquo;.
            </p>
          </div>

          {ncrpReport && (
            <div className="bg-[#F9FAFC] border border-[#DCE3EA] rounded-md p-3 text-xs space-y-1.5">
              <div className="flex flex-wrap items-center gap-4 font-medium text-[#183153]">
                <span>Total rows: {ncrpReport.totalRows}</span>
                <span className="text-[#1F6E4A]">Valid: {ncrpReport.validRows}</span>
                <span className={ncrpReport.skippedRows > 0 ? 'text-[#8F5A0B]' : 'text-[#52677F]'}>
                  Skipped: {ncrpReport.skippedRows}
                </span>
                {ncrpReport.format && <span className="font-mono uppercase text-[#697586]">{ncrpReport.format}</span>}
              </div>
              {Object.keys(ncrpReport.missingFieldCounts).length > 0 && (
                <div className="text-[#8F5A0B]">
                  Missing fields reported:{' '}
                  {Object.entries(ncrpReport.missingFieldCounts)
                    .map(([k, v]) => `${k} (${v})`)
                    .join(', ')}
                </div>
              )}
              {ncrpReport.errors.length > 0 && (
                <ul className="text-[#9B2C2C] space-y-0.5 max-h-24 overflow-y-auto">
                  {ncrpReport.errors.slice(0, 8).map((err, i) => (
                    <li key={i}>• {err}</li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {ncrpPreviewRows.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-[#183153]">
                Preview ({ncrpPreviewRows.length} valid row(s) from {ncrpFileName})
              </div>
              <div className="max-h-64 overflow-y-auto border border-[#DCE3EA] rounded-md">
                <table className="w-full text-xs border-collapse">
                  <thead className="bg-[#F9FAFC] sticky top-0">
                    <tr>
                      <th className="ct-th py-2">Ack No / Title</th>
                      <th className="ct-th py-2">Category</th>
                      <th className="ct-th py-2 text-right">Loss (INR)</th>
                      <th className="ct-th py-2 text-right">IOCs</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ncrpPreviewRows.map((row, idx) => (
                      <tr key={idx} className="border-t border-[#EEF2F6]">
                        <td className="ct-td py-2">
                          <div className="font-medium text-[#263445]">{row.title}</div>
                          {row.suspectDetails && (
                            <div className="text-[11px] text-[#697586] truncate max-w-[260px]">
                              Suspect: {row.suspectDetails}
                            </div>
                          )}
                          {row.missingFields && row.missingFields.length > 0 && (
                            <div className="text-[10px] text-[#8F5A0B]">
                              Missing: {row.missingFields.join(', ')}
                            </div>
                          )}
                        </td>
                        <td className="ct-td py-2 whitespace-nowrap">{row.category}</td>
                        <td className="ct-td py-2 text-right font-mono tabular-nums">{formatInr(row.amountInr)}</td>
                        <td className="ct-td py-2 text-right font-mono tabular-nums">
                          {extractIndicators(`${row.title}\n${row.narrative}`).length}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="flex justify-end gap-2.5 pt-3 border-t border-[#DCE3EA]">
            <button type="button" onClick={() => setNcrpOpen(false)} className="ct-btn-secondary">
              Cancel
            </button>
            <button
              type="button"
              onClick={handleConfirmNcrpImport}
              disabled={ncrpPreviewRows.length === 0}
              className="ct-btn-primary"
            >
              Import {ncrpPreviewRows.length > 0 ? `${ncrpPreviewRows.length} Complaint(s)` : ''}
            </button>
          </div>
        </div>
      </ModalShell>
    </div>
  );
}
