import React, { useMemo, useState } from 'react';
import {
  Search,
  Copy,
  Check,
  Download,
  ScanText,
  Plus,
} from 'lucide-react';
import type { Complaint, Indicator, IndicatorType } from '../../types/cybertrace';
import {
  buildCsvDocument,
  extractIndicators,
  paginateItems,
} from '../../utils/cybertrace';
import {
  detectLookalikeDomain,
  generateLookalikeVariations,
} from '../../utils/intelligence';
import {
  EmptyState,
  InlineAlert,
  PaginationBar,
  StatusTag,
} from '../ui/BadgesAndControls';

interface IndicatorExtractionViewProps {
  complaints: Complaint[];
  indicators: Indicator[];
  onAddIndicators: (
    caseId: string,
    raw: Array<{ type: IndicatorType; value: string; confidence: 'High' | 'Medium' | 'Low' }>,
    source: Indicator['source']
  ) => number;
  onUpdateIndicatorStatus: (id: string, status: Indicator['status']) => void;
  onExportAudit: (summary: string) => void;
}

const IOC_TYPES: Array<'All' | IndicatorType> = [
  'All',
  'URL',
  'Domain',
  'IPv4',
  'Email',
  'Phone',
  'UPI ID',
  'Bank Account',
  'Crypto Wallet',
  'Social Media',
  'Payment Link',
  'QR Reference',
];

export function IndicatorExtractionView({
  complaints,
  indicators,
  onAddIndicators,
  onUpdateIndicatorStatus,
  onExportAudit,
}: IndicatorExtractionViewProps) {
  const [rawText, setRawText] = useState('');
  const [targetCaseId, setTargetCaseId] = useState(complaints[0]?.id || '');
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<'All' | IndicatorType>('All');
  const [caseFilter, setCaseFilter] = useState<string>('All');
  const [page, setPage] = useState(1);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [alert, setAlert] = useState<{ tone: 'success' | 'info' | 'warning'; message: string } | null>(null);
  const [lookalikeInput, setLookalikeInput] = useState('');

  const lookalikeCheck = useMemo(
    () => (lookalikeInput.trim() ? detectLookalikeDomain(lookalikeInput) : null),
    [lookalikeInput]
  );
  const lookalikeVariants = useMemo(
    () => (lookalikeInput.trim() ? generateLookalikeVariations(lookalikeInput) : []),
    [lookalikeInput]
  );

  const previewExtracted = useMemo(() => extractIndicators(rawText), [rawText]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return indicators.filter((ind) => {
      if (typeFilter !== 'All' && ind.type !== typeFilter) return false;
      if (caseFilter !== 'All' && ind.caseId !== caseFilter) return false;
      if (!q) return true;
      return (
        ind.value.toLowerCase().includes(q) ||
        ind.caseId.toLowerCase().includes(q) ||
        ind.type.toLowerCase().includes(q)
      );
    });
  }, [indicators, search, typeFilter, caseFilter]);

  const paginated = paginateItems(filtered, page, 8);

  const handleExtractAndSave = () => {
    if (!targetCaseId) return;
    if (previewExtracted.length === 0) {
      setAlert({
        tone: 'warning',
        message: 'No URLs, domains, IPs, emails, phones, UPI handles, or account numbers were found in the submitted text.',
      });
      return;
    }
    const addedCount = onAddIndicators(targetCaseId, previewExtracted, 'Deterministic Parser');
    setAlert({
      tone: 'success',
      message:
        addedCount > 0
          ? `Added ${addedCount} new indicator(s) to ${targetCaseId} (${previewExtracted.length - addedCount} duplicate(s) skipped).`
          : `All ${previewExtracted.length} parsed indicator(s) already exist in ${targetCaseId}.`,
    });
    setRawText('');
    setPage(1);
  };

  const handleCopy = (id: string, value: string) => {
    navigator.clipboard?.writeText(value).catch(() => {});
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
  };

  const handleExportCsv = () => {
    const csv = buildCsvDocument(
      ['Indicator ID', 'Case ID', 'Type', 'Value', 'Confidence', 'Source', 'Status', 'First Seen'],
      filtered.map((i) => [
        i.id,
        i.caseId,
        i.type,
        i.value,
        i.confidence,
        i.source,
        i.status,
        i.firstSeen,
      ])
    );
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cybertrace_indicators.csv';
    a.click();
    URL.revokeObjectURL(url);
    onExportAudit(`Exported ${filtered.length} indicator(s) to CSV.`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            Indicator Extraction
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            Parse unstructured complaints, emails, or SMS transcripts into standardized indicators of compromise (IOCs).
          </p>
        </div>
        <button type="button" onClick={handleExportCsv} className="ct-btn-secondary">
          <Download className="w-4 h-4" aria-hidden="true" />
          Export IOCs (CSV)
        </button>
      </div>

      {alert && (
        <InlineAlert
          tone={alert.tone}
          message={alert.message}
          onDismiss={() => setAlert(null)}
        />
      )}

      {/* Extraction Workbench */}
      <div className="ct-card p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[#183153]">
              Text Parser Workbench
            </h2>
            <p className="text-xs text-[#697586] mt-0.5">
              Extracts URLs, domains, IPv4 addresses, emails, phone numbers, UPI handles, bank account refs, and crypto wallets.
            </p>
          </div>
          <select
            value={targetCaseId}
            onChange={(e) => setTargetCaseId(e.target.value)}
            aria-label="Target case for extracted indicators"
            className="ct-input w-auto min-w-[200px]"
          >
            {complaints.map((c) => (
              <option key={c.id} value={c.id}>
                Assign to {c.id}
              </option>
            ))}
          </select>
        </div>

        <textarea
          rows={4}
          value={rawText}
          onChange={(e) => setRawText(e.target.value)}
          placeholder="Paste raw SMS, email headers, bank notice, or WhatsApp transcript here..."
          aria-label="Raw text for indicator extraction"
          className="ct-input font-mono text-xs leading-relaxed"
        />

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="text-xs text-[#52677F] tabular-nums flex items-center gap-2">
            <ScanText className="w-4 h-4 text-[#356A9A]" aria-hidden="true" />
            <span>
              Detected <strong className="text-[#183153]">{previewExtracted.length}</strong> indicator(s)
              {previewExtracted.length > 0
                ? `: ${previewExtracted
                    .slice(0, 3)
                    .map((i) => `${i.type} (${i.value.slice(0, 28)})`)
                    .join(' · ')}`
                : ''}
            </span>
          </div>
          <button
            type="button"
            onClick={handleExtractAndSave}
            disabled={!rawText.trim()}
            className="ct-btn-primary"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Extract &amp; Save to Case
          </button>
        </div>
      </div>

      {/* Lookalike Domain & Variation Checker */}
      <div className="ct-card p-5 space-y-3">
        <div>
          <h2 className="text-sm font-semibold text-[#183153]">
            Lookalike Domain, Typo &amp; TLD Variation Checker
          </h2>
          <p className="text-xs text-[#697586] mt-0.5">
            Checks submitted domains against protected Indian banking/government brands and generates typo/TLD variants for proactive patrolling.
          </p>
        </div>
        <div className="flex flex-col sm:flex-row gap-2.5">
          <input
            type="text"
            value={lookalikeInput}
            onChange={(e) => setLookalikeInput(e.target.value)}
            placeholder="e.g. sbi-kyc-update-alert.xyz or sb1.co.in"
            aria-label="Check lookalike domain"
            className="ct-input font-mono text-xs"
          />
        </div>
        {lookalikeInput.trim() && (
          <div className="text-xs space-y-2 pt-1">
            {lookalikeCheck ? (
              <div className="bg-[#FDF5E6] border border-[#E6C78A] rounded p-3 text-[#263445]">
                <strong className="text-[#8F5A0B]">
                  {lookalikeCheck.variationType} ({lookalikeCheck.similarity}% similarity) — {lookalikeCheck.matchedBrand}
                </strong>
                <div className="mt-0.5">{lookalikeCheck.reason}</div>
              </div>
            ) : (
              <div className="bg-[#F9FAFC] border border-[#DCE3EA] rounded p-2.5 text-[#52677F]">
                No direct impersonation match against protected brand list. Check generated variations below for monitoring.
              </div>
            )}
            {lookalikeVariants.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {lookalikeVariants.map((v) => (
                  <span key={v} className="font-mono text-[11px] px-2 py-0.5 rounded border border-[#DCE3EA] bg-[#F9FAFC] text-[#52677F]">
                    {v}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Indicator Registry Table */}
      <div className="ct-card overflow-hidden">
        <div className="p-4 border-b border-[#DCE3EA] flex flex-col lg:flex-row lg:items-center gap-3">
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
              placeholder="Search indicator value, type, or Case ID..."
              aria-label="Search indicators"
              className="ct-input pl-9"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={typeFilter}
              onChange={(e) => {
                setTypeFilter(e.target.value as 'All' | IndicatorType);
                setPage(1);
              }}
              aria-label="Filter by indicator type"
              className="ct-input w-auto min-w-[150px]"
            >
              {IOC_TYPES.map((t) => (
                <option key={t} value={t}>
                  {t === 'All' ? 'All IOC Types' : t}
                </option>
              ))}
            </select>
            <select
              value={caseFilter}
              onChange={(e) => {
                setCaseFilter(e.target.value);
                setPage(1);
              }}
              aria-label="Filter by case ID"
              className="ct-input w-auto min-w-[150px]"
            >
              <option value="All">All Cases</option>
              {complaints.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id}
                </option>
              ))}
            </select>
          </div>
        </div>

        {paginated.items.length === 0 ? (
          <EmptyState
            title="No indicators match your filter"
            description="Paste text into the parser above or reset your search filters."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th className="ct-th">Case ID</th>
                  <th className="ct-th">Type</th>
                  <th className="ct-th">Indicator Value</th>
                  <th className="ct-th">Confidence</th>
                  <th className="ct-th">Source</th>
                  <th className="ct-th">Status</th>
                  <th className="ct-th text-right">Copy</th>
                </tr>
              </thead>
              <tbody>
                {paginated.items.map((ind) => (
                  <tr key={ind.id} className="hover:bg-[#F9FAFC]">
                    <td className="ct-td font-mono text-xs text-[#183153] whitespace-nowrap">
                      {ind.caseId}
                    </td>
                    <td className="ct-td text-xs font-medium text-[#52677F] whitespace-nowrap">
                      {ind.type}
                    </td>
                    <td className="ct-td font-mono text-xs text-[#263445] break-all max-w-[320px]">
                      {ind.value}
                    </td>
                    <td className="ct-td">
                      <StatusTag
                        status={ind.confidence}
                        tone={
                          ind.confidence === 'High'
                            ? 'success'
                            : ind.confidence === 'Medium'
                              ? 'steel'
                              : 'neutral'
                        }
                      />
                    </td>
                    <td className="ct-td text-xs text-[#697586] whitespace-nowrap">
                      {ind.source}
                    </td>
                    <td className="ct-td">
                      <select
                        value={ind.status}
                        onChange={(e) =>
                          onUpdateIndicatorStatus(
                            ind.id,
                            e.target.value as Indicator['status']
                          )
                        }
                        aria-label={`Status for ${ind.value}`}
                        className="text-xs bg-white border border-[#DCE3EA] rounded px-2 py-1 text-[#263445]"
                      >
                        <option value="Active">Active</option>
                        <option value="Verified">Verified</option>
                        <option value="Takedown Requested">Takedown Requested</option>
                        <option value="Benign">Benign</option>
                      </select>
                    </td>
                    <td className="ct-td text-right">
                      <button
                        type="button"
                        onClick={() => handleCopy(ind.id, ind.value)}
                        aria-label={`Copy ${ind.value}`}
                        className="p-1.5 rounded border border-[#DCE3EA] bg-white text-[#52677F] hover:text-[#183153] hover:bg-[#F5F7FA] cursor-pointer"
                      >
                        {copiedId === ind.id ? (
                          <Check className="w-3.5 h-3.5 text-[#1F6E4A]" aria-hidden="true" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        )}
                      </button>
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
    </div>
  );
}
