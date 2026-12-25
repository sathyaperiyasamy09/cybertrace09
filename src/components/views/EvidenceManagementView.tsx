import React, { useMemo, useState } from 'react';
import {
  Upload,
  Search,
  ShieldCheck,
  Copy,
  Check,
  Lock,
  Download,
  History,
} from 'lucide-react';
import type { Complaint, EvidenceItem, InvestigationJob } from '../../types/cybertrace';
import {
  computeSha256Hex,
  formatBytes,
  paginateItems,
} from '../../utils/cybertrace';
import {
  EmptyState,
  InlineAlert,
  ModalShell,
  PaginationBar,
  StatusTag,
} from '../ui/BadgesAndControls';
import { getApiDataMode, withDataMode } from '../../utils/apiMode';

interface EvidenceManagementViewProps {
  complaints: Complaint[];
  evidence: EvidenceItem[];
  jobs?: InvestigationJob[];
  investigatorName?: string;
  onRefreshEvidence?: () => void;
  onAddEvidence: (item: EvidenceItem) => void;
  onVerifyEvidence: (id: string) => void;
  onAudit?: (msg: string, caseId?: string) => void;
}

export function EvidenceManagementView({
  complaints,
  evidence,
  jobs = [],
  investigatorName,
  onRefreshEvidence,
  onVerifyEvidence,
  onAudit,
}: EvidenceManagementViewProps) {
  const [search, setSearch] = useState('');
  const [caseFilter, setCaseFilter] = useState('All');
  const [page, setPage] = useState(1);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [custodyItem, setCustodyItem] = useState<EvidenceItem | null>(null);
  const [uploading, setUploading] = useState(false);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [alert, setAlert] = useState<{ tone: 'success' | 'error'; message: string } | null>(null);

  // Upload state
  const [selectedCase, setSelectedCase] = useState(complaints[0]?.id || '');
  const [notes, setNotes] = useState('');
  const [location, setLocation] = useState('Evidence Vault A · Rack 04');
  const [pendingFile, setPendingFile] = useState<{
    name: string;
    type: string;
    size: number;
    sha256: string;
    contentBase64: string;
  } | null>(null);
  const [hashing, setHashing] = useState(false);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return evidence.filter((e) => {
      if (caseFilter !== 'All' && e.caseId !== caseFilter) return false;
      if (!q) return true;
      return (
        e.id.toLowerCase().includes(q) ||
        e.fileName.toLowerCase().includes(q) ||
        e.sha256.toLowerCase().includes(q) ||
        e.caseId.toLowerCase().includes(q)
      );
    });
  }, [evidence, search, caseFilter]);

  const paginated = paginateItems(filtered, page, 6);

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setHashing(true);
    try {
      const buffer = await file.arrayBuffer();
      const hash = await computeSha256Hex(buffer);
      const bytes = new Uint8Array(buffer);
      let bin = '';
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      setPendingFile({
        name: file.name,
        type: file.type || 'application/octet-stream',
        size: file.size,
        sha256: hash,
        contentBase64: btoa(bin),
      });
    } finally {
      setHashing(false);
    }
  };

  const handleSaveEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingFile) {
      setAlert({ tone: 'error', message: 'Select an evidence file to generate its SHA-256 hash.' });
      return;
    }
    setUploading(true);
    const matchingJob = jobs.find((j) => j.caseId === selectedCase);
    try {
      const res = await fetch(withDataMode('/api/evidence/upload'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          dataMode: getApiDataMode(),
          caseId: selectedCase || complaints[0]?.id || 'UNASSIGNED',
          investigationId: matchingJob?.jobId,
          originalFileName: pendingFile.name,
          fileType: pendingFile.type,
          contentBase64: pendingFile.contentBase64,
          collectedBy: investigatorName || 'Investigator',
          storageLocation: location.trim() || 'Server Evidence Vault (data/evidence-files)',
          notes: notes.trim() || 'Digital artifact uploaded and hashed on server via CYBERTRACE.',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Server evidence upload failed.');
      onRefreshEvidence?.();
      onAudit?.(
        `Uploaded server-vault evidence ${data.item.id} (${data.item.fileName}) SHA-256 ${data.item.sha256.slice(0, 12)}….`,
        data.item.caseId
      );
      setAlert({
        tone: 'success',
        message: `Evidence ${data.item.id} stored on server with real SHA-256 integrity hash.`,
      });
      setPendingFile(null);
      setNotes('');
      setModalOpen(false);
    } catch (err) {
      setAlert({
        tone: 'error',
        message: err instanceof Error ? err.message : 'Unable to upload evidence file.',
      });
    } finally {
      setUploading(false);
    }
  };

  const handleVerifyServerHash = async (item: EvidenceItem) => {
    if (!item.storedOnServer) {
      onVerifyEvidence(item.id);
      setAlert({
        tone: 'success',
        message: `Marked ${item.id} as Verified (note: seeded metadata record without stored server bytes).`,
      });
      return;
    }
    setVerifyingId(item.id);
    try {
      const res = await fetch(withDataMode(`/api/evidence/${encodeURIComponent(item.id)}/verify`), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ actor: investigatorName || 'Investigator', dataMode: getApiDataMode() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Verification failed.');
      onRefreshEvidence?.();
      onAudit?.(
        `Recalculated SHA-256 for ${item.id}: ${data.result}.`,
        item.caseId
      );
      setAlert({
        tone: data.result === 'Match' ? 'success' : 'error',
        message:
          data.result === 'Match'
            ? `SHA-256 Verification: MATCH — stored bytes for ${item.id} are intact.`
            : `SHA-256 Verification: MISMATCH — integrity alert logged for ${item.id}.`,
      });
    } catch (err) {
      setAlert({
        tone: 'error',
        message: err instanceof Error ? err.message : 'Verification error.',
      });
    } finally {
      setVerifyingId(null);
    }
  };

  const handleCopyHash = (id: string, hash: string) => {
    navigator.clipboard?.writeText(hash).catch(() => {});
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1500);
  };

  const custodyTone = (s: EvidenceItem['custodyStatus']) => {
    if (s === 'Integrity Mismatch') return 'danger';
    if (s === 'Sealed') return 'navy';
    if (s === 'Verified') return 'success';
    if (s === 'Pending Review') return 'warning';
    return 'steel';
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            Evidence Management
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            Chain-of-custody ledger preserving digital artifacts with client-computed SHA-256 cryptographic integrity hashes.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setModalOpen(true)}
          className="ct-btn-primary"
        >
          <Upload className="w-4 h-4" aria-hidden="true" />
          Upload Evidence
        </button>
      </div>

      {alert && (
        <InlineAlert
          tone={alert.tone}
          message={alert.message}
          onDismiss={() => setAlert(null)}
        />
      )}

      {/* Summary strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="ct-card p-4">
          <div className="text-xs text-[#697586]">Total Artifacts</div>
          <div className="text-2xl font-semibold text-[#183153] tabular-nums mt-1">
            {evidence.length}
          </div>
        </div>
        <div className="ct-card p-4">
          <div className="text-xs text-[#697586]">Sealed / Verified</div>
          <div className="text-2xl font-semibold text-[#1F6E4A] tabular-nums mt-1">
            {evidence.filter((e) => e.custodyStatus === 'Sealed' || e.custodyStatus === 'Verified').length}
          </div>
        </div>
        <div className="ct-card p-4">
          <div className="text-xs text-[#697586]">Pending Verification</div>
          <div className="text-2xl font-semibold text-[#8F5A0B] tabular-nums mt-1">
            {evidence.filter((e) => e.custodyStatus === 'Pending Review').length}
          </div>
        </div>
      </div>

      <div className="ct-card overflow-hidden">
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
              placeholder="Search evidence ID, filename, or SHA-256 hash..."
              aria-label="Search evidence"
              className="ct-input pl-9"
            />
          </div>
          <select
            value={caseFilter}
            onChange={(e) => {
              setCaseFilter(e.target.value);
              setPage(1);
            }}
            aria-label="Filter evidence by case"
            className="ct-input w-auto min-w-[160px]"
          >
            <option value="All">All Cases</option>
            {complaints.map((c) => (
              <option key={c.id} value={c.id}>
                {c.id}
              </option>
            ))}
          </select>
        </div>

        {paginated.items.length === 0 ? (
          <EmptyState
            title="No evidence items found"
            description="Upload a digital artifact to generate a SHA-256 chain-of-custody record."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th className="ct-th">Evidence ID</th>
                  <th className="ct-th">Artifact &amp; Custody</th>
                  <th className="ct-th">SHA-256 Integrity Hash</th>
                  <th className="ct-th text-right">Size</th>
                  <th className="ct-th">Status</th>
                  <th className="ct-th text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {paginated.items.map((item) => (
                  <tr key={item.id} className="hover:bg-[#F9FAFC]">
                    <td className="ct-td font-mono text-xs font-medium text-[#183153] whitespace-nowrap">
                      <div>{item.id}</div>
                      <div className="text-[#697586]">{item.caseId}</div>
                      {item.investigationId && (
                        <div className="text-[10px] text-[#356A9A]">{item.investigationId}</div>
                      )}
                    </td>
                    <td className="ct-td min-w-[220px]">
                      <div className="font-medium text-[#263445] break-all">
                        {item.fileName}
                      </div>
                      <div className="text-xs text-[#697586] mt-0.5">
                        {item.collectedBy} · {item.collectedAt}
                      </div>
                      {item.lastVerificationResult && (
                        <div className={`text-[11px] font-semibold mt-0.5 ${item.lastVerificationResult === 'Match' ? 'text-[#1F6E4A]' : 'text-[#9B2C2C]'}`}>
                          Last Check: {item.lastVerificationResult}
                        </div>
                      )}
                    </td>
                    <td className="ct-td">
                      <div className="flex items-center gap-1.5 font-mono text-xs text-[#52677F]">
                        <span title={item.sha256}>
                          {item.sha256.slice(0, 14)}…{item.sha256.slice(-8)}
                        </span>
                        <button
                          type="button"
                          onClick={() => handleCopyHash(item.id, item.sha256)}
                          aria-label={`Copy SHA-256 hash for ${item.id}`}
                          className="p-1 rounded hover:bg-[#EDF2F7] text-[#52677F] cursor-pointer"
                        >
                          {copiedId === item.id ? (
                            <Check className="w-3.5 h-3.5 text-[#1F6E4A]" aria-hidden="true" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                          )}
                        </button>
                      </div>
                    </td>
                    <td className="ct-td text-right font-mono text-xs tabular-nums whitespace-nowrap">
                      {formatBytes(item.sizeBytes)}
                    </td>
                    <td className="ct-td">
                      <StatusTag
                        status={item.custodyStatus}
                        tone={custodyTone(item.custodyStatus)}
                      />
                    </td>
                    <td className="ct-td text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => handleVerifyServerHash(item)}
                          disabled={verifyingId === item.id}
                          className="inline-flex items-center gap-1 px-2 py-1.5 rounded border border-[#DCE3EA] bg-white text-xs font-medium text-[#183153] hover:bg-[#EDF2F7] cursor-pointer"
                        >
                          <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                          {verifyingId === item.id ? 'Checking...' : 'Verify Integrity'}
                        </button>
                        <button
                          type="button"
                          onClick={() => setCustodyItem(item)}
                          aria-label={`View chain of custody for ${item.id}`}
                          className="p-1.5 rounded border border-[#DCE3EA] bg-white text-[#52677F] hover:text-[#183153] hover:bg-[#EDF2F7] cursor-pointer"
                        >
                          <History className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                        {item.storedOnServer ? (
                          <a
                            href={withDataMode(`/api/evidence/${encodeURIComponent(item.id)}/download`)}
                            aria-label={`Download ${item.fileName}`}
                            className="p-1.5 rounded border border-[#DCE3EA] bg-white text-[#52677F] hover:text-[#183153] hover:bg-[#EDF2F7]"
                          >
                            <Download className="w-3.5 h-3.5" aria-hidden="true" />
                          </a>
                        ) : (
                          <span title="Metadata-only seeded record" className="p-1 text-[#9AA9BA]">
                            <Lock className="w-3.5 h-3.5" aria-hidden="true" />
                          </span>
                        )}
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

      {/* Upload Modal */}
      <ModalShell
        open={modalOpen}
        title="Upload & Hash Digital Evidence"
        subtitle="SHA-256 digest is computed locally inside your browser before recording the custody entry."
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleSaveEvidence} className="space-y-4">
          <div className="border border-dashed border-[#C5D0DC] rounded-md bg-[#F9FAFC] p-5 text-center">
            <label className="ct-btn-secondary cursor-pointer">
              <Upload className="w-4 h-4" aria-hidden="true" />
              {hashing ? 'Computing SHA-256...' : 'Select Evidence File'}
              <input type="file" onChange={handleFileChange} className="sr-only" />
            </label>
            {pendingFile && (
              <div className="mt-3 text-left bg-white border border-[#DCE3EA] rounded p-3 text-xs space-y-1">
                <div className="font-medium text-[#263445]">
                  {pendingFile.name} ({formatBytes(pendingFile.size)})
                </div>
                <div className="font-mono text-[#52677F] break-all">
                  SHA-256: {pendingFile.sha256}
                </div>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="ev-case" className="block text-xs font-medium text-[#263445] mb-1">
                Case Reference
              </label>
              <select
                id="ev-case"
                value={selectedCase}
                onChange={(e) => setSelectedCase(e.target.value)}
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
              <label htmlFor="ev-loc" className="block text-xs font-medium text-[#263445] mb-1">
                Storage Location
              </label>
              <input
                id="ev-loc"
                type="text"
                value={location}
                onChange={(e) => setLocation(e.target.value)}
                className="ct-input"
              />
            </div>
          </div>

          <div>
            <label htmlFor="ev-notes" className="block text-xs font-medium text-[#263445] mb-1">
              Custody Notes
            </label>
            <textarea
              id="ev-notes"
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Collection method, handset/server source, and preservation context..."
              className="ct-input"
            />
          </div>

          <div className="flex justify-end gap-2.5 pt-3 border-t border-[#DCE3EA]">
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="ct-btn-secondary"
            >
              Cancel
            </button>
            <button type="submit" disabled={!pendingFile || uploading} className="ct-btn-primary">
              {uploading ? 'Saving to Vault...' : 'Record in Server Vault'}
            </button>
          </div>
        </form>
      </ModalShell>

      {/* Chain of Custody Modal */}
      <ModalShell
        open={Boolean(custodyItem)}
        title={custodyItem ? `Chain of Custody — ${custodyItem.id}` : ''}
        subtitle={custodyItem ? `${custodyItem.fileName} (${custodyItem.caseId})` : undefined}
        onClose={() => setCustodyItem(null)}
      >
        {custodyItem && (
          <div className="space-y-3 text-xs">
            <div className="bg-[#F9FAFC] border border-[#DCE3EA] rounded p-3 font-mono text-[11px] break-all">
              Baseline SHA-256: {custodyItem.sha256}
            </div>
            {(custodyItem.chainOfCustody && custodyItem.chainOfCustody.length > 0
              ? custodyItem.chainOfCustody
              : [
                  {
                    id: 'coc-init',
                    timestamp: custodyItem.collectedAt,
                    actor: custodyItem.collectedBy,
                    action: 'Uploaded' as const,
                    sha256: custodyItem.sha256,
                    notes: custodyItem.notes,
                  },
                ]
            ).map((ev) => (
              <div key={ev.id} className="border-l-2 border-[#183153] pl-3 py-1 space-y-0.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-[#183153]">{ev.action}</span>
                  <span className="font-mono text-[#697586]">{ev.timestamp}</span>
                  <span className="text-[#52677F]">· {ev.actor}</span>
                </div>
                <div className="text-[#263445]">{ev.notes}</div>
                <div className="font-mono text-[10px] text-[#697586] break-all">SHA-256: {ev.sha256}</div>
              </div>
            ))}
          </div>
        )}
      </ModalShell>
    </div>
  );
}
