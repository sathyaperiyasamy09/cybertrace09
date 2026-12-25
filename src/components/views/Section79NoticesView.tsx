import React, { useState } from 'react';
import {
  Plus,
  Copy,
  Check,
  Download,
  Printer,
  Loader2,
  FileSignature,
} from 'lucide-react';
import type {
  Complaint,
  Indicator,
  NoticeStatus,
  Section79Notice,
} from '../../types/cybertrace';
import { generateSection79NoticeText, nowTimestamp } from '../../utils/cybertrace';
import { InlineAlert, ModalShell, NoticeStatusTag } from '../ui/BadgesAndControls';

interface Section79NoticesViewProps {
  complaints: Complaint[];
  indicators: Indicator[];
  notices: Section79Notice[];
  investigatorName?: string;
  investigatorUnit?: string;
  onAddNotice: (notice: Section79Notice) => void;
  onUpdateNotice: (id: string, patch: Partial<Section79Notice>, auditMsg?: string) => void;
}

export function Section79NoticesView({
  complaints,
  indicators,
  notices,
  investigatorName,
  investigatorUnit,
  onAddNotice,
  onUpdateNotice,
}: Section79NoticesViewProps) {
  const [selectedId, setSelectedId] = useState(notices[0]?.id || '');
  const [createOpen, setCreateOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const [refining, setRefining] = useState(false);
  const [alert, setAlert] = useState<{ tone: 'error' | 'success' | 'info'; message: string } | null>(null);

  // Create form state
  const [newCaseId, setNewCaseId] = useState(complaints[0]?.id || '');
  const [intermediaryName, setIntermediaryName] = useState('');
  const [intermediaryEmail, setIntermediaryEmail] = useState('');
  const [intermediaryType, setIntermediaryType] =
    useState<Section79Notice['intermediaryType']>('Domain Registrar');
  const [complianceHours, setComplianceHours] = useState(36);
  const [legalGrounds, setLegalGrounds] = useState(
    'Unlawful phishing impersonation targeting citizens to fraudulently harvest banking credentials and divert funds.'
  );

  const selected = notices.find((n) => n.id === selectedId) || notices[0] || null;

  const handleCreateNotice = (e: React.FormEvent) => {
    e.preventDefault();
    if (!intermediaryName.trim()) return;
    const caseUrls = indicators
      .filter((i) => i.caseId === newCaseId && (i.type === 'URL' || i.type === 'Domain'))
      .map((i) => i.value);
    const refNo = `CT/S79/2026/${String(42 + notices.length).padStart(3, '0')}`;
    const body = generateSection79NoticeText({
      referenceNumber: refNo,
      caseId: newCaseId,
      dateStr: new Date().toISOString().slice(0, 10),
      intermediaryName: intermediaryName.trim(),
      intermediaryType,
      intermediaryEmail: intermediaryEmail.trim() || 'grievance@intermediary.example',
      targetUrls: caseUrls.length > 0 ? caseUrls : ['(Add verified target URLs prior to dispatch)'],
      legalGrounds: legalGrounds.trim(),
      complianceHours,
      issuingOfficer: investigatorName || 'Investigating Officer (Not Registered)',
      issuingUnit: investigatorUnit || 'State Cyber Crime Investigation Cell',
    });

    const newNotice: Section79Notice = {
      id: `NTC-${Date.now().toString().slice(-6)}`,
      caseId: newCaseId,
      referenceNumber: refNo,
      intermediaryName: intermediaryName.trim(),
      intermediaryEmail: intermediaryEmail.trim() || 'grievance@intermediary.example',
      intermediaryType,
      targetUrls: caseUrls,
      legalGrounds: legalGrounds.trim(),
      complianceHours,
      issuingOfficer: investigatorName || 'Investigating Officer (Not Registered)',
      issuingUnit: investigatorUnit || 'State Cyber Crime Investigation Cell',
      status: 'Draft',
      createdAt: nowTimestamp(),
      updatedAt: nowTimestamp(),
      body,
    };

    onAddNotice(newNotice);
    setSelectedId(newNotice.id);
    setIntermediaryName('');
    setIntermediaryEmail('');
    setCreateOpen(false);
    setAlert({
      tone: 'success',
      message: `Drafted statutory notice ${newNotice.referenceNumber} for ${newNotice.caseId}.`,
    });
  };

  const handleAiRefine = async () => {
    if (!selected) return;
    setRefining(true);
    setAlert(null);
    try {
      const response = await fetch('/api/draft-notice', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(selected),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'AI drafting request failed.');
      onUpdateNotice(
        selected.id,
        { body: data.body, updatedAt: nowTimestamp() },
        `Refined Section 79(3)(b) draft ${selected.referenceNumber} using AI assistant.`
      );
      setAlert({ tone: 'success', message: 'Notice text updated with refined statutory draft.' });
    } catch (err) {
      setAlert({
        tone: 'error',
        message: err instanceof Error ? err.message : 'Unable to reach notice drafting endpoint.',
      });
    } finally {
      setRefining(false);
    }
  };

  const handleCopy = () => {
    if (!selected) return;
    navigator.clipboard?.writeText(selected.body).catch(() => {});
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };

  const handleDownload = () => {
    if (!selected) return;
    const blob = new Blob([selected.body], { type: 'text/plain;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${selected.referenceNumber.replace(/\//g, '_')}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 no-print">
        <div>
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            Section 79 Notice Drafts
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            Prepare, review, and approve statutory takedown notices under Section 79(3)(b) of the IT Act, 2000 for intermediaries and registrars.
          </p>
        </div>
        <button type="button" onClick={() => setCreateOpen(true)} className="ct-btn-primary">
          <Plus className="w-4 h-4" aria-hidden="true" />
          New Notice Draft
        </button>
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

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6 items-start">
        {/* Notice List */}
        <div className="ct-card overflow-hidden no-print">
          <div className="px-4 py-3 border-b border-[#DCE3EA] bg-[#F9FAFC]">
            <h2 className="text-xs font-semibold text-[#52677F]">
              Notice Register ({notices.length})
            </h2>
          </div>
          <ul className="divide-y divide-[#EEF2F6]">
            {notices.map((n) => {
              const isSelected = selected?.id === n.id;
              return (
                <li key={n.id}>
                  <button
                    type="button"
                    onClick={() => setSelectedId(n.id)}
                    className={`w-full text-left px-4 py-3.5 transition-colors cursor-pointer ${
                      isSelected ? 'bg-[#EDF2F7]' : 'hover:bg-[#F9FAFC]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-[#183153]">
                        {n.referenceNumber}
                      </span>
                      <NoticeStatusTag status={n.status} />
                    </div>
                    <div className="text-xs font-medium text-[#263445] mt-1 truncate">
                      {n.intermediaryName}
                    </div>
                    <div className="text-[11px] text-[#697586] mt-0.5 font-mono">
                      {n.caseId} · {n.intermediaryType}
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>

        {/* Notice Editor / Preview */}
        <div className="ct-card p-6 xl:col-span-2 space-y-5 print-only-full">
          {selected ? (
            <>
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 pb-4 border-b border-[#DCE3EA]">
                <div>
                  <div className="flex items-center gap-2 text-xs text-[#697586] font-mono">
                    <span>{selected.referenceNumber}</span>
                    <span aria-hidden="true">·</span>
                    <span>{selected.caseId}</span>
                  </div>
                  <h2 className="text-base font-semibold text-[#183153] mt-1">
                    {selected.intermediaryName}
                  </h2>
                  <p className="text-xs text-[#697586] mt-0.5">
                    {selected.intermediaryType} · {selected.intermediaryEmail} · Deadline: {selected.complianceHours} hours
                  </p>
                </div>
                <div className="flex items-center gap-2 no-print shrink-0">
                  <label htmlFor="notice-status-sel" className="sr-only">
                    Notice approval status
                  </label>
                  <select
                    id="notice-status-sel"
                    value={selected.status}
                    onChange={(e) => {
                      const status = e.target.value as NoticeStatus;
                      onUpdateNotice(
                        selected.id,
                        { status, updatedAt: nowTimestamp() },
                        `Changed status of notice ${selected.referenceNumber} to ${status}.`
                      );
                    }}
                    className="ct-input w-auto"
                  >
                    <option value="Draft">Draft</option>
                    <option value="Under Review">Under Review</option>
                    <option value="Approved for Dispatch">Approved for Dispatch</option>
                    <option value="Dispatched">Dispatched</option>
                  </select>
                </div>
              </div>

              <div>
                <label
                  htmlFor="notice-body-editor"
                  className="block text-xs font-semibold text-[#52677F] mb-1.5 no-print"
                >
                  Official Statutory Notice Text (Editable Draft)
                </label>
                <textarea
                  id="notice-body-editor"
                  rows={18}
                  value={selected.body}
                  onChange={(e) =>
                    onUpdateNotice(selected.id, {
                      body: e.target.value,
                      updatedAt: nowTimestamp(),
                    })
                  }
                  className="ct-input font-mono text-xs leading-relaxed bg-[#F9FAFC]"
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2.5 pt-2 border-t border-[#DCE3EA] no-print">
                <button
                  type="button"
                  onClick={handleAiRefine}
                  disabled={refining}
                  className="ct-btn-secondary"
                >
                  {refining ? (
                    <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <FileSignature className="w-4 h-4" aria-hidden="true" />
                  )}
                  {refining ? 'Refining Draft...' : 'AI Refine Notice'}
                </button>
                <div className="flex flex-wrap items-center gap-2">
                  <button type="button" onClick={handleCopy} className="ct-btn-secondary">
                    {copied ? (
                      <Check className="w-4 h-4 text-[#1F6E4A]" aria-hidden="true" />
                    ) : (
                      <Copy className="w-4 h-4" aria-hidden="true" />
                    )}
                    {copied ? 'Copied' : 'Copy'}
                  </button>
                  <button type="button" onClick={handleDownload} className="ct-btn-secondary">
                    <Download className="w-4 h-4" aria-hidden="true" />
                    Download .txt
                  </button>
                  <button
                    type="button"
                    onClick={() => window.print()}
                    className="ct-btn-primary"
                  >
                    <Printer className="w-4 h-4" aria-hidden="true" />
                    Print Notice
                  </button>
                </div>
              </div>
            </>
          ) : (
            <p className="text-sm text-[#697586]">Create or select a notice draft to review.</p>
          )}
        </div>
      </div>

      <ModalShell
        open={createOpen}
        title="Draft New Section 79(3)(b) Notice"
        subtitle="Associated URLs and domains from the selected case will be pre-populated automatically."
        onClose={() => setCreateOpen(false)}
      >
        <form onSubmit={handleCreateNotice} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="ntc-case" className="block text-xs font-medium text-[#263445] mb-1">
                Case Reference
              </label>
              <select
                id="ntc-case"
                value={newCaseId}
                onChange={(e) => setNewCaseId(e.target.value)}
                className="ct-input"
              >
                {complaints.length === 0 ? (
                  <option value="">No complaints available</option>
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
              <label htmlFor="ntc-type" className="block text-xs font-medium text-[#263445] mb-1">
                Intermediary Category
              </label>
              <select
                id="ntc-type"
                value={intermediaryType}
                onChange={(e) =>
                  setIntermediaryType(e.target.value as Section79Notice['intermediaryType'])
                }
                className="ct-input"
              >
                <option value="Domain Registrar">Domain Registrar</option>
                <option value="Web Hosting Provider">Web Hosting Provider</option>
                <option value="Payment / UPI Intermediary">Payment / UPI Intermediary</option>
                <option value="Telecom Service Provider">Telecom Service Provider</option>
                <option value="Social Media Intermediary">Social Media Intermediary</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="ntc-name" className="block text-xs font-medium text-[#263445] mb-1">
                Intermediary Name *
              </label>
              <input
                id="ntc-name"
                type="text"
                value={intermediaryName}
                onChange={(e) => setIntermediaryName(e.target.value)}
                placeholder="e.g. ApexName Registrar Ltd."
                className="ct-input"
                required
              />
            </div>
            <div>
              <label htmlFor="ntc-email" className="block text-xs font-medium text-[#263445] mb-1">
                Nodal / Grievance Email
              </label>
              <input
                id="ntc-email"
                type="email"
                value={intermediaryEmail}
                onChange={(e) => setIntermediaryEmail(e.target.value)}
                placeholder="nodal@intermediary.example"
                className="ct-input"
              />
            </div>
          </div>

          <div>
            <label htmlFor="ntc-hours" className="block text-xs font-medium text-[#263445] mb-1">
              Compliance Window (Hours)
            </label>
            <input
              id="ntc-hours"
              type="number"
              min={12}
              max={72}
              value={complianceHours}
              onChange={(e) => setComplianceHours(Number(e.target.value) || 36)}
              className="ct-input w-32 tabular-nums"
            />
          </div>

          <div>
            <label htmlFor="ntc-grounds" className="block text-xs font-medium text-[#263445] mb-1">
              Grounds for Takedown *
            </label>
            <textarea
              id="ntc-grounds"
              rows={3}
              value={legalGrounds}
              onChange={(e) => setLegalGrounds(e.target.value)}
              className="ct-input"
              required
            />
          </div>

          <div className="flex justify-end gap-2.5 pt-3 border-t border-[#DCE3EA]">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="ct-btn-secondary"
            >
              Cancel
            </button>
            <button type="submit" className="ct-btn-primary">
              Generate Draft Notice
            </button>
          </div>
        </form>
      </ModalShell>
    </div>
  );
}
