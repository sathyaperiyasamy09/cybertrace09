import { useState, useEffect } from 'react';
import {
  Play,
  CheckCircle2,
  RotateCcw,
  Eye,
  XCircle,
  Loader2,
  Check,
  AlertTriangle,
  Database,
  UserCheck,
  SkipForward,
} from 'lucide-react';
import type {
  AgentStatus,
  CaseWorkflow,
  Complaint,
  DomainCacheSummary,
  InvestigationJob,
  InvestigationJobStage,
  InvestigatorProfile,
} from '../../types/cybertrace';
import {
  formatElapsedTime,
  formatShortTime,
} from '../../utils/jobHelpers';
import {
  AgentStatusBadge,
  InlineAlert,
  SeverityIndicator,
  StatusTag,
} from '../ui/BadgesAndControls';

interface AIInvestigationViewProps {
  complaints: Complaint[];
  workflows: CaseWorkflow[];
  jobs: InvestigationJob[];
  domainCache: DomainCacheSummary;
  investigator: InvestigatorProfile | null;
  selectedCaseId: string;
  selectedJobId: string | null;
  onSelectCase: (caseId: string) => void;
  onSelectJob: (jobId: string | null) => void;
  onRequestInvestigatorRegistration: (reason: string) => void;
  onStartJob: (caseId: string, requestedStages: number[]) => Promise<{ job?: InvestigationJob; deduplicated?: boolean; error?: string }>;
  onResumeJob: (jobId: string, acceptDeterministicRisk?: boolean) => Promise<void>;
  onReviewStage: (
    jobId: string,
    order: number,
    decision: 'approve' | 'flag',
    note: string
  ) => Promise<void>;
}

const OPTIONAL_STAGES = [
  { order: 3, label: 'Domain Intelligence (cached DNS)' },
  { order: 4, label: 'Website Inspection (lexical)' },
  { order: 5, label: 'Connection Detection' },
  { order: 6, label: 'Risk Assessment + Batched AI' },
  { order: 7, label: 'Section 79 Notice Draft' },
];

export function AIInvestigationView({
  complaints,
  jobs,
  domainCache,
  investigator,
  selectedCaseId,
  selectedJobId,
  onSelectCase,
  onSelectJob,
  onRequestInvestigatorRegistration,
  onStartJob,
  onResumeJob,
  onReviewStage,
}: AIInvestigationViewProps) {
  const activeComplaint =
    complaints.find((c) => c.id === selectedCaseId) || complaints[0];

  const activeJob =
    jobs.find((j) => j.jobId === selectedJobId) ||
    jobs.find((j) => j.caseId === activeComplaint?.id) ||
    jobs[0] ||
    null;

  const [selectedStageOrder, setSelectedStageOrder] = useState<number>(1);
  const [requestedStages, setRequestedStages] = useState<number[]>([3, 4, 5, 6, 7]);
  const [reviewNote, setReviewNote] = useState('');
  const [starting, setStarting] = useState(false);
  const [alert, setAlert] = useState<{
    tone: 'error' | 'success' | 'info' | 'warning';
    message: string;
  } | null>(null);
  const [, setTick] = useState(0);

  // Live elapsed timer tick when active job is running
  useEffect(() => {
    if (!activeJob || (activeJob.status !== 'Running' && activeJob.status !== 'Queued')) {
      return;
    }
    const id = window.setInterval(() => setTick((t) => t + 1), 1000);
    return () => window.clearInterval(id);
  }, [activeJob]);

  // Keep selected stage pointing at something informative when switching jobs
  useEffect(() => {
    if (!activeJob) return;
    const failed = activeJob.stages.find((s) => s.required && s.status === 'Failed');
    const review = activeJob.stages.find(
      (s) => s.required && s.status === 'Requires human review'
    );
    if (failed) setSelectedStageOrder(failed.order);
    else if (review) setSelectedStageOrder(review.order);
    else if (activeJob.currentStageOrder) setSelectedStageOrder(activeJob.currentStageOrder);
    else setSelectedStageOrder(1);
  }, [activeJob?.jobId]);

  const toggleOptionalStage = (order: number) => {
    setRequestedStages((prev) =>
      prev.includes(order) ? prev.filter((o) => o !== order) : [...prev, order].sort((a, b) => a - b)
    );
  };

  const handleStartBackgroundJob = async () => {
    if (!activeComplaint) return;
    if (!investigator) {
      onRequestInvestigatorRegistration(
        'Register your Investigator Profile before starting your first background investigation.'
      );
      return;
    }
    setStarting(true);
    setAlert(null);
    const result = await onStartJob(activeComplaint.id, [1, 2, ...requestedStages]);
    setStarting(false);

    if (result.error) {
      setAlert({ tone: 'error', message: result.error });
      return;
    }
    if (result.job) {
      onSelectJob(result.job.jobId);
      setAlert({
        tone: result.deduplicated ? 'warning' : 'success',
        message: result.deduplicated
          ? `An active job (${result.job.jobId}) is already running for ${activeComplaint.id}. Duplicate job prevented.`
          : `Background investigation ${result.job.jobId} started for ${activeComplaint.id}. You can safely navigate to any module without stopping it.`,
      });
    }
  };

  const stages = activeJob?.stages || [];
  const activeStage =
    stages.find((s) => s.order === selectedStageOrder) || stages[0] || null;

  const isSelectedCaseRunning = Boolean(
    activeComplaint &&
      jobs.some(
        (j) =>
          j.caseId === activeComplaint.id &&
          (j.status === 'Running' || j.status === 'Queued')
      )
  );

  const getStepNodeClass = (status: InvestigationJobStage['status'], isSelected: boolean) => {
    const ring = isSelected ? 'ring-2 ring-[#356A9A] ring-offset-2' : '';
    switch (status) {
      case 'Completed':
        return `bg-[#1F6E4A] text-white border-[#1F6E4A] ${ring}`;
      case 'Processing':
        return `bg-[#356A9A] text-white border-[#356A9A] ${ring}`;
      case 'Requires human review':
        return `bg-[#FDF5E6] text-[#8F5A0B] border-[#D69E2E] ${ring}`;
      case 'Failed':
        return `bg-[#9B2C2C] text-white border-[#9B2C2C] ${ring}`;
      case 'Skipped':
        return `bg-[#F5F7FA] text-[#9AA9BA] border-[#DCE3EA] ${ring}`;
      default:
        return `bg-white text-[#697586] border-[#C5D0DC] ${ring}`;
    }
  };

  const renderNodeIcon = (status: InvestigationJobStage['status'], order: number) => {
    switch (status) {
      case 'Completed':
        return <Check className="w-4 h-4" strokeWidth={2.2} aria-hidden="true" />;
      case 'Processing':
        return <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />;
      case 'Requires human review':
        return <Eye className="w-4 h-4" aria-hidden="true" />;
      case 'Failed':
        return <XCircle className="w-4 h-4" aria-hidden="true" />;
      case 'Skipped':
        return <SkipForward className="w-3.5 h-3.5" aria-hidden="true" />;
      default:
        return <span className="font-mono text-xs font-semibold">{order}</span>;
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            AI Investigation Workflow
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            Persistent server-side 7-stage pipeline independent of page navigation. Stages 3, 4, and 5 run in parallel with domain caching.
          </p>
        </div>

        <div className="flex flex-wrap lg:flex-nowrap items-center gap-2.5 shrink-0">
          <select
            value={activeComplaint?.id || ''}
            onChange={(e) => {
              onSelectCase(e.target.value);
              const existing = jobs.find((j) => j.caseId === e.target.value);
              onSelectJob(existing?.jobId || null);
              setAlert(null);
            }}
            aria-label="Select case for investigation"
            className="ct-input w-auto max-w-[260px]"
          >
            {complaints.length === 0 ? (
              <option value="">No complaints available</option>
            ) : (
              complaints.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id} — {c.title.slice(0, 28)}
                </option>
              ))
            )}
          </select>
          <button
            type="button"
            onClick={handleStartBackgroundJob}
            disabled={!activeComplaint || starting || isSelectedCaseRunning}
            className="ct-btn-primary"
          >
            {starting || isSelectedCaseRunning ? (
              <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
            ) : (
              <Play className="w-4 h-4" aria-hidden="true" />
            )}
            {isSelectedCaseRunning
              ? 'Investigation Running'
              : starting
                ? 'Starting Job...'
                : 'Start Investigation'}
          </button>
        </div>
      </div>

      {alert && (
        <InlineAlert
          tone={alert.tone}
          message={alert.message}
          onDismiss={() => setAlert(null)}
        />
      )}

      {/* Selective Stage Configuration & Cache Summary */}
      <div className="ct-card p-4 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div className="space-y-2">
          <div className="text-xs font-semibold text-[#183153]">
            Selective Stage Execution (Stages 1 &amp; 2 always run locally first)
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            {OPTIONAL_STAGES.map((opt) => (
              <label
                key={opt.order}
                className="inline-flex items-center gap-1.5 text-xs text-[#263445] cursor-pointer"
              >
                <input
                  type="checkbox"
                  checked={requestedStages.includes(opt.order)}
                  onChange={() => toggleOptionalStage(opt.order)}
                  className="rounded border-[#C5D0DC] accent-[#183153]"
                />
                <span>
                  {opt.order}. {opt.label}
                </span>
              </label>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs border-t xl:border-t-0 xl:border-l border-[#DCE3EA] pt-3 xl:pt-0 xl:pl-4 shrink-0">
          <div className="flex items-center gap-1.5 text-[#52677F]">
            <Database className="w-4 h-4 text-[#356A9A]" aria-hidden="true" />
            <span className="tabular-nums">
              Domain Cache: <strong className="text-[#183153]">{domainCache.totalCached}</strong> cached ·{' '}
              <strong className="text-[#1F6E4A]">{domainCache.cacheHits}</strong> hits
            </span>
          </div>
          <button
            type="button"
            onClick={() =>
              onRequestInvestigatorRegistration(
                investigator
                  ? 'Update or switch the active investigator profile.'
                  : 'Register your investigator profile to attribute investigations and audit entries.'
              )
            }
            className="inline-flex items-center gap-1.5 text-xs font-medium text-[#356A9A] hover:text-[#183153] cursor-pointer whitespace-nowrap"
          >
            <UserCheck className="w-4 h-4" aria-hidden="true" />
            {investigator ? investigator.fullName : 'Register Investigator'}
          </button>
        </div>
      </div>

      {/* Background Jobs Register (Multiple Concurrent Jobs) */}
      {jobs.length > 0 && (
        <div className="ct-card overflow-hidden">
          <div className="px-5 py-3 border-b border-[#DCE3EA] bg-[#F9FAFC] flex items-center justify-between gap-2">
            <h2 className="text-xs font-semibold text-[#52677F]">
              Persistent Background Jobs ({jobs.length})
            </h2>
            <span className="text-[11px] text-[#697586]">
              Stored on server · survives navigation and page refresh
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th className="ct-th py-2">Job ID</th>
                  <th className="ct-th py-2">Case</th>
                  <th className="ct-th py-2">Investigator</th>
                  <th className="ct-th py-2">Status</th>
                  <th className="ct-th py-2 text-right">Progress</th>
                  <th className="ct-th py-2 text-right">Started</th>
                  <th className="ct-th py-2 text-right">Elapsed</th>
                </tr>
              </thead>
              <tbody>
                {jobs.slice(0, 6).map((j) => {
                  const selected = activeJob?.jobId === j.jobId;
                  return (
                    <tr
                      key={j.jobId}
                      onClick={() => {
                        onSelectJob(j.jobId);
                        onSelectCase(j.caseId);
                      }}
                      className={`cursor-pointer transition-colors ${
                        selected ? 'bg-[#EDF2F7]' : 'hover:bg-[#F9FAFC]'
                      }`}
                    >
                      <td className="ct-td py-2.5 font-mono text-xs font-medium text-[#183153] whitespace-nowrap">
                        {j.jobId}
                      </td>
                      <td className="ct-td py-2.5 font-mono text-xs text-[#263445] whitespace-nowrap">
                        {j.caseId}
                      </td>
                      <td className="ct-td py-2.5 text-xs text-[#52677F] whitespace-nowrap">
                        {j.investigator.fullName}
                      </td>
                      <td className="ct-td py-2.5">
                        <StatusTag
                          status={j.status}
                          tone={
                            j.status === 'Completed'
                              ? 'success'
                              : j.status === 'Failed'
                                ? 'danger'
                                : j.status === 'Requires human review'
                                  ? 'warning'
                                  : j.status === 'Running'
                                    ? 'steel'
                                    : 'neutral'
                          }
                        />
                      </td>
                      <td className="ct-td py-2.5 text-right font-mono text-xs tabular-nums whitespace-nowrap">
                        {j.completedStages}/{j.totalRequiredStages} ({j.progressPercent}%)
                      </td>
                      <td className="ct-td py-2.5 text-right font-mono text-xs text-[#697586] tabular-nums whitespace-nowrap">
                        {formatShortTime(j.startedAt)}
                      </td>
                      <td className="ct-td py-2.5 text-right font-mono text-xs text-[#263445] tabular-nums whitespace-nowrap">
                        {formatElapsedTime(j.startedAt, j.completedAt)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Active Job Tracker */}
      {!activeJob ? (
        <div className="ct-card p-10 text-center space-y-2">
          <h2 className="text-base font-semibold text-[#183153]">
            No Background Investigation Job Started Yet
          </h2>
          <p className="text-sm text-[#697586] max-w-lg mx-auto">
            Select a case above, choose the required stages, and click <strong>Start Investigation</strong>. The server executes independent stages in parallel, caches domain checks, and continues even if you navigate away or refresh.
          </p>
        </div>
      ) : (
        <>
          {/* Summary Strip */}
          <div className="ct-card p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2.5 text-xs">
                <span className="font-mono font-semibold text-[#183153]">
                  {activeJob.jobId}
                </span>
                <span className="text-[#C5D0DC]" aria-hidden="true">·</span>
                <span className="font-mono text-[#52677F]">{activeJob.caseId}</span>
                <span className="text-[#C5D0DC]" aria-hidden="true">·</span>
                <span className="text-[#697586]">{activeJob.investigator.fullName}</span>
                {activeJob.riskResult && (
                  <>
                    <span className="text-[#C5D0DC]" aria-hidden="true">·</span>
                    <SeverityIndicator level={activeJob.riskResult.calculatedSeverity} />
                  </>
                )}
              </div>
              <h2 className="text-base font-semibold text-[#263445] mt-1">
                {activeJob.caseTitle}
              </h2>
            </div>

            <div className="flex flex-wrap items-center gap-5 text-xs shrink-0">
              <div>
                <div className="text-[#697586]">Completed</div>
                <div className="text-base font-semibold text-[#1F6E4A] tabular-nums">
                  {activeJob.completedStages}/{activeJob.totalRequiredStages}
                </div>
              </div>
              <div>
                <div className="text-[#697586]">Progress</div>
                <div className="text-base font-semibold text-[#183153] tabular-nums">
                  {activeJob.progressPercent}%
                </div>
              </div>
              <div>
                <div className="text-[#697586]">Elapsed</div>
                <div className="text-base font-mono font-semibold text-[#263445] tabular-nums">
                  {formatElapsedTime(activeJob.startedAt, activeJob.completedAt)}
                </div>
              </div>
            </div>
          </div>

          {/* Connected 7-Stage Pipeline */}
          <div className="ct-card p-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-6">
              <div>
                <h2 className="text-sm font-semibold text-[#183153]">
                  7-Stage Investigation Pipeline
                </h2>
                <p className="text-xs text-[#697586] mt-0.5">
                  {activeJob.currentTaskDescription}
                </p>
              </div>
              <div className="text-xs text-[#52677F] shrink-0">
                Stages 3, 4 &amp; 5 run in parallel
              </div>
            </div>

            <div className="h-1.5 w-full bg-[#EDF2F7] rounded-full overflow-hidden mb-8">
              <div
                className={`h-full transition-all duration-300 ${
                  activeJob.status === 'Failed'
                    ? 'bg-[#9B2C2C]'
                    : activeJob.status === 'Completed'
                      ? 'bg-[#1F6E4A]'
                      : 'bg-[#183153]'
                }`}
                style={{ width: `${activeJob.progressPercent}%` }}
              />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-7 gap-4 relative">
              {stages.map((stage, index) => {
                const isSelected = activeStage?.order === stage.order;
                const connectorDone = stage.status === 'Completed';
                return (
                  <div
                    key={stage.order}
                    className="relative flex md:flex-col items-start md:items-center gap-3 md:gap-2.5"
                  >
                    {index < stages.length - 1 && (
                      <div
                        aria-hidden="true"
                        className={`hidden md:block absolute top-4 left-1/2 w-[calc(100%+1rem)] h-[2px] ${
                          connectorDone ? 'bg-[#1F6E4A]' : 'bg-[#DCE3EA]'
                        }`}
                      />
                    )}
                    <button
                      type="button"
                      onClick={() => setSelectedStageOrder(stage.order)}
                      aria-label={`Inspect Stage ${stage.order}: ${stage.name}`}
                      className={`relative z-10 w-8 h-8 rounded-full border-2 flex items-center justify-center shrink-0 transition-colors cursor-pointer ${getStepNodeClass(
                        stage.status,
                        isSelected
                      )}`}
                    >
                      {renderNodeIcon(stage.status, stage.order)}
                    </button>
                    <button
                      type="button"
                      onClick={() => setSelectedStageOrder(stage.order)}
                      className="text-left md:text-center min-w-0 cursor-pointer"
                    >
                      <div className="text-xs font-semibold leading-snug text-[#263445]">
                        {stage.name}
                      </div>
                      <div
                        className={`text-[11px] font-medium mt-0.5 ${
                          stage.status === 'Completed'
                            ? 'text-[#1F6E4A]'
                            : stage.status === 'Requires human review'
                              ? 'text-[#8F5A0B]'
                              : stage.status === 'Failed'
                                ? 'text-[#9B2C2C]'
                                : stage.status === 'Processing'
                                  ? 'text-[#356A9A]'
                                  : 'text-[#697586]'
                        }`}
                      >
                        {stage.status}
                      </div>
                      {typeof stage.durationMs === 'number' && (
                        <div className="text-[10px] font-mono text-[#697586] tabular-nums">
                          {stage.durationMs < 1000
                            ? `${stage.durationMs}ms`
                            : `${(stage.durationMs / 1000).toFixed(1)}s`}
                        </div>
                      )}
                    </button>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Stage Output + Controls */}
          {activeStage && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="ct-card p-6 lg:col-span-2 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-[#DCE3EA]">
                  <div>
                    <div className="text-xs font-mono text-[#697586]">
                      Stage {String(activeStage.order).padStart(2, '0')} of 7
                    </div>
                    <h3 className="text-lg font-semibold text-[#183153] mt-0.5">
                      {activeStage.name}
                    </h3>
                    <p className="text-xs text-[#697586] mt-0.5">{activeStage.role}</p>
                  </div>
                  {activeStage.status === 'Skipped' ? (
                    <StatusTag status="Skipped" tone="neutral" />
                  ) : (
                    <AgentStatusBadge status={activeStage.status as AgentStatus} />
                  )}
                </div>

                {activeStage.error && (
                  <InlineAlert tone="error" message={activeStage.error} />
                )}

                <div>
                  <h4 className="text-xs font-semibold text-[#52677F] mb-1">
                    Stage Summary
                  </h4>
                  <p className="text-sm text-[#263445] leading-relaxed">
                    {activeStage.summary}
                  </p>
                </div>

                <div>
                  <h4 className="text-xs font-semibold text-[#52677F] mb-2">
                    Actual Stage Outputs ({activeStage.findings.length})
                  </h4>
                  {activeStage.findings.length === 0 ? (
                    <p className="text-sm text-[#697586]">No outputs recorded yet.</p>
                  ) : (
                    <ul className="space-y-2">
                      {activeStage.findings.map((finding, idx) => (
                        <li
                          key={idx}
                          className="text-xs font-mono text-[#263445] bg-[#F9FAFC] border border-[#DCE3EA] rounded-md px-3.5 py-2.5 break-all"
                        >
                          {finding}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                {activeStage.order === 7 && activeJob.noticeDraft && (
                  <div className="border-t border-[#DCE3EA] pt-4">
                    <h4 className="text-xs font-semibold text-[#52677F] mb-1.5">
                      Draft Notice Preview ({activeJob.noticeDraft.referenceNumber})
                    </h4>
                    <pre className="text-[11px] font-mono text-[#263445] bg-[#F9FAFC] border border-[#DCE3EA] rounded-md p-3.5 whitespace-pre-wrap max-h-56 overflow-y-auto">
                      {activeJob.noticeDraft.body}
                    </pre>
                  </div>
                )}

                {activeStage.reviewNote && (
                  <div className="text-xs text-[#52677F] pt-3 border-t border-[#DCE3EA]">
                    <strong className="text-[#183153]">Investigator Decision:</strong>{' '}
                    {activeStage.reviewNote}
                    {activeStage.reviewedBy ? ` · ${activeStage.reviewedBy}` : ''}
                  </div>
                )}
              </div>

              <div className="ct-card p-6 space-y-4 flex flex-col justify-between">
                <div className="space-y-4">
                  <div>
                    <h3 className="text-sm font-semibold text-[#183153]">
                      Stage Controls &amp; Accountability
                    </h3>
                    <p className="text-xs text-[#697586] mt-1">
                      Completed stages are preserved automatically if a downstream step fails.
                    </p>
                  </div>

                  <div className="grid grid-cols-2 gap-3 text-xs border-y border-[#DCE3EA] py-3">
                    <div>
                      <div className="text-[#697586]">Started</div>
                      <div className="font-mono text-[#263445] mt-0.5 tabular-nums">
                        {activeStage.startedAt ? formatShortTime(activeStage.startedAt) : '—'}
                      </div>
                    </div>
                    <div>
                      <div className="text-[#697586]">Completed</div>
                      <div className="font-mono text-[#263445] mt-0.5 tabular-nums">
                        {activeStage.completedAt ? formatShortTime(activeStage.completedAt) : '—'}
                      </div>
                    </div>
                  </div>

                  <div>
                    <label
                      htmlFor="stage-review-note"
                      className="block text-xs font-medium text-[#263445] mb-1"
                    >
                      Investigator Note
                    </label>
                    <textarea
                      id="stage-review-note"
                      rows={3}
                      value={reviewNote}
                      onChange={(e) => setReviewNote(e.target.value)}
                      placeholder="Add verification note to record in backend job and audit log..."
                      className="ct-input"
                    />
                  </div>
                </div>

                <div className="flex flex-col gap-2 pt-2">
                  {activeStage.status === 'Failed' && (
                    <>
                      <button
                        type="button"
                        onClick={async () => {
                          await onResumeJob(activeJob.jobId, false);
                          setAlert({
                            tone: 'info',
                            message: `Resuming ${activeJob.jobId} from failed Stage ${activeStage.order} without rerunning completed stages.`,
                          });
                        }}
                        className="ct-btn-primary w-full"
                      >
                        <RotateCcw className="w-4 h-4" aria-hidden="true" />
                        Resume from Failed Stage
                      </button>
                      {activeStage.order === 6 && activeJob.riskResult && (
                        <button
                          type="button"
                          onClick={async () => {
                            await onResumeJob(activeJob.jobId, true);
                            setAlert({
                              tone: 'success',
                              message: `Accepted deterministic weighted risk score (${activeJob.riskResult?.calculatedScore}/100) and resumed remaining stages.`,
                            });
                          }}
                          className="ct-btn-secondary w-full"
                        >
                          <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                          Accept Deterministic Score &amp; Continue
                        </button>
                      )}
                    </>
                  )}

                  {activeStage.status === 'Requires human review' && (
                    <button
                      type="button"
                      onClick={async () => {
                        await onReviewStage(activeJob.jobId, activeStage.order, 'approve', reviewNote);
                        setReviewNote('');
                        setAlert({
                          tone: 'success',
                          message: `Stage ${activeStage.order} approved and logged.`,
                        });
                      }}
                      className="ct-btn-primary w-full"
                    >
                      <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                      Approve Review
                    </button>
                  )}

                  {activeStage.status === 'Completed' && (
                    <button
                      type="button"
                      onClick={async () => {
                        await onReviewStage(activeJob.jobId, activeStage.order, 'flag', reviewNote);
                        setReviewNote('');
                      }}
                      className="ct-btn-secondary w-full"
                    >
                      <AlertTriangle className="w-4 h-4" aria-hidden="true" />
                      Flag for Human Review
                    </button>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* Central Agentic Orchestrator Trace */}
          {activeJob.orchestratorTrace && (
            <div className="ct-card p-6 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-[#DCE3EA]">
                <div>
                  <h3 className="text-sm font-semibold text-[#183153]">
                    Central Agentic Orchestrator Trace (plan → act → observe → evaluate → continue)
                  </h3>
                  <p className="text-xs text-[#697586] mt-0.5">
                    {activeJob.orchestratorTrace.objective}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <StatusTag status={activeJob.orchestratorTrace.plannerMode} tone="steel" />
                  <StatusTag
                    status={`AI: ${activeJob.orchestratorTrace.aiStatus}`}
                    tone={
                      activeJob.orchestratorTrace.aiStatus === 'Configured'
                        ? 'success'
                        : activeJob.orchestratorTrace.aiStatus === 'Not Configured'
                          ? 'neutral'
                          : 'warning'
                    }
                  />
                </div>
              </div>

              {activeJob.orchestratorTrace.aiError && (
                <InlineAlert tone="warning" message={activeJob.orchestratorTrace.aiError} />
              )}

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                <div className="bg-[#F9FAFC] border border-[#DCE3EA] rounded-md p-3.5 space-y-2">
                  <div className="font-semibold text-[#183153]">
                    Selected Tools ({activeJob.orchestratorTrace.selectedTools.length})
                  </div>
                  <ul className="space-y-1 text-[#263445]">
                    {activeJob.orchestratorTrace.selectedTools.map((tool, i) => (
                      <li key={i}>• {tool}</li>
                    ))}
                  </ul>
                  {activeJob.orchestratorTrace.skippedTools.length > 0 && (
                    <div className="pt-2 border-t border-[#DCE3EA]">
                      <div className="font-semibold text-[#52677F] mb-1">Skipped Tools</div>
                      <ul className="space-y-1 text-[#697586]">
                        {activeJob.orchestratorTrace.skippedTools.map((sk, i) => (
                          <li key={i}>• <strong>{sk.tool}:</strong> {sk.reason}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>

                <div className="bg-[#F9FAFC] border border-[#DCE3EA] rounded-md p-3.5 space-y-2">
                  <div className="font-semibold text-[#183153]">
                    Intelligence Observations &amp; Findings
                  </div>
                  <ul className="space-y-1 text-[#263445]">
                    {activeJob.orchestratorTrace.observations.map((obs, i) => (
                      <li key={i}>• {obs}</li>
                    ))}
                  </ul>
                  {activeJob.orchestratorTrace.lookalikeFindings.length > 0 && (
                    <div className="pt-2 border-t border-[#DCE3EA]">
                      <div className="font-semibold text-[#8F5A0B] mb-1">Lookalike Alerts</div>
                      {activeJob.orchestratorTrace.lookalikeFindings.map((l, i) => (
                        <div key={i} className="font-mono text-[11px] text-[#263445]">
                          {l.domain} → {l.matchedBrand} ({l.similarity}%)
                        </div>
                      ))}
                    </div>
                  )}
                  {activeJob.orchestratorTrace.blacklistFindings.length > 0 && (
                    <div className="pt-2 border-t border-[#DCE3EA]">
                      <div className="font-semibold text-[#9B2C2C] mb-1">Blacklist Matches</div>
                      {activeJob.orchestratorTrace.blacklistFindings.map((b, i) => (
                        <div key={i} className="font-mono text-[11px] text-[#9B2C2C]">
                          {b.indicator} — {b.source}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="bg-[#F9FAFC] border border-[#DCE3EA] rounded-md p-3.5 space-y-2">
                  <div className="font-semibold text-[#183153]">
                    Missing Info &amp; Next Actions
                  </div>
                  {activeJob.orchestratorTrace.missingInformation.length > 0 ? (
                    <ul className="space-y-1 text-[#8F5A0B]">
                      {activeJob.orchestratorTrace.missingInformation.map((m, i) => (
                        <li key={i}>• {m}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-[#1F6E4A]">No critical indicator gaps flagged.</p>
                  )}
                  {activeJob.orchestratorTrace.nextActions.length > 0 && (
                    <div className="pt-2 border-t border-[#DCE3EA]">
                      <div className="font-semibold text-[#52677F] mb-1">Recommended Next</div>
                      <ul className="space-y-1 text-[#263445]">
                        {activeJob.orchestratorTrace.nextActions.map((act, i) => (
                          <li key={i}>• {act}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </div>

              {activeJob.orchestratorTrace.decisions.length > 0 && (
                <div>
                  <div className="text-xs font-semibold text-[#52677F] mb-2">
                    Orchestrator Decision Log ({activeJob.orchestratorTrace.decisions.length})
                  </div>
                  <div className="max-h-52 overflow-y-auto border border-[#DCE3EA] rounded-md">
                    <table className="w-full text-xs border-collapse">
                      <thead className="bg-[#F9FAFC] sticky top-0">
                        <tr>
                          <th className="ct-th py-1.5">Time</th>
                          <th className="ct-th py-1.5">Phase</th>
                          <th className="ct-th py-1.5">Tool</th>
                          <th className="ct-th py-1.5">Decision</th>
                          <th className="ct-th py-1.5">Outcome</th>
                        </tr>
                      </thead>
                      <tbody>
                        {activeJob.orchestratorTrace.decisions.map((dec, idx) => (
                          <tr key={idx} className="border-t border-[#EEF2F6]">
                            <td className="ct-td py-1.5 font-mono text-[11px] text-[#697586] whitespace-nowrap">{dec.timestamp}</td>
                            <td className="ct-td py-1.5 font-semibold text-[#183153] whitespace-nowrap">{dec.phase}</td>
                            <td className="ct-td py-1.5 text-[#52677F] whitespace-nowrap">{dec.tool || '—'}</td>
                            <td className="ct-td py-1.5 text-[#263445]">{dec.detail}</td>
                            <td className="ct-td py-1.5 font-mono text-[11px] text-[#52677F] whitespace-nowrap">{dec.outcome || '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
