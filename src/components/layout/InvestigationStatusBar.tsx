import { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  Loader2,
  RotateCcw,
  ArrowRight,
  X,
} from 'lucide-react';
import type { InvestigationJob } from '../../types/cybertrace';
import { formatElapsedTime, formatShortTime } from '../../utils/jobHelpers';

interface InvestigationStatusBarProps {
  jobs: InvestigationJob[];
  selectedJobId: string | null;
  visible: boolean;
  onDismiss: () => void;
  onOpenJob: (job: InvestigationJob) => void;
  onResumeJob: (jobId: string) => void;
}

export function InvestigationStatusBar({
  jobs,
  selectedJobId,
  visible,
  onDismiss,
  onOpenJob,
  onResumeJob,
}: InvestigationStatusBarProps) {
  const [, setTick] = useState(0);

  const activeJob =
    jobs.find((j) => j.jobId === selectedJobId) ||
    jobs.find((j) => j.status === 'Running' || j.status === 'Queued') ||
    jobs.find((j) => j.status === 'Failed') ||
    jobs.find((j) => j.status === 'Requires human review') ||
    jobs[0];

  const hasRunning = jobs.some(
    (j) => j.status === 'Running' || j.status === 'Queued'
  );

  useEffect(() => {
    if (!hasRunning) return;
    const timer = window.setInterval(() => setTick((t) => t + 1), 1000);
    return () => window.clearInterval(timer);
  }, [hasRunning]);

  if (!visible || !activeJob) return null;

  const failedStages = activeJob.stages.filter(
    (s) => s.required && s.status === 'Failed'
  );
  const currentStage = activeJob.stages.find(
    (s) => s.order === activeJob.currentStageOrder
  );

  const statusConfig = {
    Running: {
      tone: 'bg-[#EBF2F8] text-[#183153] border-[#C9D9E8]',
      icon: <Loader2 className="w-3.5 h-3.5 animate-spin text-[#356A9A]" aria-hidden="true" />,
      bar: 'bg-[#356A9A]',
    },
    Queued: {
      tone: 'bg-[#F5F7FA] text-[#52677F] border-[#DCE3EA]',
      icon: <Loader2 className="w-3.5 h-3.5 animate-spin text-[#52677F]" aria-hidden="true" />,
      bar: 'bg-[#52677F]',
    },
    Completed: {
      tone: 'bg-[#EBF5EF] text-[#1F6E4A] border-[#C4DFCE]',
      icon: <CheckCircle2 className="w-3.5 h-3.5 text-[#1F6E4A]" aria-hidden="true" />,
      bar: 'bg-[#1F6E4A]',
    },
    Failed: {
      tone: 'bg-[#FBECEC] text-[#9B2C2C] border-[#EFCBCB]',
      icon: <AlertCircle className="w-3.5 h-3.5 text-[#9B2C2C]" aria-hidden="true" />,
      bar: 'bg-[#9B2C2C]',
    },
    'Requires human review': {
      tone: 'bg-[#FDF5E6] text-[#8F5A0B] border-[#EED7AD]',
      icon: <Eye className="w-3.5 h-3.5 text-[#8F5A0B]" aria-hidden="true" />,
      bar: 'bg-[#B7791F]',
    },
  }[activeJob.status];

  return (
    <div
      data-testid="persistent-status-bar"
      className="bg-[#FFFFFF] border-b border-[#DCE3EA] px-4 sm:px-6 lg:px-8 py-2.5 no-print"
    >
      <div className="max-w-[1440px] w-full mx-auto flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs min-w-0">
            <span
              className={`inline-flex items-center gap-1.5 px-2 py-0.5 font-medium rounded border whitespace-nowrap ${statusConfig.tone}`}
            >
              {statusConfig.icon}
              {activeJob.status}
            </span>
            <span className="font-mono font-semibold text-[#183153]">
              {activeJob.jobId}
            </span>
            <span className="text-[#C5D0DC]" aria-hidden="true">·</span>
            <span className="font-mono text-[#52677F]">{activeJob.caseId}</span>
            <span className="text-[#C5D0DC] hidden sm:inline" aria-hidden="true">·</span>
            <span className="text-[#52677F] hidden sm:inline truncate">
              {activeJob.investigator.fullName}
            </span>
            <span className="text-[#C5D0DC] hidden md:inline" aria-hidden="true">·</span>
            <span className="text-[#263445] font-medium tabular-nums">
              {activeJob.completedStages}/{activeJob.totalRequiredStages} stages ({activeJob.progressPercent}%)
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {failedStages.length > 0 && (
              <button
                type="button"
                onClick={() => onResumeJob(activeJob.jobId)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#EFCBCB] bg-[#FBECEC] text-xs font-medium text-[#9B2C2C] hover:bg-[#F7DFDF] cursor-pointer whitespace-nowrap"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                Retry Failed
              </button>
            )}
            <button
              type="button"
              onClick={() => onOpenJob(activeJob)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#DCE3EA] bg-white text-xs font-medium text-[#183153] hover:bg-[#EDF2F7] cursor-pointer whitespace-nowrap"
            >
              Open Details
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
            {!hasRunning && (
              <button
                type="button"
                onClick={onDismiss}
                aria-label="Hide investigation status bar"
                className="p-1 rounded text-[#697586] hover:text-[#183153] hover:bg-[#F5F7FA] cursor-pointer"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center gap-2 sm:gap-4 text-[11px] text-[#697586]">
          <div className="flex-1 min-w-0 truncate">
            {currentStage && activeJob.status !== 'Completed' ? (
              <span className="text-[#263445] font-medium">
                Stage {currentStage.order}: {currentStage.name} —{' '}
              </span>
            ) : null}
            <span>{activeJob.currentTaskDescription}</span>
          </div>
          <div className="flex items-center gap-3 font-mono tabular-nums shrink-0">
            <span>Start: {formatShortTime(activeJob.startedAt)}</span>
            <span aria-hidden="true">·</span>
            <span>Elapsed: {formatElapsedTime(activeJob.startedAt, activeJob.completedAt)}</span>
          </div>
        </div>

        <div className="h-1 w-full bg-[#EDF2F7] rounded-full overflow-hidden">
          <div
            className={`h-full transition-all duration-300 ${statusConfig.bar}`}
            style={{ width: `${activeJob.progressPercent}%` }}
          />
        </div>
      </div>
    </div>
  );
}
