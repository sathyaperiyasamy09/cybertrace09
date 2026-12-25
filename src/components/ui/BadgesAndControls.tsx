import React from 'react';
import {
  ChevronLeft,
  ChevronRight,
  X,
  AlertCircle,
  CheckCircle2,
  Clock,
  Eye,
  XCircle,
  Loader2,
} from 'lucide-react';
import type {
  AgentStatus,
  ComplaintStatus,
  NoticeStatus,
  SeverityLevel,
} from '../../types/cybertrace';

export function SeverityIndicator({ level }: { level: SeverityLevel }) {
  const styles: Record<SeverityLevel, string> = {
    Critical: 'bg-[#FBECEC] text-[#9B2C2C] border-[#EFCBCB]',
    High: 'bg-[#FDF5E6] text-[#8F5A0B] border-[#EED7AD]',
    Medium: 'bg-[#EBF2F8] text-[#356A9A] border-[#C9D9E8]',
    Low: 'bg-[#EBF5EF] text-[#1F6E4A] border-[#C4DFCE]',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-xs font-medium rounded border whitespace-nowrap ${styles[level]}`}
    >
      {level}
    </span>
  );
}

export function StatusTag({
  status,
  tone = 'neutral',
}: {
  status: string;
  tone?: 'navy' | 'steel' | 'success' | 'warning' | 'danger' | 'neutral';
}) {
  const map = {
    navy: 'bg-[#EDF1F6] text-[#183153] border-[#CBD5E1]',
    steel: 'bg-[#EBF2F8] text-[#356A9A] border-[#C9D9E8]',
    success: 'bg-[#EBF5EF] text-[#1F6E4A] border-[#C4DFCE]',
    warning: 'bg-[#FDF5E6] text-[#8F5A0B] border-[#EED7AD]',
    danger: 'bg-[#FBECEC] text-[#9B2C2C] border-[#EFCBCB]',
    neutral: 'bg-[#F5F7FA] text-[#52677F] border-[#DCE3EA]',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-xs font-medium rounded border whitespace-nowrap ${map[tone]}`}
    >
      {status}
    </span>
  );
}

export function ComplaintStatusTag({ status }: { status: ComplaintStatus }) {
  const toneMap: Record<ComplaintStatus, 'navy' | 'steel' | 'success' | 'warning' | 'neutral'> = {
    Open: 'steel',
    'Under Investigation': 'navy',
    'Awaiting Review': 'warning',
    'Notice Issued': 'success',
    Closed: 'neutral',
  };
  return <StatusTag status={status} tone={toneMap[status]} />;
}

export function NoticeStatusTag({ status }: { status: NoticeStatus }) {
  const toneMap: Record<NoticeStatus, 'neutral' | 'warning' | 'steel' | 'success'> = {
    Draft: 'neutral',
    'Under Review': 'warning',
    'Approved for Dispatch': 'steel',
    Dispatched: 'success',
  };
  return <StatusTag status={status} tone={toneMap[status]} />;
}

export function AgentStatusBadge({ status }: { status: AgentStatus }) {
  const config: Record<
    AgentStatus,
    { classes: string; icon: React.ReactNode }
  > = {
    Pending: {
      classes: 'bg-[#F5F7FA] text-[#52677F] border-[#DCE3EA]',
      icon: <Clock className="w-3.5 h-3.5" aria-hidden="true" />,
    },
    Processing: {
      classes: 'bg-[#EBF2F8] text-[#356A9A] border-[#C9D9E8]',
      icon: <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />,
    },
    Completed: {
      classes: 'bg-[#EBF5EF] text-[#1F6E4A] border-[#C4DFCE]',
      icon: <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />,
    },
    Failed: {
      classes: 'bg-[#FBECEC] text-[#9B2C2C] border-[#EFCBCB]',
      icon: <XCircle className="w-3.5 h-3.5" aria-hidden="true" />,
    },
    'Requires human review': {
      classes: 'bg-[#FDF5E6] text-[#8F5A0B] border-[#EED7AD]',
      icon: <Eye className="w-3.5 h-3.5" aria-hidden="true" />,
    },
  };
  const cfg = config[status];
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-medium rounded border whitespace-nowrap ${cfg.classes}`}
    >
      {cfg.icon}
      {status}
    </span>
  );
}

export function PaginationBar({
  totalItems,
  startIndex,
  endIndex,
  currentPage,
  totalPages,
  onPageChange,
}: {
  totalItems: number;
  startIndex: number;
  endIndex: number;
  currentPage: number;
  totalPages: number;
  onPageChange: (page: number) => void;
}) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 px-4 py-3 border-t border-[#DCE3EA] bg-[#F9FAFC] text-xs text-[#697586]">
      <span className="tabular-nums">
        {totalItems === 0
          ? 'Showing 0 records'
          : `Showing ${startIndex + 1}–${endIndex} of ${totalItems} records`}
      </span>
      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={() => onPageChange(currentPage - 1)}
          disabled={currentPage <= 1}
          aria-label="Previous page"
          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#DCE3EA] bg-white text-[#263445] hover:bg-[#F5F7FA] disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
        >
          <ChevronLeft className="w-3.5 h-3.5" aria-hidden="true" />
          Previous
        </button>
        <span className="tabular-nums px-1 text-[#263445] font-medium">
          Page {currentPage} of {totalPages}
        </span>
        <button
          type="button"
          onClick={() => onPageChange(currentPage + 1)}
          disabled={currentPage >= totalPages}
          aria-label="Next page"
          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#DCE3EA] bg-white text-[#263445] hover:bg-[#F5F7FA] disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
        >
          Next
          <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center py-12 px-6 text-center">
      <AlertCircle className="w-8 h-8 text-[#697586] mb-3" strokeWidth={1.5} aria-hidden="true" />
      <p className="text-sm font-semibold text-[#263445]">{title}</p>
      <p className="text-sm text-[#697586] mt-1 max-w-md">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ModalShell({
  open,
  title,
  subtitle,
  onClose,
  children,
  maxWidth = 'max-w-2xl',
}: {
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: React.ReactNode;
  maxWidth?: string;
}) {
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#183153]/35 p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div
        className={`w-full ${maxWidth} max-h-[90vh] flex flex-col bg-white border border-[#DCE3EA] rounded-lg shadow-lg overflow-hidden`}
      >
        <div className="flex items-start justify-between gap-4 px-6 py-4 border-b border-[#DCE3EA] bg-[#F9FAFC]">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-[#183153]">{title}</h2>
            {subtitle && (
              <p className="text-xs text-[#697586] mt-0.5">{subtitle}</p>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="p-1.5 rounded text-[#697586] hover:text-[#183153] hover:bg-[#EDF1F6] cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
        <div className="overflow-y-auto p-6">{children}</div>
      </div>
    </div>
  );
}

export function InlineAlert({
  tone,
  message,
  onDismiss,
}: {
  tone: 'error' | 'warning' | 'success' | 'info';
  message: string;
  onDismiss?: () => void;
}) {
  const styles = {
    error: 'bg-[#FBECEC] border-[#EFCBCB] text-[#9B2C2C]',
    warning: 'bg-[#FDF5E6] border-[#EED7AD] text-[#8F5A0B]',
    success: 'bg-[#EBF5EF] border-[#C4DFCE] text-[#1F6E4A]',
    info: 'bg-[#EBF2F8] border-[#C9D9E8] text-[#183153]',
  };
  return (
    <div
      role="status"
      className={`flex items-start justify-between gap-3 px-4 py-3 text-sm border rounded-md ${styles[tone]}`}
    >
      <span>{message}</span>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss notification"
          className="text-current opacity-70 hover:opacity-100 cursor-pointer shrink-0"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
