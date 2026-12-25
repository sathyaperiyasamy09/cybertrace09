import React, { useMemo, useState } from 'react';
import { Search, Download } from 'lucide-react';
import type { AuditLogEntry } from '../../types/cybertrace';
import { buildCsvDocument, paginateItems } from '../../utils/cybertrace';
import { EmptyState, PaginationBar, StatusTag } from '../ui/BadgesAndControls';

interface AuditLogsViewProps {
  logs: AuditLogEntry[];
  onExportAudit: (summary: string) => void;
}

export function AuditLogsView({ logs, onExportAudit }: AuditLogsViewProps) {
  const [search, setSearch] = useState('');
  const [actionFilter, setActionFilter] = useState('All');
  const [page, setPage] = useState(1);

  const actionTypes = useMemo(() => {
    const set = new Set(logs.map((l) => l.action));
    return ['All', ...Array.from(set)];
  }, [logs]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((entry) => {
      if (actionFilter !== 'All' && entry.action !== actionFilter) return false;
      if (!q) return true;
      return (
        entry.summary.toLowerCase().includes(q) ||
        entry.actor.toLowerCase().includes(q) ||
        entry.action.toLowerCase().includes(q) ||
        (entry.caseId || '').toLowerCase().includes(q)
      );
    });
  }, [logs, search, actionFilter]);

  const paginated = paginateItems(filtered, page, 10);

  const handleExport = () => {
    const csv = buildCsvDocument(
      ['Log ID', 'Timestamp', 'Actor', 'Role', 'Action', 'Case ID', 'Summary'],
      filtered.map((l) => [
        l.id,
        l.timestamp,
        l.actor,
        l.role,
        l.action,
        l.caseId || '',
        l.summary,
      ])
    );
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cybertrace_audit_logs.csv';
    a.click();
    URL.revokeObjectURL(url);
    onExportAudit(`Exported ${filtered.length} audit log record(s) to CSV.`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            Audit Logs
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            Chronological accountability record of complaint intake, AI execution, human reviews, evidence hashing, and statutory notices.
          </p>
        </div>
        <button type="button" onClick={handleExport} className="ct-btn-secondary">
          <Download className="w-4 h-4" aria-hidden="true" />
          Export Audit CSV
        </button>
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
              placeholder="Search actor, action, case ID, or event summary..."
              aria-label="Search audit logs"
              className="ct-input pl-9"
            />
          </div>
          <select
            value={actionFilter}
            onChange={(e) => {
              setActionFilter(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by action type"
            className="ct-input w-auto min-w-[200px]"
          >
            {actionTypes.map((a) => (
              <option key={a} value={a}>
                {a === 'All' ? 'All Action Types' : a}
              </option>
            ))}
          </select>
        </div>

        {paginated.items.length === 0 ? (
          <EmptyState
            title="No audit events found"
            description="Adjust your search query or action filter."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th className="ct-th">Timestamp</th>
                  <th className="ct-th">Actor</th>
                  <th className="ct-th">Action</th>
                  <th className="ct-th">Case Ref</th>
                  <th className="ct-th">Event Summary</th>
                </tr>
              </thead>
              <tbody>
                {paginated.items.map((entry) => (
                  <tr key={entry.id} className="hover:bg-[#F9FAFC]">
                    <td className="ct-td font-mono text-xs text-[#52677F] tabular-nums whitespace-nowrap">
                      {entry.timestamp}
                    </td>
                    <td className="ct-td text-xs whitespace-nowrap">
                      <div className="font-medium text-[#263445]">{entry.actor}</div>
                      <div className="text-[#697586]">{entry.role}</div>
                    </td>
                    <td className="ct-td">
                      <StatusTag
                        status={entry.action}
                        tone={
                          entry.action === 'Human Review Decision' ||
                          entry.action === 'Risk Override'
                            ? 'warning'
                            : entry.action === 'Evidence Verified'
                              ? 'success'
                              : entry.action === 'AI Investigation'
                                ? 'steel'
                                : 'navy'
                        }
                      />
                    </td>
                    <td className="ct-td font-mono text-xs text-[#183153] whitespace-nowrap">
                      {entry.caseId || '—'}
                    </td>
                    <td className="ct-td text-xs text-[#263445] min-w-[260px]">
                      {entry.summary}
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
