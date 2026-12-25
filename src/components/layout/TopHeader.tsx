import { Activity, Database, Menu, UserCheck } from 'lucide-react';
import type {
  InvestigationJob,
  InvestigatorProfile,
  NavModuleId,
} from '../../types/cybertrace';
import type { DatabaseCatalogEntry, DatabaseId, DataMode } from '../../utils/apiMode';
import { NAV_ITEMS } from './Sidebar';

interface TopHeaderProps {
  activeModule: NavModuleId;
  onOpenMobileMenu: () => void;
  investigator: InvestigatorProfile | null;
  onOpenInvestigatorModal: () => void;
  jobs: InvestigationJob[];
  onToggleStatusBar: () => void;
  statusBarOpen: boolean;
  dataMode?: DataMode;
  onSwitchDataMode?: (mode: DataMode) => void;
  databases?: DatabaseCatalogEntry[];
  activeDatabaseId?: DatabaseId;
  onSwitchDatabase?: (dbId: DatabaseId) => void;
  dbLabel?: string;
}

export function TopHeader({
  activeModule,
  onOpenMobileMenu,
  investigator,
  onOpenInvestigatorModal,
  jobs,
  onToggleStatusBar,
  statusBarOpen,
  dataMode = 'production',
  onSwitchDataMode,
  databases = [],
  activeDatabaseId = 'default',
  onSwitchDatabase,
  dbLabel,
}: TopHeaderProps) {
  const current = NAV_ITEMS.find((n) => n.id === activeModule);
  const runningCount = jobs.filter(
    (j) => j.status === 'Running' || j.status === 'Queued'
  ).length;
  const failedCount = jobs.filter((j) => j.status === 'Failed').length;
  const reviewCount = jobs.filter(
    (j) => j.status === 'Requires human review'
  ).length;

  const indicatorLabel =
    runningCount > 0
      ? `${runningCount} Running`
      : failedCount > 0
        ? `${failedCount} Failed`
        : reviewCount > 0
          ? `${reviewCount} Review`
          : jobs.length > 0
            ? `${jobs.length} ${jobs.length === 1 ? 'Job' : 'Jobs'}`
            : 'No Active Jobs';

  const indicatorTone =
    runningCount > 0
      ? 'border-[#C9D9E8] bg-[#EBF2F8] text-[#183153]'
      : failedCount > 0
        ? 'border-[#EFCBCB] bg-[#FBECEC] text-[#9B2C2C]'
        : reviewCount > 0
          ? 'border-[#EED7AD] bg-[#FDF5E6] text-[#8F5A0B]'
          : 'border-[#DCE3EA] bg-white text-[#52677F]';

  const fallbackOptions: Array<{ id: DatabaseId; label: string }> = [
    { id: 'default', label: 'Live DB (0)' },
    { id: 'banking_fraud', label: 'Banking Fraud DB (3)' },
    { id: 'digital_arrest', label: 'Digital Arrest DB (3)' },
    { id: 'infra_ransomware', label: 'Infra & Breach DB (3)' },
  ];

  const selectOptions =
    databases.length > 0
      ? databases.map((db) => ({
          id: db.id,
          label: `${db.shortLabel} (${db.counts.complaints})`,
          title: `${db.label} — ${db.path}`,
        }))
      : fallbackOptions.map((o) => ({ ...o, title: o.label }));

  return (
    <header className="sticky top-0 z-30 h-16 bg-white border-b border-[#DCE3EA] flex items-center justify-between gap-3 px-4 sm:px-6 lg:px-8 shrink-0 no-print">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="lg:hidden p-2 -ml-1 rounded-md text-[#183153] hover:bg-[#F5F7FA] cursor-pointer shrink-0"
        >
          <Menu className="w-5 h-5" aria-hidden="true" />
        </button>
        <div className="min-w-0">
          <div className="flex items-center gap-2 text-sm sm:text-base font-semibold text-[#183153] truncate">
            <span>{current?.label || 'Dashboard'}</span>
          </div>
          <p className="hidden xl:block text-xs text-[#697586] truncate">
            Agentic AI-Powered Cyber Patrolling and Digital Intelligence System
          </p>
        </div>
      </div>

      <div className="flex items-center gap-2 sm:gap-2.5 shrink-0">
        {onSwitchDatabase && (
          <div
            className="inline-flex items-center gap-1.5 rounded-md border border-[#DCE3EA] bg-[#F5F7FA] px-2 py-1 text-xs"
            title={dbLabel || 'Select Persistent SQLite Database'}
          >
            <Database className="w-3.5 h-3.5 text-[#356A9A] shrink-0" aria-hidden="true" />
            <label htmlFor="cybertrace-db-selector" className="sr-only">
              Select SQLite database
            </label>
            <select
              id="cybertrace-db-selector"
              value={activeDatabaseId}
              onChange={(e) => onSwitchDatabase(e.target.value as DatabaseId)}
              className="bg-transparent text-xs font-medium text-[#183153] focus:outline-none cursor-pointer max-w-[155px] sm:max-w-[205px]"
            >
              {selectOptions.map((opt) => (
                <option key={opt.id} value={opt.id} title={opt.title}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
        )}

        {onSwitchDataMode && activeDatabaseId === 'default' && (
          <button
            type="button"
            onClick={() =>
              onSwitchDataMode(dataMode === 'test' ? 'production' : 'test')
            }
            aria-pressed={dataMode === 'test'}
            title="Toggle isolated Test Mode inside cybertrace.db"
            className={`hidden md:inline-flex items-center px-2.5 py-1.5 rounded-md border text-[11px] font-medium whitespace-nowrap cursor-pointer transition-colors ${
              dataMode === 'test'
                ? 'border-[#D69E2E] bg-[#8F5A0B] text-white'
                : 'border-[#DCE3EA] bg-white text-[#52677F] hover:text-[#183153] hover:border-[#B9C5D1]'
            }`}
          >
            {dataMode === 'test' ? 'Exit Test Mode' : 'Test Mode'}
          </button>
        )}

        <button
          type="button"
          onClick={onToggleStatusBar}
          aria-expanded={statusBarOpen}
          aria-label="Toggle investigation activity bar"
          className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border text-xs font-medium whitespace-nowrap cursor-pointer transition-colors ${indicatorTone}`}
        >
          <Activity className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span className="hidden sm:inline tabular-nums">{indicatorLabel}</span>
          <span className="sm:hidden tabular-nums">
            {runningCount || failedCount || reviewCount || jobs.length}
          </span>
        </button>

        <button
          type="button"
          onClick={onOpenInvestigatorModal}
          aria-label="Open investigator profile"
          className="flex items-center gap-2.5 pl-2.5 sm:pl-3 border-l border-[#DCE3EA] text-left cursor-pointer hover:opacity-85 transition-opacity"
        >
          <div className="w-8 h-8 rounded-md bg-[#EDF2F7] border border-[#DCE3EA] flex items-center justify-center text-[#183153] shrink-0">
            <UserCheck className="w-4 h-4" strokeWidth={1.75} aria-hidden="true" />
          </div>
          <div className="hidden sm:block leading-tight">
            <div className="text-xs font-semibold text-[#263445] whitespace-nowrap max-w-[140px] truncate">
              {investigator ? investigator.fullName : 'Register Investigator'}
            </div>
            <div className="text-[11px] text-[#697586] whitespace-nowrap max-w-[140px] truncate">
              {investigator ? investigator.designation : 'Profile required'}
            </div>
          </div>
        </button>
      </div>
    </header>
  );
}
