import React from 'react';
import {
  LayoutDashboard,
  FileText,
  Workflow,
  SearchCode,
  Globe2,
  ScanSearch,
  Share2,
  ShieldAlert,
  FolderLock,
  Activity,
  FileBarChart2,
  Scale,
  History,
  X,
} from 'lucide-react';
import type { NavModuleId } from '../../types/cybertrace';

export interface NavItem {
  id: NavModuleId;
  label: string;
  section: 'Overview' | 'Investigation' | 'Intelligence' | 'Governance';
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'Dashboard', section: 'Overview', icon: LayoutDashboard },
  { id: 'complaints', label: 'Complaint Management', section: 'Overview', icon: FileText },
  { id: 'ai-investigation', label: 'AI Investigation', section: 'Investigation', icon: Workflow },
  { id: 'indicator-extraction', label: 'Indicator Extraction', section: 'Investigation', icon: SearchCode },
  { id: 'domain-intelligence', label: 'Domain Intelligence', section: 'Intelligence', icon: Globe2 },
  { id: 'website-inspection', label: 'Website Inspection', section: 'Intelligence', icon: ScanSearch },
  { id: 'connection-detection', label: 'Connection Detection', section: 'Intelligence', icon: Share2 },
  { id: 'risk-assessment', label: 'Risk Assessment', section: 'Intelligence', icon: ShieldAlert },
  { id: 'evidence-management', label: 'Evidence Management', section: 'Governance', icon: FolderLock },
  { id: 'website-monitoring', label: 'Website Monitoring', section: 'Governance', icon: Activity },
  { id: 'investigation-reports', label: 'Investigation Reports', section: 'Governance', icon: FileBarChart2 },
  { id: 'section-79-notices', label: 'Section 79 Notice Drafts', section: 'Governance', icon: Scale },
  { id: 'audit-logs', label: 'Audit Logs', section: 'Governance', icon: History },
];

export function CybertraceLogo() {
  return (
    <svg
      width="30"
      height="30"
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="shrink-0"
    >
      <path
        d="M16 2.5L4.5 6.8V15.1C4.5 22.1 9.4 27.6 16 29.8C22.6 27.6 27.5 22.1 27.5 15.1V6.8L16 2.5Z"
        fill="#183153"
      />
      <path
        d="M16 6.2L8 9.2V15.0C8 20.0 11.4 24.0 16 25.8C20.6 24.0 24 20.0 24 15.0V9.2L16 6.2Z"
        stroke="#FFFFFF"
        strokeOpacity="0.35"
        strokeWidth="1.2"
      />
      <circle cx="16" cy="14.5" r="3.2" stroke="#FFFFFF" strokeWidth="1.7" />
      <path d="M16 17.7V21.5" stroke="#FFFFFF" strokeWidth="1.7" strokeLinecap="round" />
      <path d="M11.5 14.5H12.8M19.2 14.5H20.5" stroke="#FFFFFF" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

interface SidebarProps {
  active: NavModuleId;
  onSelect: (id: NavModuleId) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  pendingReviewCount: number;
}

export function Sidebar({
  active,
  onSelect,
  mobileOpen,
  onCloseMobile,
  pendingReviewCount,
}: SidebarProps) {
  const sections: NavItem['section'][] = [
    'Overview',
    'Investigation',
    'Intelligence',
    'Governance',
  ];

  const renderNav = () => (
    <div className="flex flex-col h-full bg-white border-r border-[#DCE3EA]">
      <div className="flex items-center justify-between gap-2 px-5 h-16 border-b border-[#DCE3EA] shrink-0">
        <button
          type="button"
          onClick={() => {
            onSelect('dashboard');
            onCloseMobile();
          }}
          className="flex items-center gap-2.5 text-left cursor-pointer"
        >
          <CybertraceLogo />
          <div className="min-w-0">
            <div className="text-[15px] font-bold tracking-tight text-[#183153] leading-tight">
              CYBERTRACE
            </div>
            <div className="text-[11px] text-[#697586] leading-tight truncate">
              Cyber Intelligence Cell
            </div>
          </div>
        </button>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="lg:hidden p-1.5 rounded text-[#52677F] hover:bg-[#F5F7FA] cursor-pointer"
        >
          <X className="w-5 h-5" aria-hidden="true" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5" aria-label="Main navigation">
        {sections.map((section) => (
          <div key={section}>
            <div className="px-2.5 mb-1.5 text-[11px] font-semibold tracking-wide text-[#697586]">
              {section}
            </div>
            <ul className="space-y-0.5">
              {NAV_ITEMS.filter((item) => item.section === section).map((item) => {
                const Icon = item.icon;
                const isActive = active === item.id;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => {
                        onSelect(item.id);
                        onCloseMobile();
                      }}
                      aria-current={isActive ? 'page' : undefined}
                      className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-md text-[13px] font-medium transition-colors cursor-pointer text-left ${
                        isActive
                          ? 'bg-[#EDF2F7] text-[#183153]'
                          : 'text-[#52677F] hover:bg-[#F5F7FA] hover:text-[#183153]'
                      }`}
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <Icon
                          className={`w-4 h-4 shrink-0 ${
                            isActive ? 'text-[#183153]' : 'text-[#697586]'
                          }`}
                          strokeWidth={1.75}
                        />
                        <span className="truncate">{item.label}</span>
                      </span>
                      {item.id === 'ai-investigation' && pendingReviewCount > 0 && (
                        <span className="text-[11px] font-semibold tabular-nums text-[#8F5A0B] shrink-0">
                          {pendingReviewCount}
                        </span>
                      )}
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>

      <div className="px-5 py-3.5 border-t border-[#DCE3EA] bg-[#F9FAFC] shrink-0">
        <div className="text-xs font-medium text-[#263445]">Official Demo Workspace</div>
        <div className="text-[11px] text-[#697586] mt-0.5">
          State Cyber Patrolling Portal
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block lg:w-[252px] lg:shrink-0 h-screen sticky top-0 no-print">
        {renderNav()}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex no-print">
          <div
            className="fixed inset-0 bg-[#183153]/35"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 w-[268px] max-w-[85vw] h-full shadow-xl">
            {renderNav()}
          </div>
        </div>
      )}
    </>
  );
}
