import React from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
} from 'recharts';
import {
  FileText,
  ShieldAlert,
  Globe2,
  Scale,
  ArrowRight,
  Plus,
  Link2,
  CreditCard,
  ShieldCheck,
  AlertTriangle,
  Fingerprint,
  Eye,
  Ban,
} from 'lucide-react';
import type {
  AppState,
  BlacklistEntry,
  InvestigationJob,
  NavModuleId,
} from '../../types/cybertrace';
import { formatInr } from '../../utils/cybertrace';
import { buildCorrelationRelationships } from '../../utils/intelligence';
import {
  AgentStatusBadge,
  ComplaintStatusTag,
  SeverityIndicator,
  StatusTag,
} from '../ui/BadgesAndControls';

interface DashboardViewProps {
  state: AppState;
  blacklist?: BlacklistEntry[];
  jobs?: InvestigationJob[];
  onNavigate: (module: NavModuleId) => void;
  onSelectCase: (caseId: string) => void;
  onOpenNewComplaint: () => void;
}

function buildMonthlyTrend(complaints: AppState['complaints']) {
  const buckets = new Map<string, { month: string; complaints: number; resolved: number }>();
  for (const c of complaints) {
    const raw = (c.reportedAt || '').trim();
    const ymMatch = raw.match(/(\d{4})[-/](\d{2})/);
    const key = ymMatch ? `${ymMatch[1]}-${ymMatch[2]}` : 'Undated';
    const entry = buckets.get(key) || { month: key, complaints: 0, resolved: 0 };
    entry.complaints += 1;
    if (c.status === 'Closed' || c.status === 'Notice Issued') entry.resolved += 1;
    buckets.set(key, entry);
  }
  return Array.from(buckets.values()).sort((a, b) => a.month.localeCompare(b.month));
}

export function DashboardView({
  state,
  blacklist = [],
  jobs = [],
  onNavigate,
  onSelectCase,
  onOpenNewComplaint,
}: DashboardViewProps) {
  const totalReportedLoss = state.complaints.reduce((sum, c) => sum + c.amountInr, 0);
  const uniqueIndicatorsCount = new Set(
    state.indicators.map((i) => `${i.type}:${i.value.trim().toLowerCase()}`)
  ).size;
  const previouslyReportedDomains = state.domains.filter((d) => d.caseIds.length >= 2).length;
  const blacklistedDomainsCount = state.domains.filter((d) =>
    blacklist.some((b) => b.indicator.toLowerCase() === d.domain.toLowerCase())
  ).length;
  const correlations = buildCorrelationRelationships({
    domains: state.domains,
    indicators: state.indicators,
    inspections: state.inspections,
  });
  const paymentRedFlagCount =
    state.inspections.reduce(
      (sum, ins) => sum + (ins.paymentIntelligence?.redFlags.length || 0),
      0
    ) +
    state.indicators.filter(
      (i) => i.type === 'UPI ID' || i.type === 'Payment Link' || i.type === 'QR Reference'
    ).length;
  const highRiskWebsitesCount = state.inspections.filter((i) => i.score >= 50).length;
  const evidenceHashedCount = state.evidence.filter((e) => e.sha256 && e.sha256.length >= 32).length;
  const awaitingApprovalCount =
    jobs.filter((j) => j.status === 'Requires human review').length +
    state.complaints.filter((c) => c.status === 'Awaiting Review').length;
  const failedIncompleteCount = jobs.filter(
    (j) => j.status === 'Failed' || j.stages.some((s) => s.status === 'Failed')
  ).length;

  const severityData = [
    {
      name: 'Critical',
      count: state.complaints.filter((c) => c.severity === 'Critical').length,
      color: '#9B2C2C',
    },
    {
      name: 'High',
      count: state.complaints.filter((c) => c.severity === 'High').length,
      color: '#B7791F',
    },
    {
      name: 'Medium',
      count: state.complaints.filter((c) => c.severity === 'Medium').length,
      color: '#356A9A',
    },
    {
      name: 'Low',
      count: state.complaints.filter((c) => c.severity === 'Low').length,
      color: '#1F6E4A',
    },
  ];

  const primaryWorkflow = state.workflows[0];
  const recentComplaints = state.complaints.slice(0, 5);
  const monthlyTrend = buildMonthlyTrend(state.complaints);
  const isEmptyDb = state.complaints.length === 0;

  const statCards = [
    { label: 'Complaints Analysed', value: state.complaints.length, meta: `Loss ${formatInr(totalReportedLoss)}`, icon: FileText },
    { label: 'Websites Identified', value: state.domains.length, meta: `${state.inspections.length} inspected`, icon: Globe2 },
    { label: 'Unique Indicators', value: uniqueIndicatorsCount, meta: `${state.indicators.length} total IOCs`, icon: Fingerprint },
    { label: 'Previously Reported Domains', value: previouslyReportedDomains, meta: 'Seen across 2+ cases', icon: ShieldAlert },
    { label: 'Blacklisted Domains', value: blacklistedDomainsCount, meta: `${blacklist.length} active list entries`, icon: Ban },
    { label: 'Connected Case Groups', value: correlations.length, meta: `${correlations.filter((c) => c.confidenceLabel === 'Confirmed Common Ownership').length} strong direct links`, icon: Link2 },
    { label: 'Payment Red Flags', value: paymentRedFlagCount, meta: 'UPI, links, QR & fee flags', icon: CreditCard },
    { label: 'High-Risk Websites', value: highRiskWebsitesCount, meta: 'Score ≥ 50 requiring review', icon: Scale },
    { label: 'Evidence Captured & Hashed', value: evidenceHashedCount, meta: 'Real SHA-256 records', icon: ShieldCheck },
    { label: 'Awaiting Human Approval', value: awaitingApprovalCount, meta: `${state.notices.filter((n) => n.status !== 'Dispatched').length} pending notices`, icon: Eye },
    { label: 'Failed / Incomplete Tasks', value: failedIncompleteCount, meta: `${jobs.length} total backend jobs`, icon: AlertTriangle },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            Investigation Overview
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            State Cyber Crime Cell · Consolidated patrol activity, risk indicators, and pending statutory actions.
          </p>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('ai-investigation')}
            className="ct-btn-secondary"
          >
            View AI Workflow
          </button>
          <button
            type="button"
            onClick={onOpenNewComplaint}
            className="ct-btn-primary"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Register Complaint
          </button>
        </div>
      </div>

      {isEmptyDb && (
        <div className="ct-card p-6 border-[#C9D9E8] bg-[#F9FAFC] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-[#183153]">
              No complaint records available. Upload an NCRP complaint file to begin.
            </h2>
            <p className="text-xs text-[#697586] mt-1">
              CYBERTRACE starts with an empty SQLite database — zero fake complaints, suspects, or hardcoded statistics are preloaded.
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenNewComplaint}
            className="ct-btn-primary shrink-0"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Upload NCRP File
          </button>
        </div>
      )}

      {/* KPI Strip — All 11 Investigation Metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3.5">
        {statCards.map((card) => {
          const Icon = card.icon;
          return (
            <div key={card.label} className="ct-card p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-[#52677F] leading-snug">
                  {card.label}
                </span>
                <Icon
                  className="w-4 h-4 text-[#356A9A] shrink-0"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
              </div>
              <div className="mt-2 text-2xl font-semibold text-[#183153] tabular-nums tracking-tight">
                {card.value}
              </div>
              <div className="mt-0.5 text-[11px] text-[#697586] tabular-nums">
                {card.meta}
              </div>
            </div>
          );
        })}
      </div>

      {/* Cross-Case Intelligence Summary */}
      <div className="ct-card overflow-hidden">
        <div className="flex items-center justify-between gap-4 px-5 py-3.5 border-b border-[#DCE3EA] bg-[#F9FAFC]">
          <div>
            <h2 className="text-sm font-semibold text-[#183153]">
              Cross-Case Intelligence Summary
            </h2>
            <p className="text-xs text-[#697586] mt-0.5">
              Automated correlation across complaints highlighting shared indicators and infrastructure (distinguishing possible links from confirmed ownership)
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('connection-detection')}
            className="inline-flex items-center gap-1 text-xs font-medium text-[#356A9A] hover:text-[#183153] cursor-pointer whitespace-nowrap"
          >
            Open Link Graph
            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
        {correlations.length === 0 ? (
          <p className="p-5 text-xs text-[#697586]">
            No multi-case correlations detected yet across the active complaint docket.
          </p>
        ) : (
          <div className="divide-y divide-[#EEF2F6]">
            {correlations.slice(0, 4).map((cor) => (
              <div key={cor.id} className="px-5 py-3.5 flex flex-col md:flex-row md:items-center justify-between gap-2.5 text-xs">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-[#183153]">{cor.relationshipType}</span>
                    <span className="font-mono text-[#356A9A]">{cor.matchingIndicator}</span>
                    <StatusTag
                      status={cor.confidenceLabel}
                      tone={cor.confidenceLabel === 'Confirmed Common Ownership' ? 'danger' : 'warning'}
                    />
                  </div>
                  <p className="text-[#52677F] leading-snug">{cor.explanation}</p>
                </div>
                <div className="font-mono text-[11px] text-[#263445] shrink-0">
                  {cor.linkedCases.join(', ')}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="ct-card p-5 lg:col-span-2 flex flex-col">
          <div className="flex items-baseline justify-between gap-4 mb-4">
            <div>
              <h2 className="text-sm font-semibold text-[#183153]">
                Monthly Complaint &amp; Resolution Trend
              </h2>
              <p className="text-xs text-[#697586] mt-0.5">
                Derived strictly from actual database complaint records
              </p>
            </div>
            <div className="flex items-center gap-4 text-xs text-[#52677F] shrink-0">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-[#183153]" aria-hidden="true" />
                Complaints
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-[#1F6E4A]" aria-hidden="true" />
                Resolved
              </span>
            </div>
          </div>
          {monthlyTrend.length === 0 ? (
            <div className="h-64 flex items-center justify-center text-xs text-[#697586] bg-[#F9FAFC] border border-dashed border-[#DCE3EA] rounded-md">
              No data available — upload NCRP complaints to populate intake trends.
            </div>
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart
                  data={monthlyTrend}
                  margin={{ top: 6, right: 12, left: -12, bottom: 0 }}
                >
                  <defs>
                    <linearGradient id="ctNavyGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#183153" stopOpacity={0.16} />
                      <stop offset="95%" stopColor="#183153" stopOpacity={0.01} />
                    </linearGradient>
                    <linearGradient id="ctGreenGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#1F6E4A" stopOpacity={0.12} />
                      <stop offset="95%" stopColor="#1F6E4A" stopOpacity={0.01} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E6ECF2" vertical={false} />
                  <XAxis
                    dataKey="month"
                    tick={{ fill: '#52677F', fontSize: 12 }}
                    axisLine={{ stroke: '#DCE3EA' }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: '#52677F', fontSize: 12 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#FFFFFF',
                      borderColor: '#DCE3EA',
                      borderRadius: '6px',
                      fontSize: '12px',
                      color: '#263445',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="complaints"
                    name="Complaints"
                    stroke="#183153"
                    strokeWidth={2}
                    fill="url(#ctNavyGrad)"
                  />
                  <Area
                    type="monotone"
                    dataKey="resolved"
                    name="Resolved"
                    stroke="#1F6E4A"
                    strokeWidth={2}
                    fill="url(#ctGreenGrad)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="ct-card p-5 flex flex-col">
          <div className="mb-4">
            <h2 className="text-sm font-semibold text-[#183153]">
              Active Cases by Risk Severity
            </h2>
            <p className="text-xs text-[#697586] mt-0.5">
              Distribution across registered complaints
            </p>
          </div>
          {isEmptyDb ? (
            <div className="h-64 flex items-center justify-center text-xs text-[#697586] bg-[#F9FAFC] border border-dashed border-[#DCE3EA] rounded-md">
              No data available
            </div>
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={severityData}
                  layout="vertical"
                  margin={{ top: 6, right: 20, left: 6, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#E6ECF2" horizontal={false} />
                  <XAxis
                    type="number"
                    allowDecimals={false}
                    tick={{ fill: '#52677F', fontSize: 12 }}
                    axisLine={{ stroke: '#DCE3EA' }}
                    tickLine={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="name"
                    tick={{ fill: '#263445', fontSize: 12 }}
                    axisLine={false}
                    tickLine={false}
                    width={62}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#FFFFFF',
                      borderColor: '#DCE3EA',
                      borderRadius: '6px',
                      fontSize: '12px',
                      color: '#263445',
                    }}
                  />
                  <Bar dataKey="count" name="Cases" radius={[0, 4, 4, 0]} barSize={22}>
                    {severityData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Split: Recent Complaints + Workflow Summary */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="ct-card xl:col-span-2 overflow-hidden flex flex-col">
          <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-[#DCE3EA]">
            <div>
              <h2 className="text-sm font-semibold text-[#183153]">
                Recent Complaints
              </h2>
              <p className="text-xs text-[#697586] mt-0.5">
                Latest cybercrime reports assigned for investigation
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('complaints')}
              className="inline-flex items-center gap-1 text-xs font-medium text-[#356A9A] hover:text-[#183153] cursor-pointer whitespace-nowrap"
            >
              View all
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse">
              <thead>
                <tr>
                  <th className="ct-th">Case ID</th>
                  <th className="ct-th">Complaint Subject</th>
                  <th className="ct-th">Severity</th>
                  <th className="ct-th">Status</th>
                  <th className="ct-th text-right">Reported Loss</th>
                </tr>
              </thead>
              <tbody>
                {recentComplaints.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="ct-td text-center text-xs text-[#697586] py-8">
                      No complaint records available. Upload an NCRP complaint file to begin.
                    </td>
                  </tr>
                ) : (
                  recentComplaints.map((c) => (
                  <tr
                    key={c.id}
                    className="hover:bg-[#F9FAFC] transition-colors"
                  >
                    <td className="ct-td font-mono text-xs text-[#183153] whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => {
                          onSelectCase(c.id);
                          onNavigate('ai-investigation');
                        }}
                        className="hover:underline font-medium cursor-pointer"
                      >
                        {c.id}
                      </button>
                    </td>
                    <td className="ct-td min-w-[200px]">
                      <div className="font-medium text-[#263445] leading-snug">
                        {c.title}
                      </div>
                      <div className="text-xs text-[#697586] mt-0.5">
                        {c.category} · {c.reportedAt}
                      </div>
                    </td>
                    <td className="ct-td">
                      <SeverityIndicator level={c.severity} />
                    </td>
                    <td className="ct-td">
                      <ComplaintStatusTag status={c.status} />
                    </td>
                    <td className="ct-td text-right font-mono text-xs tabular-nums whitespace-nowrap">
                      {formatInr(c.amountInr)}
                    </td>
                  </tr>
                ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="ct-card flex flex-col">
          <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-[#DCE3EA]">
            <div>
              <h2 className="text-sm font-semibold text-[#183153]">
                Agentic Workflow Status
              </h2>
              <p className="text-xs text-[#697586] mt-0.5 font-mono">
                {primaryWorkflow ? primaryWorkflow.caseId : 'No active case'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('ai-investigation')}
              className="inline-flex items-center gap-1 text-xs font-medium text-[#356A9A] hover:text-[#183153] cursor-pointer whitespace-nowrap"
            >
              Open tracker
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
          <div className="p-5 flex-1">
            {primaryWorkflow ? (
              <ol className="space-y-3">
                {primaryWorkflow.steps.map((step) => (
                  <li
                    key={step.id}
                    className="flex items-center justify-between gap-3 text-xs border-b border-[#F1F4F8] pb-2.5 last:border-b-0 last:pb-0"
                  >
                    <div className="min-w-0">
                      <span className="font-mono text-[#697586] mr-1.5">
                        {String(step.order).padStart(2, '0')}.
                      </span>
                      <span className="font-medium text-[#263445]">
                        {step.name.replace(' Agent', '')}
                      </span>
                    </div>
                    <AgentStatusBadge status={step.status} />
                  </li>
                ))}
              </ol>
            ) : (
              <p className="text-sm text-[#697586]">
                No investigation workflow queued yet.
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
