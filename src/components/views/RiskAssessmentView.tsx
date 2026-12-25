import React, { useState } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
} from 'recharts';
import type {
  BlacklistEntry,
  Complaint,
  DomainRecord,
  RiskAssessmentRecord,
  RiskFactorInput,
  SeverityLevel,
  WebsiteInspectionRecord,
} from '../../types/cybertrace';
import {
  RISK_WEIGHTS,
  scoreToSeverity,
} from '../../utils/cybertrace';
import {
  analyzePaymentIntelligence,
  calculateExplainableRisk,
  detectLookalikeDomain,
} from '../../utils/intelligence';
import { InlineAlert, SeverityIndicator, StatusTag } from '../ui/BadgesAndControls';

interface RiskAssessmentViewProps {
  complaints: Complaint[];
  riskAssessments: RiskAssessmentRecord[];
  inspections?: WebsiteInspectionRecord[];
  domains?: DomainRecord[];
  blacklist?: BlacklistEntry[];
  investigatorName?: string;
  onSaveRiskAssessment: (record: RiskAssessmentRecord, updatedScore: number, updatedSeverity: SeverityLevel) => void;
}

export function RiskAssessmentView({
  complaints,
  riskAssessments,
  inspections = [],
  domains = [],
  blacklist = [],
  investigatorName,
  onSaveRiskAssessment,
}: RiskAssessmentViewProps) {
  const [selectedCaseId, setSelectedCaseId] = useState(
    complaints[0]?.id || ''
  );
  const current =
    riskAssessments.find((r) => r.caseId === selectedCaseId) ||
    riskAssessments[0];

  const [factors, setFactors] = useState<RiskFactorInput>(
    current?.factors || {
      domainAgeRisk: 50,
      phishingSignalScore: 50,
      financialFraudScore: 50,
      infrastructureOverlapScore: 50,
      multiVictimReportsScore: 50,
    }
  );
  const [weights, setWeights] = useState<Record<keyof RiskFactorInput, number>>(
    current?.customWeights || {
      domainAgeRisk: 20,
      phishingSignalScore: 25,
      financialFraudScore: 25,
      infrastructureOverlapScore: 15,
      multiVictimReportsScore: 15,
    }
  );
  const [verificationStatus, setVerificationStatus] = useState<
    NonNullable<RiskAssessmentRecord['verificationStatus']>
  >(current?.verificationStatus || 'Pending Verification');
  const [overrideScore, setOverrideScore] = useState<string>(
    current?.overrideScore !== undefined ? String(current.overrideScore) : ''
  );
  const [overrideReason, setOverrideReason] = useState(
    current?.overrideReason || ''
  );
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleCaseChange = (caseId: string) => {
    setSelectedCaseId(caseId);
    const rec = riskAssessments.find((r) => r.caseId === caseId);
    if (rec) {
      setFactors(rec.factors);
      if (rec.customWeights) setWeights(rec.customWeights);
      setVerificationStatus(rec.verificationStatus || 'Pending Verification');
      setOverrideScore(
        rec.overrideScore !== undefined ? String(rec.overrideScore) : ''
      );
      setOverrideReason(rec.overrideReason || '');
    }
    setFeedback(null);
    setError(null);
  };

  const activeComplaint = complaints.find((c) => c.id === selectedCaseId);
  const caseInspection = inspections.find((i) => i.caseId === selectedCaseId);
  const caseDomain = domains.find((d) => d.caseIds.includes(selectedCaseId));
  const lookalikeHit = caseDomain ? detectLookalikeDomain(caseDomain.domain) : null;
  const blHit = caseDomain
    ? blacklist.find(
        (b) =>
          b.indicator.toLowerCase() === caseDomain.domain.toLowerCase() ||
          b.indicator.toLowerCase() === caseDomain.ipAddress.toLowerCase()
      )
    : undefined;
  const paymentIntel =
    caseInspection?.paymentIntelligence ||
    analyzePaymentIntelligence(activeComplaint?.narrative || '', {
      amountInr: activeComplaint?.amountInr,
    });

  const explainable = calculateExplainableRisk({
    factors,
    weights,
    paymentRiskScore: paymentIntel.paymentRiskScore,
    blacklistListed: Boolean(blHit),
    blacklistReason: blHit?.reason,
    lookalike: lookalikeHit,
    hasContentPhishingSignals: Boolean(caseInspection && caseInspection.score >= 50),
  });
  const computed = {
    score: explainable.overallScore,
    severity: explainable.severity,
  };
  const aiConfidence: 'High' | 'Medium' | 'Low' =
    explainable.redFlags.length >= 3 ? 'High' : explainable.redFlags.length >= 2 ? 'Medium' : 'Low';

  const effectiveScore =
    overrideScore.trim() !== '' ? Math.max(0, Math.min(100, Number(overrideScore) || 0)) : computed.score;
  const effectiveSeverity = scoreToSeverity(effectiveScore);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    if (!current) return;
    const hasOverride = overrideScore.trim() !== '';
    if (hasOverride && overrideReason.trim().length < 10) {
      setError('A documented rationale (at least 10 characters) is required when applying an analyst score override.');
      return;
    }
    setError(null);
    const updatedRecord: RiskAssessmentRecord = {
      ...current,
      factors,
      customWeights: weights,
      calculatedScore: computed.score,
      calculatedSeverity: computed.severity,
      paymentRiskScore: explainable.paymentRiskScore,
      overallWebsiteRiskScore: computed.score,
      redFlags: explainable.redFlags,
      aiConfidence,
      verificationStatus: hasOverride ? 'Overridden' : verificationStatus,
      singleSignalGuardTriggered: explainable.singleSignalGuardTriggered,
      overrideScore: hasOverride ? effectiveScore : undefined,
      overrideSeverity: hasOverride ? effectiveSeverity : undefined,
      overrideReason: hasOverride ? overrideReason.trim() : undefined,
      assessedBy: investigatorName || (hasOverride ? 'Investigator Override' : 'Explainable Risk Engine'),
      assessedAt: new Date().toISOString().slice(0, 16).replace('T', ' '),
    };
    onSaveRiskAssessment(updatedRecord, effectiveScore, effectiveSeverity);
    setFeedback(
      `Saved risk assessment for ${current.caseId} (Overall ${effectiveScore}/100 · Payment ${explainable.paymentRiskScore}/100 · ${effectiveSeverity}).`
    );
  };

  const chartData = complaints.map((c) => {
    const rec = riskAssessments.find((r) => r.caseId === c.id);
    const score = rec?.overrideScore ?? rec?.calculatedScore ?? c.riskScore;
    const sev = scoreToSeverity(score);
    return {
      caseId: c.id.replace('CT-2026-', '#'),
      score,
      color:
        sev === 'Critical'
          ? '#9B2C2C'
          : sev === 'High'
            ? '#B7791F'
            : sev === 'Medium'
              ? '#356A9A'
              : '#1F6E4A',
    };
  });

  if (complaints.length === 0) {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            Risk Assessment
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            Transparent weighted scoring model with documented analyst override controls for official prioritization.
          </p>
        </div>
        <div className="ct-card p-10 text-center space-y-2">
          <h2 className="text-base font-semibold text-[#183153]">
            No complaint records available. Upload an NCRP complaint file to begin.
          </h2>
          <p className="text-sm text-[#697586]">
            Risk scoring and red-flag explanations require at least one stored complaint record.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#183153] tracking-tight">
            Risk Assessment
          </h1>
          <p className="text-sm text-[#697586] mt-1">
            Transparent weighted scoring model with documented analyst override controls for official prioritization.
          </p>
        </div>
        <select
          value={selectedCaseId}
          onChange={(e) => handleCaseChange(e.target.value)}
          aria-label="Select case for risk assessment"
          className="ct-input w-auto min-w-[230px]"
        >
          {complaints.map((c) => (
            <option key={c.id} value={c.id}>
              {c.id} — {c.title.slice(0, 32)}
            </option>
          ))}
        </select>
      </div>

      {feedback && (
        <InlineAlert tone="success" message={feedback} onDismiss={() => setFeedback(null)} />
      )}
      {error && (
        <InlineAlert tone="error" message={error} onDismiss={() => setError(null)} />
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6 items-start">
        <form onSubmit={handleSave} className="ct-card p-6 xl:col-span-2 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[#DCE3EA]">
            <div>
              <h2 className="text-sm font-semibold text-[#183153]">
                Weighted Factor Scoring — {selectedCaseId}
              </h2>
              <p className="text-xs text-[#697586] mt-0.5">
                Adjust verified intelligence factor scores (0–100) to recompute the composite rating.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-4">
              <div className="text-right">
                <div className="text-[11px] text-[#697586]">Payment Risk Score</div>
                <div className="text-xl font-semibold font-mono text-[#8F5A0B] tabular-nums leading-none mt-0.5">
                  {explainable.paymentRiskScore}
                  <span className="text-xs text-[#697586] font-normal">/100</span>
                </div>
              </div>
              <div className="text-right">
                <div className="text-[11px] text-[#697586]">Overall Website Risk</div>
                <div className="text-2xl font-semibold font-mono text-[#183153] tabular-nums leading-none mt-0.5">
                  {effectiveScore}
                  <span className="text-xs text-[#697586] font-normal">/100</span>
                </div>
              </div>
              <SeverityIndicator level={effectiveSeverity} />
            </div>
          </div>

          {explainable.singleSignalGuardTriggered && (
            <InlineAlert
              tone="warning"
              message="Multi-signal safeguard applied: Website cannot be classified High/Critical from domain age, shared hosting, or a single matching identifier alone. Capped at Medium (49/100) pending corroboration."
            />
          )}

          <div className="space-y-4">
            {(Object.keys(RISK_WEIGHTS) as Array<keyof RiskFactorInput>).map(
              (key) => {
                const meta = RISK_WEIGHTS[key];
                const val = factors[key];
                const normPct = Math.round(explainable.normalizedWeights[key] * 100);
                return (
                  <div key={key} className="space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <label htmlFor={`rf-${key}`} className="font-medium text-[#263445]">
                        {meta.label}
                      </label>
                      <div className="flex items-center gap-3">
                        <span className="text-[11px] text-[#697586]">
                          Weight:
                          <input
                            type="number"
                            min={0}
                            max={100}
                            value={weights[key]}
                            onChange={(e) =>
                              setWeights((prev) => ({
                                ...prev,
                                [key]: Math.max(0, Number(e.target.value) || 0),
                              }))
                            }
                            aria-label={`Weight for ${meta.label}`}
                            className="w-12 ml-1 px-1 py-0.5 border border-[#DCE3EA] rounded text-center font-mono text-[#183153]"
                          />
                          <span className="ml-1 font-mono">({normPct}%)</span>
                        </span>
                        <span className="font-mono font-semibold text-[#183153] tabular-nums w-6 text-right">
                          {val}
                        </span>
                      </div>
                    </div>
                    <input
                      id={`rf-${key}`}
                      type="range"
                      min={0}
                      max={100}
                      value={val}
                      onChange={(e) =>
                        setFactors((prev) => ({
                          ...prev,
                          [key]: Number(e.target.value),
                        }))
                      }
                      className="w-full accent-[#183153] cursor-pointer"
                    />
                    <p className="text-[11px] text-[#697586]">{meta.description}</p>
                  </div>
                );
              }
            )}
          </div>

          {/* Individual Red Flags & Supporting Evidence */}
          <div className="pt-4 border-t border-[#DCE3EA] space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-[#52677F]">
                Individual Red Flags &amp; Supporting Evidence ({explainable.redFlags.length})
              </h3>
              <StatusTag status={`AI Confidence: ${aiConfidence}`} tone={aiConfidence === 'High' ? 'success' : aiConfidence === 'Medium' ? 'steel' : 'neutral'} />
            </div>
            {explainable.redFlags.length === 0 ? (
              <p className="text-xs text-[#697586]">No elevated red flags triggered for current inputs.</p>
            ) : (
              <div className="space-y-2">
                {explainable.redFlags.map((flag) => (
                  <div key={flag.id} className="bg-[#F9FAFC] border border-[#DCE3EA] rounded-md p-3 text-xs space-y-0.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-[#183153]">{flag.title}</span>
                      <SeverityIndicator level={flag.severity} />
                    </div>
                    <p className="text-[#263445]">{flag.explanation}</p>
                    <p className="font-mono text-[11px] text-[#52677F]">Evidence: {flag.evidence}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="pt-4 border-t border-[#DCE3EA] space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-[#52677F]">
                Human Verification Status
              </h3>
              <select
                value={verificationStatus}
                onChange={(e) =>
                  setVerificationStatus(
                    e.target.value as NonNullable<RiskAssessmentRecord['verificationStatus']>
                  )
                }
                aria-label="Human verification status"
                className="ct-input w-auto text-xs"
              >
                <option value="Pending Verification">Pending Verification</option>
                <option value="Verified by Investigator">Verified by Investigator</option>
                <option value="Overridden">Overridden</option>
              </select>
            </div>
          </div>

          <div className="pt-4 border-t border-[#DCE3EA] space-y-3">
            <h3 className="text-xs font-semibold text-[#52677F]">
              Analyst Override (Optional — Audited)
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label htmlFor="override-score" className="block text-xs text-[#263445] mb-1">
                  Override Score (0–100)
                </label>
                <input
                  id="override-score"
                  type="number"
                  min={0}
                  max={100}
                  value={overrideScore}
                  onChange={(e) => setOverrideScore(e.target.value)}
                  placeholder={`Auto (${computed.score})`}
                  className="ct-input tabular-nums"
                />
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="override-reason" className="block text-xs text-[#263445] mb-1">
                  Justification (required if overriding)
                </label>
                <input
                  id="override-reason"
                  type="text"
                  value={overrideReason}
                  onChange={(e) => setOverrideReason(e.target.value)}
                  placeholder="Document investigative basis for adjustment..."
                  className="ct-input"
                />
              </div>
            </div>
          </div>

          <div className="flex justify-end pt-2">
            <button type="submit" className="ct-btn-primary">
              Save Risk Assessment
            </button>
          </div>
        </form>

        {/* Cross-case comparison chart */}
        <div className="ct-card p-5 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-[#183153]">
              Risk Score Comparison
            </h2>
            <p className="text-xs text-[#697586] mt-0.5">
              Composite scores across all active cases
            </p>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={chartData}
                margin={{ top: 6, right: 8, left: -16, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#E6ECF2" vertical={false} />
                <XAxis
                  dataKey="caseId"
                  tick={{ fill: '#52677F', fontSize: 11 }}
                  axisLine={{ stroke: '#DCE3EA' }}
                  tickLine={false}
                />
                <YAxis
                  domain={[0, 100]}
                  tick={{ fill: '#52677F', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#FFFFFF',
                    borderColor: '#DCE3EA',
                    borderRadius: '6px',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="score" name="Risk Score" radius={[4, 4, 0, 0]} barSize={28}>
                  {chartData.map((entry) => (
                    <Cell key={entry.caseId} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="border-t border-[#DCE3EA] pt-3 space-y-1.5 text-xs text-[#52677F]">
            <div className="flex justify-between">
              <span>Critical</span>
              <span className="font-mono">75 – 100</span>
            </div>
            <div className="flex justify-between">
              <span>High</span>
              <span className="font-mono">50 – 74</span>
            </div>
            <div className="flex justify-between">
              <span>Medium</span>
              <span className="font-mono">25 – 49</span>
            </div>
            <div className="flex justify-between">
              <span>Low</span>
              <span className="font-mono">0 – 24</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
