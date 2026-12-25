import dns from 'dns';
import { GoogleGenAI } from '@google/genai';
import type {
  DomainCacheSummary,
  IndicatorType,
  InvestigationJob,
  InvestigationJobStage,
  InvestigatorProfile,
  OrchestratorDecision,
  OrchestratorTrace,
  RiskFactorInput,
} from '../src/types/cybertrace';
import {
  calculateRiskAssessment,
  extractIndicators,
  generateSection79NoticeText,
  inspectUrlLexical,
} from '../src/utils/cybertrace';
import {
  analyzePaymentIntelligence,
  calculateExplainableRisk,
  detectLookalikeDomain,
} from '../src/utils/intelligence';
import {
  INVESTIGATION_STAGES,
  computeJobProgress,
  determineRequiredStages,
  isSafePublicHostname,
  shouldDeduplicateJob,
  validateInvestigatorProfile,
} from '../src/utils/jobHelpers';
import { matchBlacklist } from './blacklistStore';
import {
  getDomainCacheStats,
  incrementDomainCacheHits,
  listAllDomainCache,
  listJobRows,
  upsertDomainCacheEntry,
  upsertJobRow,
  type DataMode,
} from './db';

const DOMAIN_CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const DNS_TIMEOUT_MS = 2500;
const GEMINI_TIMEOUT_MS = 18000;

interface CachedDomainEntry {
  domain: string;
  resolvedIps: string[];
  historicalIps?: Array<{ ip: string; seenAt: string }>;
  mxRecords: string[];
  nsRecords: string[];
  dnsStatus: 'Resolved' | 'Unresolved' | 'Timeout';
  note: string;
  cachedAt: string;
}

interface DomainCacheStore {
  cacheHits: number;
  entries: Record<string, CachedDomainEntry>;
}

export interface StartJobPayload {
  caseId: string;
  caseTitle: string;
  caseCategory: string;
  amountInr: number;
  narrative: string;
  investigator: InvestigatorProfile;
  existingIndicators?: Array<{ caseId: string; type: IndicatorType; value: string }>;
  existingDomains?: Array<{ domain: string; ipAddress: string; registrar: string; caseIds: string[] }>;
  requestedStages?: number[];
  dataMode?: DataMode;
}

interface JobRuntimeContext {
  narrative: string;
  existingIndicators: Array<{ caseId: string; type: IndicatorType; value: string }>;
  existingDomains: Array<{ domain: string; ipAddress: string; registrar: string; caseIds: string[] }>;
}

let runtimeContexts = new Map<string, JobRuntimeContext>();
let activeJobIds = new Set<string>();
let jobModes = new Map<string, DataMode>();
let initialized = false;

function loadStores() {
  if (initialized) return;
  initialized = true;
  for (const mode of ['production', 'test'] as DataMode[]) {
    const rows = listJobRows(mode);
    for (const job of rows) {
      jobModes.set(job.jobId, mode);
      if (job.status === 'Running' || job.status === 'Queued') {
        for (const s of job.stages) {
          if (s.status === 'Processing') {
            s.status = 'Failed';
            s.error = 'Server restarted before this stage finished. Resume to continue from last completed stage.';
            s.summary = 'Interrupted by server restart.';
          }
        }
        const progress = computeJobProgress(job.stages);
        job.status = 'Failed';
        job.completedStages = progress.completedStages;
        job.totalRequiredStages = progress.totalRequiredStages;
        job.progressPercent = progress.progressPercent;
        job.currentTaskDescription = 'Interrupted by server restart — resume to continue.';
        job.updatedAt = new Date().toISOString();
        upsertJobRow(mode, job);
      }
    }
  }
}

function getAllJobsInMode(mode: DataMode): InvestigationJob[] {
  return listJobRows(mode);
}

function findJobAndMode(jobId: string, preferredMode?: DataMode): { job: InvestigationJob; mode: DataMode } | null {
  const candidates: DataMode[] = preferredMode
    ? [preferredMode, preferredMode === 'production' ? 'test' : 'production']
    : ['production', 'test'];
  for (const m of candidates) {
    const hit = listJobRows(m).find((j) => j.jobId === jobId);
    if (hit) return { job: hit, mode: m };
  }
  return null;
}

function persistJob(job: InvestigationJob) {
  const mode = jobModes.get(job.jobId) || 'production';
  upsertJobRow(mode, job);
}

function updateJobProgressFields(job: InvestigationJob, description?: string) {
  const progress = computeJobProgress(job.stages);
  job.completedStages = progress.completedStages;
  job.totalRequiredStages = progress.totalRequiredStages;
  job.progressPercent = progress.progressPercent;
  job.status = progress.status;
  if (description) {
    job.currentTaskDescription = description;
  }
  job.updatedAt = new Date().toISOString();
  if (progress.status === 'Completed' && !job.completedAt) {
    job.completedAt = job.updatedAt;
    job.currentStageOrder = null;
  }
  persistJob(job);
}

function getStage(job: InvestigationJob, order: number): InvestigationJobStage {
  const stage = job.stages.find((s) => s.order === order);
  if (!stage) throw new Error(`Missing stage ${order} on job ${job.jobId}`);
  return stage;
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`${label} timed out after ${ms}ms`));
    }, ms);
    promise
      .then((val) => {
        clearTimeout(timer);
        resolve(val);
      })
      .catch((err) => {
        clearTimeout(timer);
        reject(err);
      });
  });
}

async function resolveDomainWithCache(domain: string): Promise<InvestigationJob['domainResults'][number]> {
  const key = domain.trim().toLowerCase();
  if (!isSafePublicHostname(key)) {
    return {
      domain: key,
      fromCache: false,
      resolvedIps: [],
      mxRecords: [],
      nsRecords: [],
      dnsStatus: 'Skipped',
      note: 'Skipped DNS lookup (non-public or invalid hostname).',
    };
  }

  const allCache = listAllDomainCache() as Record<string, CachedDomainEntry>;
  const cached = allCache[key];
  if (cached && Date.now() - Date.parse(cached.cachedAt) < DOMAIN_CACHE_TTL_MS) {
    incrementDomainCacheHits();
    return {
      domain: key,
      fromCache: true,
      resolvedIps: cached.resolvedIps,
      mxRecords: cached.mxRecords,
      nsRecords: cached.nsRecords,
      dnsStatus: 'Cached',
      note: `${cached.note} (served from persistent SQLite cache)`,
    };
  }

  const resolver = new dns.promises.Resolver();
  try {
    const [aRes, mxRes, nsRes] = await Promise.allSettled([
      withTimeout(resolver.resolve4(key), DNS_TIMEOUT_MS, 'DNS A lookup'),
      withTimeout(resolver.resolveMx(key), DNS_TIMEOUT_MS, 'DNS MX lookup'),
      withTimeout(resolver.resolveNs(key), DNS_TIMEOUT_MS, 'DNS NS lookup'),
    ]);

    const resolvedIps = aRes.status === 'fulfilled' ? aRes.value : [];
    const mxRecords =
      mxRes.status === 'fulfilled' ? mxRes.value.map((r) => r.exchange) : [];
    const nsRecords = nsRes.status === 'fulfilled' ? nsRes.value : [];

    const anyTimedOut = [aRes, mxRes, nsRes].some(
      (r) => r.status === 'rejected' && String(r.reason).includes('timed out')
    );

    const dnsStatus: CachedDomainEntry['dnsStatus'] =
      resolvedIps.length > 0 || nsRecords.length > 0
        ? 'Resolved'
        : anyTimedOut
          ? 'Timeout'
          : 'Unresolved';

    const note =
      dnsStatus === 'Resolved'
        ? `Live DNS resolved ${resolvedIps.length} IPv4 and ${nsRecords.length} NS record(s).`
        : dnsStatus === 'Timeout'
          ? 'External DNS resolution timed out; no fabricated record created.'
          : 'Domain did not resolve via DNS (inactive, sinkholed, or offline sandbox).';

    const prevEntry = allCache[key];
    const nowIso = new Date().toISOString();
    const historicalIps: Array<{ ip: string; seenAt: string }> = [
      ...(prevEntry?.historicalIps || []),
    ];
    if (prevEntry?.resolvedIps?.length) {
      for (const oldIp of prevEntry.resolvedIps) {
        if (!resolvedIps.includes(oldIp) && !historicalIps.some((h) => h.ip === oldIp)) {
          historicalIps.push({ ip: oldIp, seenAt: prevEntry.cachedAt });
        }
      }
    }

    const entry: CachedDomainEntry = {
      domain: key,
      resolvedIps,
      historicalIps: historicalIps.slice(0, 10),
      mxRecords,
      nsRecords,
      dnsStatus,
      note,
      cachedAt: nowIso,
    };
    upsertDomainCacheEntry(key, nowIso, entry);

    return {
      domain: key,
      fromCache: false,
      resolvedIps,
      mxRecords,
      nsRecords,
      dnsStatus,
      note,
    };
  } catch {
    return {
      domain: key,
      fromCache: false,
      resolvedIps: [],
      mxRecords: [],
      nsRecords: [],
      dnsStatus: 'Unresolved',
      note: 'DNS resolver unavailable; verify externally before notice dispatch.',
    };
  }
}

async function runBatchedGeminiSynthesis(
  job: InvestigationJob,
  narrative: string
): Promise<{
  executiveSummary: string;
  additionalIndicators: Array<{
    type: IndicatorType;
    value: string;
    confidence: 'High' | 'Medium' | 'Low';
  }>;
  riskAdjustmentNote?: string;
}> {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error(
      'GEMINI_API_KEY is not configured in Settings > Secrets. Deterministic stages 1–5 are preserved; configure the key and resume, or accept the deterministic risk score.'
    );
  }

  const ai = new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });

  const prompt = [
    `You are supporting an Indian state police cyber crime investigator.`,
    `Produce a single concise executive synthesis using ONLY the provided case facts and stage outputs. Never fabricate WHOIS, hosting, or IP records.`,
    `Case ID: ${job.caseId}`,
    `Title: ${job.caseTitle}`,
    `Category: ${job.caseCategory}`,
    `Investigator: ${job.investigator.fullName}, ${job.investigator.designation}, ${job.investigator.station} (${job.investigator.district})`,
    `Reported Loss (INR): ${job.amountInr}`,
    `Extracted Indicators: ${JSON.stringify(job.extractedIndicators.slice(0, 20))}`,
    `Domain Checks: ${JSON.stringify(job.domainResults.slice(0, 10))}`,
    `Lexical Inspections: ${JSON.stringify(job.inspectionResults.slice(0, 10))}`,
    `Cross-Case Connections: ${JSON.stringify(job.connectionResults.slice(0, 10))}`,
    `Deterministic Risk Score: ${job.riskResult?.calculatedScore ?? 0}/100 (${job.riskResult?.calculatedSeverity ?? 'Low'})`,
    `Complaint Narrative:\n${narrative.slice(0, 4500)}`,
  ].join('\n');

  let lastErr: unknown;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const interaction = await withTimeout(
        ai.interactions.create({
          model: 'gemini-helium',
          input: prompt,
          system_instruction:
            'Return strict JSON matching the schema. Use formal, restrained law-enforcement English. Do not fabricate external data.',
          store: false,
          response_format: {
            type: 'text',
            mime_type: 'application/json',
            schema: {
              type: 'object',
              properties: {
                executiveSummary: { type: 'string' },
                additionalIndicators: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: {
                      type: {
                        type: 'string',
                        enum: [
                          'URL',
                          'Domain',
                          'IPv4',
                          'Email',
                          'Phone',
                          'UPI ID',
                          'Bank Account',
                          'Crypto Wallet',
                          'Social Media',
                          'Payment Link',
                          'QR Reference',
                        ],
                      },
                      value: { type: 'string' },
                      confidence: { type: 'string', enum: ['High', 'Medium', 'Low'] },
                    },
                    required: ['type', 'value', 'confidence'],
                  },
                },
                riskAdjustmentNote: { type: 'string' },
              },
              required: ['executiveSummary', 'additionalIndicators'],
            },
          },
        }),
        GEMINI_TIMEOUT_MS,
        'Gemini investigation synthesis'
      );

      const raw = interaction.output_text?.trim();
      if (!raw) throw new Error('Gemini returned an empty response.');
      return JSON.parse(raw);
    } catch (err) {
      lastErr = err;
      if (attempt === 0) {
        const msg = err instanceof Error ? err.message : '';
        // Do not retry non-transient auth errors
        if (/API_KEY_INVALID|PERMISSION_DENIED|403/.test(msg)) break;
        await new Promise((r) => setTimeout(r, 800));
      }
    }
  }

  const message =
    lastErr instanceof Error ? lastErr.message : 'Unable to reach Gemini API.';
  if (/API_KEY_INVALID|PERMISSION_DENIED|403/.test(message)) {
    throw new Error(
      'AI API key was rejected. Check Settings > Secrets and resume from Stage 6.'
    );
  }
  if (/RESOURCE_EXHAUSTED|429/.test(message)) {
    throw new Error(
      'AI request quota exceeded. Retry Stage 6 shortly or review quota in Settings > Secrets.'
    );
  }
  throw new Error(message);
}

async function executeStage(
  job: InvestigationJob,
  order: number,
  fn: () => Promise<void>
): Promise<boolean> {
  const stage = getStage(job, order);
  if (!stage.required || stage.status === 'Completed' || stage.status === 'Requires human review') {
    return true;
  }

  const startMs = Date.now();
  stage.status = 'Processing';
  stage.error = undefined;
  stage.startedAt = new Date(startMs).toISOString();
  job.currentStageOrder = order;
  updateJobProgressFields(job, `Running Stage ${order}: ${stage.name}...`);

  try {
    await fn();
    stage.durationMs = Date.now() - startMs;
    if (stage.status === 'Processing') {
      stage.status = 'Completed';
      stage.completedAt = new Date().toISOString();
    }
    const finalStatus = stage.status as InvestigationJobStage['status'];
    const postProgress = computeJobProgress(job.stages);
    const nextDesc =
      finalStatus === 'Requires human review'
        ? `Stage ${order} (${stage.name}) paused — requires investigator review.`
        : postProgress.status === 'Completed'
          ? 'All required investigation stages completed.'
          : finalStatus === 'Skipped'
            ? `Stage ${order} (${stage.name}) skipped (not required for this case).`
            : `Stage ${order} (${stage.name}) completed.`;
    updateJobProgressFields(job, nextDesc);
    return true;
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unexpected stage error.';
    stage.status = 'Failed';
    stage.error = message;
    stage.durationMs = Date.now() - startMs;
    job.errors.push({
      stageOrder: order,
      stageName: stage.name,
      message,
      timestamp: new Date().toISOString(),
    });
    updateJobProgressFields(job, `Stage ${order} (${stage.name}) failed: ${message}`);
    return false;
  }
}

function recordDecision(
  trace: OrchestratorTrace,
  phase: OrchestratorDecision['phase'],
  detail: string,
  tool?: string,
  outcome?: string
) {
  trace.decisions.push({
    timestamp: new Date().toISOString().slice(11, 19),
    phase,
    tool,
    detail,
    outcome,
  });
}

async function runOptionalGeminiPlan(
  job: InvestigationJob,
  narrative: string,
  availableTools: string[]
): Promise<{
  aiStatus: OrchestratorTrace['aiStatus'];
  plannerMode: OrchestratorTrace['plannerMode'];
  aiError?: string;
  missingInformation?: string[];
  nextActions?: string[];
  objective?: string;
}> {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return {
      aiStatus: 'Not Configured',
      plannerMode: 'Deterministic Fallback',
      aiError: 'GEMINI_API_KEY not configured on server; using deterministic orchestrator planner.',
    };
  }
  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
    const interaction = await withTimeout(
      ai.interactions.create({
        model: 'gemini-helium',
        input: [
          `Plan cyber investigation tasks for Indian police case ${job.caseId}.`,
          `Category: ${job.caseCategory}. Amount INR: ${job.amountInr}.`,
          `Extracted Indicators: ${JSON.stringify(job.extractedIndicators.slice(0, 16))}`,
          `Candidate Tools: ${availableTools.join(', ')}`,
          `Narrative: ${narrative.slice(0, 1800)}`,
        ].join('\n'),
        system_instruction:
          'Return concise JSON listing missing information, objective, and next investigative actions. Never fabricate facts.',
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              objective: { type: 'string' },
              missingInformation: { type: 'array', items: { type: 'string' } },
              nextActions: { type: 'array', items: { type: 'string' } },
            },
            required: ['objective', 'missingInformation', 'nextActions'],
          },
        },
      }),
      12000,
      'Gemini orchestrator plan'
    );
    const raw = interaction.output_text?.trim();
    if (!raw) throw new Error('Empty planner response.');
    const parsed = JSON.parse(raw);
    return {
      aiStatus: 'Configured',
      plannerMode: 'Gemini Orchestrator',
      objective: typeof parsed.objective === 'string' ? parsed.objective : undefined,
      missingInformation: Array.isArray(parsed.missingInformation)
        ? parsed.missingInformation.slice(0, 6).map(String)
        : undefined,
      nextActions: Array.isArray(parsed.nextActions)
        ? parsed.nextActions.slice(0, 6).map(String)
        : undefined,
    };
  } catch (err) {
    return {
      aiStatus: 'Error',
      plannerMode: 'Deterministic Fallback',
      aiError: err instanceof Error ? err.message : 'Orchestrator AI plan failed.',
    };
  }
}

async function runJobPipeline(jobId: string) {
  if (activeJobIds.has(jobId)) return;
  const found = findJobAndMode(jobId);
  if (!found) return;
  const { job, mode } = found;
  jobModes.set(jobId, mode);

  activeJobIds.add(jobId);
  const ctx = runtimeContexts.get(jobId) || {
    narrative: '',
    existingIndicators: [],
    existingDomains: [],
  };

  if (!job.orchestratorTrace) {
    job.orchestratorTrace = {
      objective: `Investigate ${job.caseId} (${job.caseCategory}) using plan → act → observe → evaluate → continue.`,
      plannerMode: 'Deterministic Fallback',
      aiStatus:
        process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
          ? 'Configured'
          : 'Not Configured',
      selectedTools: [],
      skippedTools: [],
      missingInformation: [],
      observations: [],
      evaluationSummary: 'Orchestration in progress.',
      nextActions: [],
      retriesAttempted: [],
      decisions: [],
      lookalikeFindings: [],
      blacklistFindings: [],
    };
  }
  const trace = job.orchestratorTrace;

  try {
    // Stage 1: Complaint Ingestion (fast local validation)
    const ok1 = await executeStage(job, 1, async () => {
      const stage = getStage(job, 1);
      if (!job.caseId || !job.caseTitle) {
        throw new Error('Incomplete complaint metadata.');
      }
      stage.summary = `Validated case ${job.caseId} assigned to ${job.investigator.fullName} (${job.investigator.designation}, ${job.investigator.station}).`;
      stage.findings = [
        `Reference Number: ${job.investigator.referenceNumber}`,
        `Offence Category: ${job.caseCategory} · Reported Loss: INR ${job.amountInr.toLocaleString('en-IN')}`,
      ];
      recordDecision(
        trace,
        'Plan',
        `Ingested ${job.caseId}; preparing deterministic extraction and tool selection.`,
        'Complaint Validator',
        'Valid'
      );
    });
    if (!ok1) return;

    // Stage 2: Indicator Extraction (fast local regex — zero AI call)
    const ok2 = await executeStage(job, 2, async () => {
      const stage = getStage(job, 2);
      const raw = extractIndicators(`${job.caseTitle}\n${ctx.narrative}`);
      job.extractedIndicators = raw.map((item) => ({
        ...item,
        source: 'Deterministic Parser' as const,
      }));
      stage.summary =
        raw.length > 0
          ? `Extracted ${raw.length} indicator(s) locally (incl. social/payment/QR parsers).`
          : 'No structured IOCs matched in complaint narrative.';
      stage.findings =
        raw.length > 0
          ? raw.slice(0, 8).map((i) => `${i.type}: ${i.value}`)
          : ['Consider adding URLs, phone numbers, social handles, or UPI IDs manually if obfuscated.'];
      recordDecision(
        trace,
        'Act',
        `Ran deterministic IOC extraction parser across narrative and title.`,
        'IOC Regex Parser',
        `${raw.length} indicator(s) found`
      );
    });
    if (!ok2) return;

    // PLAN PHASE: Select tools, identify skips & missing info based on real IOCs
    const hasDomainsOrUrls = job.extractedIndicators.some(
      (i) => i.type === 'Domain' || i.type === 'URL'
    );
    const hasPaymentSignals =
      job.amountInr > 0 ||
      job.extractedIndicators.some(
        (i) =>
          i.type === 'UPI ID' ||
          i.type === 'Bank Account' ||
          i.type === 'Crypto Wallet' ||
          i.type === 'Payment Link' ||
          i.type === 'QR Reference'
      );

    trace.selectedTools = ['IOC Regex Parser', 'Internal Blacklist Check', 'Cross-Case Correlator', 'Explainable Risk Engine'];
    trace.skippedTools = [];
    if (hasDomainsOrUrls) {
      trace.selectedTools.push('DNS Cache Lookup', 'Lookalike Domain Detector', 'Passive Lexical Inspector');
    } else {
      trace.skippedTools.push({
        tool: 'DNS Cache Lookup / Lookalike Detector',
        reason: 'No domains or URLs present in complaint indicators.',
      });
      recordDecision(
        trace,
        'Skip',
        'Skipped domain lookup and lookalike detection — no domain/URL indicators found.',
        'DNS Cache Lookup',
        'Skipped'
      );
    }
    if (hasPaymentSignals) {
      trace.selectedTools.push('Payment Intelligence Analyzer');
    } else {
      trace.skippedTools.push({
        tool: 'Payment Intelligence Analyzer',
        reason: 'No monetary loss or payment handle detected.',
      });
    }

    const missingInfo: string[] = [];
    if (!job.extractedIndicators.some((i) => i.type === 'URL' || i.type === 'Domain')) {
      missingInfo.push('Suspect website URL or domain for live passive inspection');
    }
    if (!job.extractedIndicators.some((i) => i.type === 'UPI ID' || i.type === 'Bank Account')) {
      missingInfo.push('Beneficiary UPI ID, bank account, or UTR/transaction reference');
    }
    if (!job.extractedIndicators.some((i) => i.type === 'Phone' || i.type === 'Social Media')) {
      missingInfo.push('Suspect phone number or social media profile handle');
    }
    trace.missingInformation = missingInfo;

    const aiPlan = await runOptionalGeminiPlan(job, ctx.narrative, trace.selectedTools);
    trace.aiStatus = aiPlan.aiStatus;
    trace.plannerMode = aiPlan.plannerMode;
    trace.aiError = aiPlan.aiError;
    if (aiPlan.objective) trace.objective = aiPlan.objective;
    if (aiPlan.missingInformation?.length) {
      trace.missingInformation = Array.from(new Set([...missingInfo, ...aiPlan.missingInformation]));
    }
    if (aiPlan.nextActions?.length) {
      trace.nextActions = aiPlan.nextActions;
    }
    recordDecision(
      trace,
      'Plan',
      `Selected ${trace.selectedTools.length} tool(s), skipped ${trace.skippedTools.length} (${trace.plannerMode}).`,
      'Central Orchestrator',
      `AI Status: ${trace.aiStatus}`
    );
    persistJob(job);

    // ACT PHASE: Run Payment Intel, Lookalike, and Blacklist checks deterministically
    const paymentSummary = analyzePaymentIntelligence(`${job.caseTitle}\n${ctx.narrative}`, {
      amountInr: job.amountInr,
    });
    trace.paymentSummary = paymentSummary;
    recordDecision(
      trace,
      'Act',
      `Payment intelligence identified ${paymentSummary.paymentMethods.length} method(s), ${paymentSummary.upiIds.length} UPI handle(s).`,
      'Payment Intelligence Analyzer',
      `Payment Risk ${paymentSummary.paymentRiskScore}/100`
    );

    const lookalikeHits: OrchestratorTrace['lookalikeFindings'] = [];
    const blacklistHits: OrchestratorTrace['blacklistFindings'] = [];
    const seenBl = new Set<string>();
    for (const ind of job.extractedIndicators) {
      if (ind.type === 'Domain') {
        const lk = detectLookalikeDomain(ind.value);
        if (lk) {
          lookalikeHits.push({
            domain: lk.domain,
            matchedBrand: lk.matchedBrand,
            reason: lk.reason,
            similarity: lk.similarity,
          });
        }
      }
      if (['Domain', 'URL', 'IPv4', 'UPI ID', 'Phone'].includes(ind.type)) {
        const hit = matchBlacklist(ind.value, jobModes.get(job.jobId) || 'production');
        if (hit && !seenBl.has(hit.indicator)) {
          seenBl.add(hit.indicator);
          blacklistHits.push({
            indicator: hit.indicator,
            source: hit.source,
            reason: hit.reason,
            severity: hit.severity,
          });
        }
      }
    }
    trace.lookalikeFindings = lookalikeHits;
    trace.blacklistFindings = blacklistHits;

    // Stages 3, 4, 5 run in PARALLEL because they are independent!
    const parallelTasks: Array<Promise<boolean>> = [];

    if (getStage(job, 3).required && getStage(job, 3).status !== 'Completed') {
      parallelTasks.push(
        executeStage(job, 3, async () => {
          const stage = getStage(job, 3);
          const uniqueDomains = Array.from(
            new Set(
              job.extractedIndicators
                .filter((i) => i.type === 'Domain')
                .map((i) => i.value.toLowerCase())
            )
          ).slice(0, 8);

          if (uniqueDomains.length === 0) {
            job.domainResults = [];
            stage.summary = 'No domains present in extracted indicators to resolve.';
            stage.findings = ['Domain lookup skipped automatically (0 domains found).'];
            return;
          }

          const results = await Promise.all(
            uniqueDomains.map((d) => resolveDomainWithCache(d))
          );
          // Also check resolved IPs against internal blacklist
          for (const r of results) {
            for (const ip of r.resolvedIps) {
              const ipHit = matchBlacklist(ip, jobModes.get(job.jobId) || 'production');
              if (ipHit && !seenBl.has(ipHit.indicator)) {
                seenBl.add(ipHit.indicator);
                trace.blacklistFindings.push({
                  indicator: ipHit.indicator,
                  source: ipHit.source,
                  reason: ipHit.reason,
                  severity: ipHit.severity,
                });
              }
            }
          }
          job.domainResults = results;
          const cacheHits = results.filter((r) => r.fromCache).length;
          stage.cacheHits = cacheHits;
          stage.summary = `Checked ${results.length} domain(s) (${cacheHits} cached), ${lookalikeHits.length} lookalike hit(s), ${blacklistHits.length} blacklist hit(s).`;
          stage.findings = [
            ...results.map(
              (r) =>
                `${r.domain} — ${r.dnsStatus}${
                  r.resolvedIps.length > 0 ? ` (${r.resolvedIps.join(', ')})` : ''
                }`
            ),
            ...lookalikeHits.map(
              (l) => `Lookalike: ${l.domain} → ${l.matchedBrand} (${l.similarity}% match)`
            ),
            ...trace.blacklistFindings.map(
              (b) => `BLACKLIST MATCH: ${b.indicator} (${b.source})`
            ),
          ];
          recordDecision(
            trace,
            'Observe',
            `DNS checks completed on ${results.length} domain(s); ${trace.blacklistFindings.length} blacklist match(es), ${lookalikeHits.length} lookalike alert(s).`,
            'DNS Cache Lookup',
            `${cacheHits} cache hit(s)`
          );
        })
      );
    }

    if (getStage(job, 4).required && getStage(job, 4).status !== 'Completed') {
      parallelTasks.push(
        executeStage(job, 4, async () => {
          const stage = getStage(job, 4);
          const targets = Array.from(
            new Set(
              job.extractedIndicators
                .filter((i) => i.type === 'URL' || i.type === 'Domain')
                .map((i) => i.value)
            )
          ).slice(0, 6);

          if (targets.length === 0) {
            job.inspectionResults = [];
            stage.summary = 'No URLs or domains available for passive lexical inspection.';
            stage.findings = ['0 targets inspected.'];
            return;
          }

          const inspected = targets.map((t) => {
            const res = inspectUrlLexical(t);
            return {
              url: res.normalizedUrl,
              domain: res.domain,
              usesHttps: res.usesHttps,
              score: res.score,
              verdict: res.verdict,
              suspiciousKeywords: res.suspiciousKeywords,
              findings: res.findings,
            };
          });
          job.inspectionResults = inspected;
          const highRisk = inspected.filter((i) => i.score >= 40).length;
          stage.summary = `Completed passive lexical inspection on ${inspected.length} target(s); ${highRisk} flagged as Suspicious or Confirmed Phishing.`;
          stage.findings = inspected.map(
            (i) => `${i.domain}: ${i.verdict} (${i.score}/100)`
          );
          recordDecision(
            trace,
            'Observe',
            `Inspected ${inspected.length} URL/domain target(s) lexically.`,
            'Passive Lexical Inspector',
            `${highRisk} elevated target(s)`
          );
        })
      );
    }

    if (getStage(job, 5).required && getStage(job, 5).status !== 'Completed') {
      parallelTasks.push(
        executeStage(job, 5, async () => {
          const stage = getStage(job, 5);
          const overlaps: InvestigationJob['connectionResults'] = [];
          const seen = new Set<string>();

          const resolvedIps = new Set(
            job.domainResults.flatMap((d) => d.resolvedIps)
          );
          for (const ind of job.extractedIndicators) {
            if (ind.type === 'IPv4') resolvedIps.add(ind.value);
          }

          // Check existing indicator overlaps across other cases
          for (const ind of job.extractedIndicators) {
            const matches = ctx.existingIndicators
              .filter(
                (ex) =>
                  ex.caseId !== job.caseId &&
                  ex.type === ind.type &&
                  ex.value.toLowerCase() === ind.value.toLowerCase()
              )
              .map((ex) => ex.caseId);
            const uniqueMatches = Array.from(new Set(matches));
            const key = `${ind.type}:${ind.value.toLowerCase()}`;
            if (uniqueMatches.length > 0 && !seen.has(key)) {
              seen.add(key);
              overlaps.push({
                type: `Shared ${ind.type}`,
                value: ind.value,
                linkedCases: uniqueMatches,
                strength: 'Strong',
              });
            }
          }

          // Check existing domain IP overlaps
          for (const ip of resolvedIps) {
            const matchedCases = Array.from(
              new Set(
                ctx.existingDomains
                  .filter((d) => d.ipAddress === ip && !d.caseIds.includes(job.caseId))
                  .flatMap((d) => d.caseIds)
              )
            );
            const key = `IPv4:${ip}`;
            if (matchedCases.length > 0 && !seen.has(key)) {
              seen.add(key);
              overlaps.push({
                type: 'Shared Hosting IP',
                value: ip,
                linkedCases: matchedCases,
                strength: 'Moderate',
              });
            }
          }

          job.connectionResults = overlaps;
          stage.summary =
            overlaps.length > 0
              ? `Detected ${overlaps.length} cross-case infrastructure or handle overlap(s).`
              : 'No direct overlaps detected against existing case records.';
          stage.findings =
            overlaps.length > 0
              ? overlaps.map(
                  (o) => `${o.type}: ${o.value} → linked to ${o.linkedCases.join(', ')}`
                )
              : ['Evaluated extracted IOCs against active docket with zero matches.'];
          recordDecision(
            trace,
            'Observe',
            `Correlated case IOCs against active docket (${overlaps.length} match(es)).`,
            'Cross-Case Correlator',
            overlaps.length > 0 ? `${overlaps.length} linked overlap(s)` : 'No direct overlap'
          );
        })
      );
    }

    if (parallelTasks.length > 0) {
      await Promise.allSettled(parallelTasks);
    }

    // Check if any parallel stage failed; preserve all succeeded results and stop cleanly
    if (job.stages.some((s) => s.required && s.status === 'Failed')) {
      trace.evaluationSummary = 'Paused due to failed stage; completed findings are preserved for resume.';
      persistJob(job);
      return;
    }

    // OBSERVE & EVALUATE: Synthesize observations before Stage 6
    trace.observations = [
      `Indicators extracted: ${job.extractedIndicators.length}`,
      `Lookalike alerts: ${trace.lookalikeFindings.length}`,
      `Blacklist matches: ${trace.blacklistFindings.length}`,
      `Payment risk score: ${paymentSummary.paymentRiskScore}/100 (${paymentSummary.paymentRiskLevel})`,
      `Cross-case overlaps: ${job.connectionResults.length}`,
    ];

    // Stage 6: Risk Assessment (multi-signal explainable risk + optional batched Gemini synthesis)
    const ok6 = await executeStage(job, 6, async () => {
      const stage = getStage(job, 6);
      const maxInspection = job.inspectionResults.reduce(
        (max, r) => Math.max(max, r.score),
        0
      );
      const hasDomains = job.extractedIndicators.some(
        (i) => i.type === 'Domain' || i.type === 'URL'
      );
      const hasPaymentIoc = job.extractedIndicators.some(
        (i) =>
          i.type === 'UPI ID' ||
          i.type === 'Bank Account' ||
          i.type === 'Crypto Wallet' ||
          i.type === 'Payment Link'
      );

      const factors: RiskFactorInput = {
        domainAgeRisk: hasDomains ? 68 : 15,
        phishingSignalScore: maxInspection > 0 ? maxInspection : hasDomains ? 45 : 20,
        financialFraudScore: Math.max(
          paymentSummary.paymentRiskScore,
          job.amountInr >= 100000
            ? 85
            : job.amountInr >= 25000
              ? 60
              : hasPaymentIoc
                ? 50
                : 15
        ),
        infrastructureOverlapScore:
          job.connectionResults.length >= 2
            ? 84
            : job.connectionResults.length === 1
              ? 62
              : 18,
        multiVictimReportsScore: Math.min(90, 20 + job.connectionResults.length * 25),
      };

      const explainable = calculateExplainableRisk({
        factors,
        paymentRiskScore: paymentSummary.paymentRiskScore,
        blacklistListed: trace.blacklistFindings.length > 0,
        blacklistReason: trace.blacklistFindings[0]?.reason,
        lookalike: trace.lookalikeFindings[0]
          ? {
              domain: trace.lookalikeFindings[0].domain,
              matchedBrand: trace.lookalikeFindings[0].matchedBrand,
              canonicalDomain: '',
              variationType: 'Brand Keyword Spoof',
              similarity: trace.lookalikeFindings[0].similarity,
              reason: trace.lookalikeFindings[0].reason,
            }
          : null,
        sharedSignalsCount: job.connectionResults.length,
        hasContentPhishingSignals: maxInspection >= 50,
      });

      const det = calculateRiskAssessment(factors);
      const effectiveScore = explainable.singleSignalGuardTriggered
        ? explainable.overallScore
        : Math.max(explainable.overallScore, det.score);
      const effectiveSeverity = explainable.severity;

      job.riskResult = {
        factors,
        calculatedScore: effectiveScore,
        calculatedSeverity: effectiveSeverity,
      };
      trace.evaluationSummary = explainable.singleSignalGuardTriggered
        ? `Multi-signal safeguard capped score at ${effectiveScore}/100 (${effectiveSeverity}) until corroborated.`
        : `Evaluated ${explainable.redFlags.length} red flag(s); overall risk ${effectiveScore}/100 (${effectiveSeverity}), payment risk ${paymentSummary.paymentRiskScore}/100.`;
      recordDecision(
        trace,
        'Evaluate',
        trace.evaluationSummary,
        'Explainable Risk Engine',
        `${effectiveScore}/100 (${effectiveSeverity})`
      );
      persistJob(job);

      // If investigator explicitly accepted deterministic score during resume, do not re-call Gemini
      const existingAccepted = stage.reviewNote?.includes('Accepted deterministic');
      if (existingAccepted) {
        job.riskResult.acceptedDeterministic = true;
        stage.summary = `Deterministic explainable risk score confirmed at ${effectiveScore}/100 (${effectiveSeverity}).`;
        stage.findings = [
          `Payment Risk Score: ${paymentSummary.paymentRiskScore}/100`,
          ...explainable.redFlags.map((f) => `${f.title}: ${f.evidence}`),
        ];
        recordDecision(
          trace,
          'Continue',
          'Proceeding with accepted deterministic risk score.',
          'Human Override',
          'Proceed'
        );
        return;
      }

      try {
        const aiResult = await runBatchedGeminiSynthesis(job, ctx.narrative);
        job.riskResult.aiSummary = aiResult.executiveSummary;
        trace.aiStatus = 'Configured';

        const existingKeys = new Set(
          job.extractedIndicators.map((i) => `${i.type}:${i.value.toLowerCase()}`)
        );
        let addedAi = 0;
        for (const aiInd of aiResult.additionalIndicators || []) {
          const k = `${aiInd.type}:${aiInd.value.toLowerCase()}`;
          if (!existingKeys.has(k)) {
            existingKeys.add(k);
            job.extractedIndicators.push({ ...aiInd, source: 'AI Extraction' });
            addedAi += 1;
          }
        }

        stage.summary = `Weighted risk score ${effectiveScore}/100 (${effectiveSeverity}) enriched via batched AI synthesis.`;
        stage.findings = [
          aiResult.executiveSummary,
          `Payment Risk Score: ${paymentSummary.paymentRiskScore}/100`,
          ...(addedAi > 0 ? [`AI added ${addedAi} contextual indicator(s).`] : []),
          ...(aiResult.riskAdjustmentNote ? [aiResult.riskAdjustmentNote] : []),
        ];
        recordDecision(
          trace,
          'Continue',
          `AI synthesis enriched risk assessment (${addedAi} new indicator(s)).`,
          'Gemini Synthesis',
          'Completed'
        );
      } catch (aiErr) {
        const errMsg = aiErr instanceof Error ? aiErr.message : 'AI synthesis failed.';
        job.riskResult.aiError = errMsg;
        trace.aiStatus = errMsg.includes('not configured') ? 'Not Configured' : 'Error';
        trace.aiError = errMsg;
        stage.findings = [
          `Deterministic explainable score saved: ${effectiveScore}/100 (${effectiveSeverity}) · Payment Risk: ${paymentSummary.paymentRiskScore}/100.`,
          `External AI enrichment unavailable: ${errMsg}`,
        ];
        recordDecision(
          trace,
          'Retry',
          `AI synthesis unavailable; deterministic score preserved for officer review or resume.`,
          'Gemini Synthesis',
          trace.aiStatus
        );
        // Honest state: do NOT mark unfinished AI synthesis stage as Completed!
        throw new Error(errMsg);
      }
    });
    if (!ok6) return;

    // Stage 7: Notice Drafting (conditional & always stops at Requires human review!)
    await executeStage(job, 7, async () => {
      const stage = getStage(job, 7);
      const targets = Array.from(
        new Set(
          job.extractedIndicators
            .filter((i) => i.type === 'URL' || i.type === 'Domain')
            .map((i) => i.value)
        )
      );

      if (targets.length === 0) {
        stage.required = false;
        stage.status = 'Skipped';
        stage.summary = 'No target URLs or domains require a Section 79(3)(b) intermediary notice.';
        stage.findings = ['Stage automatically skipped based on case indicators.'];
        recordDecision(trace, 'Skip', 'No target URLs/domains for Section 79 notice.', 'Notice Drafting', 'Skipped');
        return;
      }

      const refSuffix = job.jobId.split('-').pop() || job.jobId.slice(-3);
      const refNo = `CT/S79/${new Date().getFullYear()}/${refSuffix}`;
      const grounds = `Unlawful ${job.caseCategory.toLowerCase()} activity reported in ${job.caseId} (risk rating ${
        job.riskResult?.calculatedScore ?? 0
      }/100, ${job.riskResult?.calculatedSeverity ?? 'High'}).`;
      const body = generateSection79NoticeText({
        referenceNumber: refNo,
        caseId: job.caseId,
        dateStr: new Date().toISOString().slice(0, 10),
        intermediaryName: 'Concerned Domain Registrar / Hosting Intermediary',
        intermediaryType: 'Domain Registrar',
        intermediaryEmail: 'nodal@intermediary.example',
        targetUrls: targets,
        legalGrounds: grounds,
        complianceHours: 36,
        issuingOfficer: `${job.investigator.fullName}, ${job.investigator.designation}`,
        issuingUnit: `${job.investigator.station}, ${job.investigator.district}`,
      });

      job.noticeDraft = {
        referenceNumber: refNo,
        intermediaryName: 'Concerned Domain Registrar / Hosting Intermediary',
        targetUrls: targets,
        complianceHours: 36,
        body,
      };
      stage.status = 'Requires human review';
      stage.summary = `Draft Section 79(3)(b) notice ${refNo} prepared for ${targets.length} target resource(s). Requires investigator verification before dispatch.`;
      stage.findings = [
        `Verify intermediary nodal email before authorizing dispatch.`,
        `Reference No.: ${refNo} · Attribution: ${job.investigator.fullName}`,
      ];
      if (trace.nextActions.length === 0) {
        trace.nextActions = [
          'Run live passive website inspection with screenshot capture for key URLs.',
          'Verify intermediary nodal email and approve/flag draft Section 79(3)(b) notice.',
          'Request bank/UPI KYC freeze if beneficiary payment IDs are confirmed.',
        ];
      }
      recordDecision(
        trace,
        'Human Review',
        `Prepared draft notice ${refNo} and paused for mandatory investigator verification.`,
        'Notice Drafting',
        'Requires human review'
      );
    });
  } finally {
    activeJobIds.delete(jobId);
  }
}

export function listJobs(mode: DataMode = 'production'): InvestigationJob[] {
  loadStores();
  return [...getAllJobsInMode(mode)].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function getJobById(jobId: string, mode?: DataMode): InvestigationJob | undefined {
  loadStores();
  return findJobAndMode(jobId, mode)?.job;
}

export function getDomainCacheSummary(): DomainCacheSummary {
  loadStores();
  return getDomainCacheStats();
}

export function startInvestigationJob(payload: StartJobPayload): {
  job: InvestigationJob;
  deduplicated: boolean;
} {
  loadStores();
  const mode: DataMode = payload.dataMode === 'test' ? 'test' : 'production';
  const currentJobs = getAllJobsInMode(mode);
  const profileErr = validateInvestigatorProfile(payload.investigator);
  if (profileErr) {
    throw new Error(profileErr);
  }
  if (!payload.caseId || !payload.narrative || payload.narrative.trim().length < 10) {
    throw new Error('Valid case ID and narrative (minimum 10 characters) are required.');
  }

  // Deduplication guard: prevent duplicate concurrent jobs for same case
  if (shouldDeduplicateJob(currentJobs, payload.caseId)) {
    const existing = currentJobs.find(
      (j) =>
        j.caseId === payload.caseId &&
        (j.status === 'Queued' || j.status === 'Running')
    )!;
    return { job: existing, deduplicated: true };
  }

  const quickIocs = extractIndicators(`${payload.caseTitle}\n${payload.narrative}`);
  const hasUrlsOrDomains = quickIocs.some(
    (i) => i.type === 'URL' || i.type === 'Domain'
  );
  const requiredOrders = determineRequiredStages({
    hasUrlsOrDomains,
    amountInr: Number(payload.amountInr) || 0,
    requestedOrders: payload.requestedStages,
  });

  const now = new Date().toISOString();
  const seq = String(currentJobs.length + 1).padStart(3, '0');
  const jobId = `JOB-${payload.caseId.replace(/^CT-/, '')}-${seq}`;

  const stages: InvestigationJobStage[] = INVESTIGATION_STAGES.map((def) => {
    const required = requiredOrders.includes(def.order);
    return {
      order: def.order,
      name: def.name,
      role: def.role,
      required,
      status: required ? 'Pending' : 'Skipped',
      summary: required
        ? 'Queued for execution.'
        : 'Not required for this case profile.',
      findings: [],
    };
  });

  const job: InvestigationJob = {
    jobId,
    caseId: payload.caseId,
    caseTitle: payload.caseTitle.slice(0, 200),
    caseCategory: payload.caseCategory.slice(0, 100),
    amountInr: Math.max(0, Number(payload.amountInr) || 0),
    investigator: { ...payload.investigator },
    status: 'Queued',
    currentStageOrder: requiredOrders[0] ?? null,
    currentTaskDescription: 'Queued background investigation job...',
    completedStages: 0,
    totalRequiredStages: requiredOrders.length,
    progressPercent: 0,
    createdAt: now,
    startedAt: now,
    updatedAt: now,
    stages,
    extractedIndicators: [],
    domainResults: [],
    inspectionResults: [],
    connectionResults: [],
    errors: [],
  };

  jobModes.set(jobId, mode);
  runtimeContexts.set(jobId, {
    narrative: payload.narrative.slice(0, 8000),
    existingIndicators: Array.isArray(payload.existingIndicators)
      ? payload.existingIndicators.slice(0, 200)
      : [],
    existingDomains: Array.isArray(payload.existingDomains)
      ? payload.existingDomains.slice(0, 100)
      : [],
  });
  upsertJobRow(mode, job);

  // Execute asynchronously independent of request/response lifecycle
  setImmediate(() => {
    runJobPipeline(jobId).catch((err) => {
      console.error(`Background job ${jobId} error:`, err);
    });
  });

  return { job, deduplicated: false };
}

export function resumeInvestigationJob(
  jobId: string,
  options?: { acceptDeterministicRisk?: boolean; narrative?: string }
): InvestigationJob {
  loadStores();
  const found = findJobAndMode(jobId);
  if (!found) {
    throw new Error(`Investigation job ${jobId} not found.`);
  }
  const { job, mode } = found;
  jobModes.set(jobId, mode);
  if (activeJobIds.has(jobId)) {
    return job;
  }

  if (options?.narrative) {
    const existing = runtimeContexts.get(jobId) || {
      narrative: '',
      existingIndicators: [],
      existingDomains: [],
    };
    runtimeContexts.set(jobId, {
      ...existing,
      narrative: options.narrative.slice(0, 8000),
    });
  }

  for (const stage of job.stages) {
    if (stage.required && stage.status === 'Failed') {
      stage.status = 'Pending';
      stage.error = undefined;
      if (stage.order === 6 && options?.acceptDeterministicRisk && job.riskResult) {
        stage.reviewNote = 'Accepted deterministic risk score (AI enrichment bypassed)';
        stage.reviewedBy = job.investigator.fullName;
        stage.reviewedAt = new Date().toISOString();
      }
    }
  }
  updateJobProgressFields(job, 'Resuming from last incomplete stage...');

  setImmediate(() => {
    runJobPipeline(jobId).catch((err) => {
      console.error(`Resume job ${jobId} error:`, err);
    });
  });

  return job;
}

export function reviewJobStage(
  jobId: string,
  order: number,
  decision: 'approve' | 'flag',
  reviewer: InvestigatorProfile,
  note: string
): InvestigationJob {
  loadStores();
  const found = findJobAndMode(jobId);
  if (!found) throw new Error(`Investigation job ${jobId} not found.`);
  const { job, mode } = found;
  jobModes.set(jobId, mode);
  const stage = getStage(job, order);

  stage.reviewedBy = `${reviewer.fullName} (${reviewer.designation})`;
  stage.reviewedAt = new Date().toISOString();
  stage.reviewNote =
    note.trim() ||
    (decision === 'approve'
      ? 'Verified and approved by investigator.'
      : 'Flagged for further review.');

  if (decision === 'approve') {
    stage.status = 'Completed';
    stage.completedAt = stage.reviewedAt;
  } else {
    stage.status = 'Requires human review';
  }

  updateJobProgressFields(
    job,
    decision === 'approve'
      ? `Stage ${order} (${stage.name}) approved by ${reviewer.fullName}.`
      : `Stage ${order} (${stage.name}) flagged for review.`
  );
  return job;
}
