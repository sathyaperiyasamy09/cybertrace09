import 'dotenv/config';
import express from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI } from '@google/genai';
import { createServer as createViteServer } from 'vite';
import {
  getDomainCacheSummary,
  getJobById,
  listJobs,
  resumeInvestigationJob,
  reviewJobStage,
  startInvestigationJob,
} from './server/jobEngine';
import {
  addBlacklistEntry,
  checkExternalThreatIntel,
  listBlacklist,
  matchBlacklist,
  removeBlacklistEntry,
} from './server/blacklistStore';
import {
  getServerEvidenceFile,
  listServerEvidence,
  saveUploadedEvidence,
  verifyServerEvidence,
} from './server/evidenceStore';
import {
  getScreenshotPath,
  performPassiveWebsiteInspection,
} from './server/passiveInspector';
import {
  addMonitoredSite,
  getMonitoringState,
  runLiveMonitoringCheck,
  startMonitoringScheduler,
  updateMonitoredSite,
} from './server/monitoringScheduler';
import {
  buildConsolidatedXlsxBuffer,
  parseNcrpUpload,
} from './server/ncrpAndExport';
import {
  clearLegacyJsonDemoFiles,
  deleteComplaint,
  getComplaintById,
  getDatabaseMeta,
  getDatabaseSummary,
  getDb,
  listDatabases,
  loadWorkspaceSnapshot,
  normalizeDatabaseId,
  normalizeDataMode,
  purgeTestData,
  replaceCollectionForMode,
  runWithDatabase,
  saveActiveInvestigator,
  seedSyntheticTestFixture,
} from './server/db';
import { seedArchiveDatabases } from './server/archiveDatabases';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const isProd = process.env.NODE_ENV === 'production';

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error(
      'GEMINI_API_KEY is not configured. Please verify it in Settings > Secrets.'
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

function mapGeminiError(err: unknown): { status: number; message: string } {
  const message =
    err instanceof Error ? err.message : 'Unexpected server error contacting AI service.';
  if (message.includes('GEMINI_API_KEY is not configured')) {
    return { status: 503, message };
  }
  if (/API_KEY_INVALID|PERMISSION_DENIED|403/.test(message)) {
    return {
      status: 403,
      message:
        'AI API key was rejected. Please verify your API key in the Settings > Secrets panel.',
    };
  }
  if (/RESOURCE_EXHAUSTED|429/.test(message)) {
    return {
      status: 429,
      message:
        'AI request quota exceeded. Please try again shortly or review your quota in Settings > Secrets.',
    };
  }
  return { status: 502, message };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '15mb' }));

  app.use('/api', (req, _res, next) => {
    const rawDb = req.query.db ?? req.body?.dbId ?? req.headers['x-cybertrace-db'];
    const dbId = normalizeDatabaseId(rawDb);
    runWithDatabase(dbId, () => next());
  });

  app.get('/api/health', (_req, res) => {
    const meta = getDatabaseMeta();
    res.json({ status: 'ok', service: 'cybertrace', database: 'sqlite', activeDb: meta.id });
  });

  app.get('/api/db/list', (_req, res) => {
    try {
      res.json({ databases: listDatabases() });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to list databases.' });
    }
  });

  // --- Persistent SQLite Database State, Sync & Test Environment Isolation ---
  app.get('/api/db/state', (req, res) => {
    try {
      const mode = normalizeDataMode(req.query.mode);
      res.json(loadWorkspaceSnapshot(mode));
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Database read failed.' });
    }
  });

  app.get('/api/db/summary', (req, res) => {
    const mode = normalizeDataMode(req.query.mode);
    res.json(getDatabaseSummary(mode));
  });

  app.put('/api/db/investigator', (req, res) => {
    try {
      const saved = saveActiveInvestigator(req.body?.profile ?? null);
      res.json({ investigator: saved });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to save investigator profile.' });
    }
  });

  app.post('/api/db/sync', (req, res) => {
    try {
      const mode = normalizeDataMode(req.body?.dataMode ?? req.query.mode);
      const entity = String(req.body?.entity || '');
      const items = req.body?.items;
      const allowed = [
        'complaints',
        'indicators',
        'domains',
        'inspections',
        'riskAssessments',
        'evidence',
        'notices',
        'auditLogs',
      ] as const;
      if (!allowed.includes(entity as (typeof allowed)[number]) || !Array.isArray(items)) {
        res.status(400).json({ error: 'Valid entity name and items array are required.' });
        return;
      }
      replaceCollectionForMode(mode, entity as (typeof allowed)[number], items);
      res.json({ ok: true, count: items.length, summary: getDatabaseSummary(mode) });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Database write failed.' });
    }
  });

  app.delete('/api/db/complaints/:id', (req, res) => {
    const mode = normalizeDataMode(req.query.mode);
    const ok = deleteComplaint(mode, String(req.params.id || ''));
    if (!ok) {
      res.status(404).json({ error: 'Complaint not found.' });
      return;
    }
    res.json({ deleted: true, summary: getDatabaseSummary(mode) });
  });

  app.post('/api/db/test/load-fixture', (_req, res) => {
    try {
      const result = seedSyntheticTestFixture();
      res.json({ ...result, snapshot: loadWorkspaceSnapshot('test') });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to load synthetic test fixture.' });
    }
  });

  app.post('/api/db/test/purge', (_req, res) => {
    try {
      const result = purgeTestData();
      res.json({ ...result, snapshot: loadWorkspaceSnapshot('test') });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to purge test records.' });
    }
  });

  // --- Internal Blacklist & Configurable External Threat Intel ---
  app.get('/api/blacklist', (req, res) => {
    const mode = normalizeDataMode(req.query.mode);
    res.json({ entries: listBlacklist(mode) });
  });

  app.post('/api/blacklist', (req, res) => {
    try {
      const mode = normalizeDataMode(req.body?.dataMode ?? req.query.mode);
      const { indicator, indicatorType, source, reason, severity, addedBy } = req.body ?? {};
      const entry = addBlacklistEntry(
        {
          indicator: String(indicator || ''),
          indicatorType: indicatorType || 'Domain',
          source: String(source || 'Investigator Entry (Internal SQLite DB)'),
          reason: String(reason || ''),
          severity: severity || 'High',
          addedBy: String(addedBy || 'Investigator'),
        },
        mode
      );
      res.status(201).json({ entry });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to add blacklist entry.' });
    }
  });

  app.delete('/api/blacklist/:id', (req, res) => {
    const mode = normalizeDataMode(req.query.mode);
    const ok = removeBlacklistEntry(String(req.params.id || ''), mode);
    if (!ok) {
      res.status(404).json({ error: 'Blacklist entry not found.' });
      return;
    }
    res.json({ deleted: true });
  });

  app.post('/api/threat-intel/check', async (req, res) => {
    try {
      const mode = normalizeDataMode(req.body?.dataMode ?? req.query.mode);
      const indicator = String(req.body?.indicator || '').trim();
      if (!indicator) {
        res.status(400).json({ error: 'Indicator is required.' });
        return;
      }
      const blacklistHit = matchBlacklist(indicator, mode);
      const external = await checkExternalThreatIntel(indicator);
      res.json({
        indicator,
        blacklistMatch: blacklistHit
          ? {
              listed: true,
              source: blacklistHit.source,
              reason: blacklistHit.reason,
              severity: blacklistHit.severity,
              lastChecked: blacklistHit.lastChecked,
            }
          : {
              listed: false,
              source: 'Internal Blacklist (SQLite)',
              reason: 'No match found in internal blacklist database.',
              lastChecked: new Date().toISOString().slice(0, 16).replace('T', ' '),
            },
        external,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Threat intel check failed.' });
    }
  });

  // --- Safe Passive Website Inspection & Real Screenshots ---
  app.post('/api/inspect-url/passive', async (req, res) => {
    try {
      const mode = normalizeDataMode(req.body?.dataMode ?? req.query.mode);
      const { url, caseId, investigationId, targetBrand, collectedBy, captureScreenshot } = req.body ?? {};
      if (!url || typeof url !== 'string') {
        res.status(400).json({ error: 'A URL is required for passive inspection.' });
        return;
      }
      const record = await performPassiveWebsiteInspection({
        url,
        caseId: String(caseId || 'UNASSIGNED'),
        investigationId: investigationId ? String(investigationId) : undefined,
        targetBrand: targetBrand ? String(targetBrand) : undefined,
        collectedBy: collectedBy ? String(collectedBy) : undefined,
        captureScreenshot: captureScreenshot !== false,
        dataMode: mode,
      });
      res.json({ record });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Passive website inspection failed.' });
    }
  });

  app.get('/api/screenshots/:fileName', (req, res) => {
    const filePath = getScreenshotPath(String(req.params.fileName || ''));
    if (!filePath) {
      res.status(404).json({ error: 'Screenshot not found.' });
      return;
    }
    res.type('image/png').sendFile(filePath);
  });

  // --- Server-Side Evidence Vault (Real SHA-256 & Verification) ---
  app.get('/api/evidence', (req, res) => {
    const mode = normalizeDataMode(req.query.mode);
    res.json({ items: listServerEvidence(mode) });
  });

  app.post('/api/evidence/upload', (req, res) => {
    try {
      const mode = normalizeDataMode(req.body?.dataMode ?? req.query.mode);
      const { caseId, investigationId, originalFileName, fileType, contentBase64, collectedBy, storageLocation, notes } =
        req.body ?? {};
      if (!originalFileName || !contentBase64) {
        res.status(400).json({ error: 'Filename and file content are required.' });
        return;
      }
      const item = saveUploadedEvidence(
        {
          caseId: String(caseId || 'UNASSIGNED'),
          investigationId: investigationId ? String(investigationId) : undefined,
          originalFileName: String(originalFileName),
          fileType: String(fileType || 'application/octet-stream'),
          contentBase64: String(contentBase64),
          collectedBy: String(collectedBy || 'Investigator'),
          storageLocation: String(storageLocation || 'SQLite Evidence Ledger + Server Vault'),
          notes: String(notes || ''),
        },
        mode
      );
      res.status(201).json({ item });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Evidence upload failed.' });
    }
  });

  app.post('/api/evidence/:id/verify', (req, res) => {
    try {
      const mode = normalizeDataMode(req.body?.dataMode ?? req.query.mode);
      const actor = String(req.body?.actor || 'Investigator');
      const result = verifyServerEvidence(String(req.params.id || ''), actor, mode);
      res.json(result);
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Evidence verification failed.' });
    }
  });

  app.get('/api/evidence/:id/download', (req, res) => {
    const mode = normalizeDataMode(req.query.mode);
    const file = getServerEvidenceFile(String(req.params.id || ''), mode);
    if (!file) {
      res.status(404).json({ error: 'Stored evidence artifact not found.' });
      return;
    }
    res.download(file.path, file.fileName);
  });

  // --- Backend Monitoring Scheduler & Snapshot History ---
  app.get('/api/monitoring', (req, res) => {
    const mode = normalizeDataMode(req.query.mode);
    res.json(getMonitoringState(mode));
  });

  app.post('/api/monitoring', (req, res) => {
    try {
      const mode = normalizeDataMode(req.body?.dataMode ?? req.query.mode);
      const item = addMonitoredSite(
        {
          caseId: String(req.body?.caseId || 'UNASSIGNED'),
          url: String(req.body?.url || ''),
          cadence: req.body?.cadence || 'Hourly',
        },
        mode
      );
      res.status(201).json({ item });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to add website to watchlist.' });
    }
  });

  app.patch('/api/monitoring/:id', (req, res) => {
    try {
      const mode = normalizeDataMode(req.body?.dataMode ?? req.query.mode);
      const item = updateMonitoredSite(String(req.params.id || ''), req.body ?? {}, mode);
      res.json({ item });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Monitored website not found.' });
    }
  });

  app.post('/api/monitoring/:id/check', async (req, res) => {
    try {
      const mode = normalizeDataMode(req.body?.dataMode ?? req.query.mode);
      const item = await runLiveMonitoringCheck(String(req.params.id || ''), mode);
      res.json({ item });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Live monitoring check failed.' });
    }
  });

  // --- NCRP XLSX/CSV/JSON Parsing & Consolidated Intelligence XLSX Export ---
  app.post('/api/ncrp/parse', async (req, res) => {
    try {
      const { fileName, contentBase64 } = req.body ?? {};
      if (!fileName || !contentBase64) {
        res.status(400).json({ error: 'Spreadsheet filename and content are required.' });
        return;
      }
      const result = await parseNcrpUpload({
        fileName: String(fileName),
        contentBase64: String(contentBase64),
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to parse NCRP file.' });
    }
  });

  app.post('/api/intelligence/export-xlsx', async (req, res) => {
    try {
      const records = Array.isArray(req.body?.records) ? req.body.records : [];
      if (records.length === 0) {
        res.status(400).json({ error: 'No consolidated intelligence records supplied for export.' });
        return;
      }
      const buffer = await buildConsolidatedXlsxBuffer(records);
      res.setHeader(
        'Content-Type',
        'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
      );
      res.setHeader(
        'Content-Disposition',
        'attachment; filename="CYBERTRACE_Consolidated_Intelligence.xlsx"'
      );
      res.send(buffer);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to export XLSX workbook.' });
    }
  });

  // Persistent Background Investigation Jobs
  app.get('/api/jobs', (req, res) => {
    const mode = normalizeDataMode(req.query.mode);
    res.json({ jobs: listJobs(mode), domainCache: getDomainCacheSummary() });
  });

  app.get('/api/domain-cache', (_req, res) => {
    res.json(getDomainCacheSummary());
  });

  app.get('/api/jobs/:jobId', (req, res) => {
    const mode = normalizeDataMode(req.query.mode);
    const job = getJobById(String(req.params.jobId || ''), mode);
    if (!job) {
      res.status(404).json({ error: 'Investigation job not found.' });
      return;
    }
    res.json({ job });
  });

  app.post('/api/jobs/start', (req, res) => {
    try {
      const mode = normalizeDataMode(req.body?.dataMode ?? req.query.mode);
      const caseId = String(req.body?.caseId || '').trim();
      const storedComplaint = getComplaintById(mode, caseId);
      if (!storedComplaint) {
        const meta = getDatabaseMeta();
        res.status(404).json({
          error: `Complaint "${caseId}" was not found in ${meta.shortLabel} (${mode} mode). Upload an NCRP complaint file or register the complaint before running an investigation.`,
        });
        return;
      }
      const result = startInvestigationJob({ ...(req.body ?? {}), dataMode: mode });
      res.status(result.deduplicated ? 200 : 202).json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to start investigation job.';
      res.status(400).json({ error: msg });
    }
  });

  app.post('/api/jobs/:jobId/resume', (req, res) => {
    try {
      const job = resumeInvestigationJob(String(req.params.jobId || ''), {
        acceptDeterministicRisk: Boolean(req.body?.acceptDeterministicRisk),
        narrative: typeof req.body?.narrative === 'string' ? req.body.narrative : undefined,
      });
      res.status(202).json({ job });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to resume investigation job.';
      res.status(404).json({ error: msg });
    }
  });

  app.post('/api/jobs/:jobId/stages/:order/review', (req, res) => {
    try {
      const order = Number(req.params.order);
      const decision = req.body?.decision === 'flag' ? 'flag' : 'approve';
      const reviewer = req.body?.reviewer;
      if (!reviewer || typeof reviewer.fullName !== 'string' || !reviewer.fullName.trim()) {
        res.status(400).json({ error: 'Valid investigator profile is required to record review decision.' });
        return;
      }
      if (!Number.isInteger(order) || order < 1 || order > 7) {
        res.status(400).json({ error: 'Stage order must be an integer between 1 and 7.' });
        return;
      }
      const job = reviewJobStage(
        String(req.params.jobId || ''),
        order,
        decision,
        reviewer,
        String(req.body?.note || '')
      );
      res.json({ job });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to record review decision.';
      res.status(400).json({ error: msg });
    }
  });

  // 1. Multi-Agent Investigation Analysis
  app.post('/api/investigate', async (req, res) => {
    try {
      const { caseId, title, category, narrative, indicators } = req.body ?? {};
      if (!narrative || typeof narrative !== 'string' || narrative.trim().length < 10) {
        res.status(400).json({ error: 'A valid complaint narrative (at least 10 characters) is required.' });
        return;
      }

      const ai = getGeminiClient();
      const prompt = [
        `You are an AI investigation assistant supporting an official state police cyber crime cell in India.`,
        `Analyze the following complaint record objectively and concisely for police investigators.`,
        `Do not fabricate external WHOIS/live network scans—clearly distinguish narrative-based findings from items requiring live verification or human review.`,
        ``,
        `Case ID: ${String(caseId || 'UNASSIGNED').slice(0, 40)}`,
        `Title: ${String(title || '').slice(0, 200)}`,
        `Category: ${String(category || '').slice(0, 100)}`,
        `Already Parsed Indicators: ${JSON.stringify(Array.isArray(indicators) ? indicators.slice(0, 25) : [])}`,
        `Complaint Narrative:\n${narrative.slice(0, 6000)}`,
      ].join('\n');

      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        input: prompt,
        system_instruction:
          'Return structured JSON strictly matching the schema. Use formal, restrained law-enforcement English. Avoid sensational language.',
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              executiveSummary: { type: 'string' },
              agentSummaries: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    order: { type: 'integer' },
                    summary: { type: 'string' },
                    findings: { type: 'array', items: { type: 'string' } },
                    requiresHumanReview: { type: 'boolean' },
                  },
                  required: ['order', 'summary', 'findings', 'requiresHumanReview'],
                },
              },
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
                      ],
                    },
                    value: { type: 'string' },
                    confidence: { type: 'string', enum: ['High', 'Medium', 'Low'] },
                  },
                  required: ['type', 'value', 'confidence'],
                },
              },
              riskFactors: {
                type: 'object',
                properties: {
                  domainAgeRisk: { type: 'integer' },
                  phishingSignalScore: { type: 'integer' },
                  financialFraudScore: { type: 'integer' },
                  infrastructureOverlapScore: { type: 'integer' },
                  multiVictimReportsScore: { type: 'integer' },
                },
                required: [
                  'domainAgeRisk',
                  'phishingSignalScore',
                  'financialFraudScore',
                  'infrastructureOverlapScore',
                  'multiVictimReportsScore',
                ],
              },
              recommendedActions: { type: 'array', items: { type: 'string' } },
            },
            required: [
              'executiveSummary',
              'agentSummaries',
              'additionalIndicators',
              'riskFactors',
              'recommendedActions',
            ],
          },
        },
      });

      const raw = interaction.output_text?.trim();
      if (!raw) {
        res.status(502).json({ error: 'AI service returned an empty analysis.' });
        return;
      }
      const parsed = JSON.parse(raw);
      res.json(parsed);
    } catch (err) {
      const mapped = mapGeminiError(err);
      res.status(mapped.status).json({ error: mapped.message });
    }
  });

  // 2. Website URL Inspection Assessment
  app.post('/api/inspect-url', async (req, res) => {
    try {
      const { url, targetBrand, lexicalFindings } = req.body ?? {};
      if (!url || typeof url !== 'string') {
        res.status(400).json({ error: 'A URL is required for inspection.' });
        return;
      }

      const ai = getGeminiClient();
      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        input: [
          `Assess the phishing / fraud risk of this submitted URL based on lexical and structural signals only (do not claim to have visited the site).`,
          `URL: ${url.slice(0, 500)}`,
          `Suspected Impersonated Brand: ${String(targetBrand || 'Unknown').slice(0, 100)}`,
          `Lexical Signals: ${JSON.stringify(Array.isArray(lexicalFindings) ? lexicalFindings.slice(0, 15) : [])}`,
        ].join('\n'),
        system_instruction:
          'Provide an objective, concise 3-4 sentence investigative assessment suitable for a police case file. Plain text only.',
        store: false,
      });

      res.json({ assessment: interaction.output_text?.trim() || 'Assessment unavailable.' });
    } catch (err) {
      const mapped = mapGeminiError(err);
      res.status(mapped.status).json({ error: mapped.message });
    }
  });

  // 3. Section 79(3)(b) Legal Notice Refinement
  app.post('/api/draft-notice', async (req, res) => {
    try {
      const {
        caseId,
        referenceNumber,
        intermediaryName,
        intermediaryType,
        intermediaryEmail,
        targetUrls,
        legalGrounds,
        complianceHours,
        issuingOfficer,
        issuingUnit,
      } = req.body ?? {};

      if (!intermediaryName || !legalGrounds) {
        res.status(400).json({ error: 'Intermediary name and legal grounds are required.' });
        return;
      }

      const ai = getGeminiClient();
      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        input: [
          `Draft a formal, court-ready notice under Section 79(3)(b) of the Information Technology Act, 2000 read with Rule 3(1)(d) of the IT (Intermediary Guidelines and Digital Media Ethics Code) Rules, 2021.`,
          `Reference No.: ${String(referenceNumber || 'DRAFT').slice(0, 80)}`,
          `Case ID: ${String(caseId || '').slice(0, 50)}`,
          `Intermediary: ${String(intermediaryName).slice(0, 150)} (${String(intermediaryType || 'Intermediary').slice(0, 80)})`,
          `Email: ${String(intermediaryEmail || '').slice(0, 120)}`,
          `Target URLs: ${Array.isArray(targetUrls) ? targetUrls.slice(0, 20).join(', ') : ''}`,
          `Grounds: ${String(legalGrounds).slice(0, 2000)}`,
          `Compliance Deadline: ${Number(complianceHours) || 36} hours`,
          `Issuing Officer: ${String(issuingOfficer || 'Investigating Officer').slice(0, 120)}`,
          `Unit: ${String(issuingUnit || 'State Cyber Crime Investigation Cell').slice(0, 150)}`,
        ].join('\n'),
        system_instruction:
          'Write formal Indian statutory notice prose without markdown fences, emojis, or conversational preamble. Include a note that authorized signatures must be verified prior to dispatch.',
        store: false,
      });

      res.json({ body: interaction.output_text?.trim() || '' });
    } catch (err) {
      const mapped = mapGeminiError(err);
      res.status(mapped.status).json({ error: mapped.message });
    }
  });

  // 4. Investigation Report Executive Brief
  app.post('/api/generate-report', async (req, res) => {
    try {
      const { complaint, indicators, riskAssessment, evidenceCount, noticesCount } = req.body ?? {};
      if (!complaint || !complaint.id) {
        res.status(400).json({ error: 'Case details are required to generate a report brief.' });
        return;
      }

      const ai = getGeminiClient();
      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        input: [
          `Draft a concise, formal Executive Summary (2-3 paragraphs, plain text, no markdown bullets or headers) for an official police cyber investigation dossier.`,
          `Case ID: ${String(complaint.id).slice(0, 40)}`,
          `Title: ${String(complaint.title).slice(0, 200)}`,
          `Category: ${String(complaint.category).slice(0, 80)}`,
          `Reported Loss (INR): ${Number(complaint.amountInr) || 0}`,
          `Status: ${String(complaint.status).slice(0, 50)}`,
          `Severity / Score: ${String(riskAssessment?.overrideSeverity || complaint.severity)} (${Number(riskAssessment?.overrideScore ?? complaint.riskScore)}/100)`,
          `Extracted Indicators Count: ${Array.isArray(indicators) ? indicators.length : 0}`,
          `Sealed Evidence Items: ${Number(evidenceCount) || 0}`,
          `Section 79 Notices: ${Number(noticesCount) || 0}`,
          `Narrative: ${String(complaint.narrative || '').slice(0, 3000)}`,
        ].join('\n'),
        system_instruction:
          'Use authoritative, neutral law-enforcement report prose suitable for senior police officials and judicial review. Plain text paragraphs only.',
        store: false,
      });

      res.json({ brief: interaction.output_text?.trim() || '' });
    } catch (err) {
      const mapped = mapGeminiError(err);
      res.status(mapped.status).json({ error: mapped.message });
    }
  });

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      const indexHtml = path.join(distPath, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  getDb();
  clearLegacyJsonDemoFiles();
  seedArchiveDatabases();
  startMonitoringScheduler();
  app.listen(PORT, '0.0.0.0', () => {
    const dbs = listDatabases()
      .map((d) => `${d.fileName} (${d.counts.complaints})`)
      .join(', ');
    console.log(`CYBERTRACE server running on http://localhost:${PORT} (SQLite DBs: ${dbs})`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start CYBERTRACE server:', err);
  process.exit(1);
});
