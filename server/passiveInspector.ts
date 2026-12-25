import { execFile } from 'child_process';
import crypto from 'crypto';
import dns from 'dns/promises';
import fs from 'fs';
import net from 'net';
import path from 'path';
import tls from 'tls';
import type { WebsiteInspectionRecord } from '../src/types/cybertrace';
import { inspectUrlLexical } from '../src/utils/cybertrace';
import { isSafePublicHostname } from '../src/utils/jobHelpers';
import {
  analyzePaymentIntelligence,
  classifyWebsiteFraud,
  detectLookalikeDomain,
} from '../src/utils/intelligence';
import { saveUploadedEvidence } from './evidenceStore';
import { upsertInspection, type DataMode } from './db';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const SCREENSHOT_DIR = path.join(DATA_DIR, 'screenshots');
const CHROME_BINARY = '/ms-playwright/chrome-headless-shell-linux64/chrome-headless-shell';

function ensureScreenshotDir() {
  if (!fs.existsSync(SCREENSHOT_DIR)) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
}

export function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const octets = ip.split('.').map(Number);
    const [a, b] = octets;
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    );
  }
  if (net.isIPv6(ip)) {
    const norm = ip.toLowerCase();
    return (
      norm === '::1' ||
      norm === '::' ||
      norm.startsWith('fc') ||
      norm.startsWith('fd') ||
      norm.startsWith('fe80') ||
      norm.startsWith('::ffff:127.') ||
      norm.startsWith('::ffff:10.') ||
      norm.startsWith('::ffff:192.168.') ||
      norm.startsWith('::ffff:169.254.')
    );
  }
  return true;
}

export async function validateSafeRemoteUrl(rawUrl: string): Promise<{
  ok: true;
  parsed: URL;
  resolvedIps: string[];
} | { ok: false; reason: string }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, reason: 'Invalid URL syntax.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: 'Only http:// and https:// URLs are permitted for passive inspection.' };
  }
  const hostname = parsed.hostname.toLowerCase();
  if (!isSafePublicHostname(hostname)) {
    return { ok: false, reason: `Blocked non-public or internal hostname "${hostname}".` };
  }
  try {
    const records = await dns.lookup(hostname, { all: true, verbatim: true });
    if (records.length === 0) {
      return { ok: false, reason: `DNS lookup returned no addresses for ${hostname}.` };
    }
    const unsafe = records.find((r) => isPrivateOrReservedIp(r.address));
    if (unsafe) {
      return { ok: false, reason: `Blocked private/reserved resolved IP address (${unsafe.address}).` };
    }
    return { ok: true, parsed, resolvedIps: records.map((r) => r.address) };
  } catch (err) {
    return {
      ok: false,
      reason: `DNS resolution failed for ${hostname}: ${err instanceof Error ? err.message : 'lookup error'}`,
    };
  }
}

export async function inspectTlsCertificate(hostname: string, port = 443): Promise<{
  valid: boolean;
  issuer: string;
  fingerprint: string;
  validTo?: string;
}> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port, servername: hostname, timeout: 4500, rejectUnauthorized: false },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const issuer =
            typeof cert?.issuer?.O === 'string'
              ? cert.issuer.O
              : typeof cert?.issuer?.CN === 'string'
                ? cert.issuer.CN
                : 'Unknown Issuer';
          resolve({
            valid: Boolean(socket.authorized),
            issuer,
            fingerprint: cert?.fingerprint256 || cert?.fingerprint || '',
            validTo: cert?.valid_to,
          });
        } catch {
          resolve({ valid: false, issuer: 'Unavailable', fingerprint: '' });
        } finally {
          socket.end();
        }
      }
    );
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ valid: false, issuer: 'TLS Timeout', fingerprint: '' });
    });
    socket.on('error', (err) => {
      resolve({ valid: false, issuer: `TLS Error: ${err.message.slice(0, 60)}`, fingerprint: '' });
    });
  });
}

function stripHtmlToVisibleText(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/\s+/g, ' ')
    .trim();
}

function detectHtmlForms(html: string): {
  loginForm: boolean;
  registrationForm: boolean;
  paymentForm: boolean;
  fields: string[];
} {
  const fields = new Set<string>();
  const inputRegex = /<(?:input|select|textarea)\b[^>]*>/gi;
  let hasPassword = false;
  let hasCardOrPayment = false;
  let hasEmailOrUser = false;
  let hasConfirmOrRegister = false;

  for (const m of html.matchAll(inputRegex)) {
    const tag = m[0];
    const typeMatch = tag.match(/\btype=["']?([a-zA-Z0-9_-]+)/i);
    const nameMatch = tag.match(/\bname=["']?([a-zA-Z0-9._-]+)/i);
    const idMatch = tag.match(/\bid=["']?([a-zA-Z0-9._-]+)/i);
    const placeholderMatch = tag.match(/\bplaceholder=["']([^"']+)/i);

    const t = (typeMatch?.[1] || '').toLowerCase();
    const label = (nameMatch?.[1] || idMatch?.[1] || placeholderMatch?.[1] || t).slice(0, 40);
    if (label && t !== 'hidden' && t !== 'submit' && t !== 'button') fields.add(label);

    if (t === 'password' || /pass|pwd|otp|mpin|pin/i.test(label)) hasPassword = true;
    if (/email|user|login|mobile|phone|account|pan|aadhaar|cust/i.test(label)) hasEmailOrUser = true;
    if (/card|cvv|expiry|upi|ifsc|bank|amount|pay|billing/i.test(label)) hasCardOrPayment = true;
    if (/confirm|register|signup|dob|fullname/i.test(label)) hasConfirmOrRegister = true;
  }

  return {
    loginForm: hasPassword && hasEmailOrUser,
    registrationForm: hasConfirmOrRegister && (hasEmailOrUser || hasPassword),
    paymentForm: hasCardOrPayment,
    fields: Array.from(fields).slice(0, 18),
  };
}

function captureRealScreenshot(url: string, fileName: string): Promise<{ ok: true; filePath: string; buffer: Buffer } | { ok: false; reason: string }> {
  return new Promise((resolve) => {
    if (!fs.existsSync(CHROME_BINARY)) {
      resolve({ ok: false, reason: 'Headless Chromium binary not available in runtime environment.' });
      return;
    }
    ensureScreenshotDir();
    const safeName = path.basename(fileName).replace(/[^a-zA-Z0-9._-]/g, '_');
    const filePath = path.resolve(SCREENSHOT_DIR, safeName);
    if (!filePath.startsWith(SCREENSHOT_DIR + path.sep)) {
      resolve({ ok: false, reason: 'Refused invalid screenshot path.' });
      return;
    }

    const args = [
      '--headless',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--window-size=1280,800',
      '--hide-scrollbars',
      '--virtual-time-budget=6000',
      `--screenshot=${filePath}`,
      url,
    ];

    execFile(CHROME_BINARY, args, { timeout: 14000 }, (err) => {
      if (err) {
        resolve({ ok: false, reason: `Screenshot capture failed: ${err.message.slice(0, 120)}` });
        return;
      }
      if (!fs.existsSync(filePath)) {
        resolve({ ok: false, reason: 'Headless browser completed without writing a screenshot file.' });
        return;
      }
      const buffer = fs.readFileSync(filePath);
      if (buffer.length < 256) {
        resolve({ ok: false, reason: 'Captured screenshot file was empty or invalid.' });
        return;
      }
      resolve({ ok: true, filePath, buffer });
    });
  });
}

export function getScreenshotPath(fileName: string): string | null {
  ensureScreenshotDir();
  const base = path.basename(fileName);
  if (!/^[a-zA-Z0-9._-]+\.png$/i.test(base)) return null;
  const resolved = path.resolve(SCREENSHOT_DIR, base);
  if (!resolved.startsWith(SCREENSHOT_DIR + path.sep)) return null;
  return fs.existsSync(resolved) ? resolved : null;
}

export async function performPassiveWebsiteInspection(params: {
  url: string;
  caseId: string;
  investigationId?: string;
  targetBrand?: string;
  collectedBy?: string;
  captureScreenshot?: boolean;
  dataMode?: DataMode;
}): Promise<WebsiteInspectionRecord> {
  const mode: DataMode = params.dataMode === 'test' ? 'test' : 'production';
  const lexical = inspectUrlLexical(params.url);
  const ts = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const id = `INS-${Date.now().toString().slice(-6)}`;

  if (!lexical.valid) {
    return {
      id,
      caseId: params.caseId || 'UNASSIGNED',
      url: params.url,
      domain: '',
      originalUrl: params.url,
      finalUrl: params.url,
      inspectedAt: ts,
      httpStatus: 0,
      tlsValid: false,
      redirectChain: [params.url],
      redirectHistory: [{ url: params.url, status: 0 }],
      targetBrand: params.targetBrand || 'Unspecified',
      titleTag: 'Inspection Failed — Invalid URL',
      suspiciousKeywords: [],
      formFieldsDetected: [],
      securityHeaders: { hsts: false, csp: false, xFrameOptions: false, referrerPolicy: false },
      verdict: 'Needs Review',
      score: 0,
      notes: lexical.findings.join(' '),
      inspectionMode: 'Failed Live Fetch',
      inspectionFailed: true,
      failureReason: lexical.findings.join(' '),
    };
  }

  const lookalike = detectLookalikeDomain(lexical.domain);
  const redirectHistory: Array<{ url: string; status: number; location?: string }> = [];
  const redirectChain: string[] = [];
  let currentUrl = lexical.normalizedUrl;
  let finalResponse: Response | null = null;
  let failureReason: string | undefined;
  let html = '';

  // Manual redirect hop-by-hop fetch (max 5 hops, SSRF validated on every hop!)
  for (let hop = 0; hop < 5; hop++) {
    const check = await validateSafeRemoteUrl(currentUrl);
    if (!check.ok) {
      failureReason = check.reason;
      redirectHistory.push({ url: currentUrl, status: 0 });
      redirectChain.push(currentUrl);
      break;
    }
    redirectChain.push(check.parsed.toString());
    try {
      const resp = await fetch(check.parsed.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(7000),
        headers: {
          'User-Agent': 'CYBERTRACE-PassiveInspector/2.0 (Safe Read-Only Assessment)',
          Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
        },
      });
      const location = resp.headers.get('location') || undefined;
      redirectHistory.push({ url: check.parsed.toString(), status: resp.status, location });

      if (resp.status >= 300 && resp.status < 400 && location) {
        currentUrl = new URL(location, check.parsed).toString();
        continue;
      }
      finalResponse = resp;
      const contentType = resp.headers.get('content-type') || '';
      if (/text\/html|application\/xhtml|text\/plain/i.test(contentType)) {
        const rawText = await resp.text();
        html = rawText.slice(0, 200_000);
      }
      break;
    } catch (err) {
      failureReason = err instanceof Error ? err.message : 'Network request failed during passive inspection.';
      redirectHistory.push({ url: check.parsed.toString(), status: 0 });
      break;
    }
  }

  const finalUrl = redirectChain[redirectChain.length - 1] || lexical.normalizedUrl;
  let tlsInfo = { valid: false, issuer: 'N/A (HTTP)', fingerprint: '' };
  try {
    const finalParsed = new URL(finalUrl);
    if (finalParsed.protocol === 'https:' && isSafePublicHostname(finalParsed.hostname)) {
      tlsInfo = await inspectTlsCertificate(finalParsed.hostname);
    }
  } catch {
    // ignore
  }

  const headers = finalResponse?.headers;
  const securityHeaders = {
    hsts: Boolean(headers?.get('strict-transport-security')),
    csp: Boolean(headers?.get('content-security-policy')),
    xFrameOptions: Boolean(headers?.get('x-frame-options')),
    referrerPolicy: Boolean(headers?.get('referrer-policy')),
  };

  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const titleTag = titleMatch?.[1]?.replace(/\s+/g, ' ').trim().slice(0, 160) ||
    (failureReason ? 'Live Fetch Unavailable' : 'Untitled Page');
  const visibleText = stripHtmlToVisibleText(html);
  const visibleExcerpt = visibleText.slice(0, 1200);
  const formInfo = detectHtmlForms(html);
  const contentSha256 = visibleText
    ? crypto.createHash('sha256').update(visibleText).digest('hex')
    : undefined;

  const paymentIntel = analyzePaymentIntelligence(visibleText, { html, url: finalUrl });
  const fraudClass = classifyWebsiteFraud({
    url: finalUrl,
    title: titleTag,
    text: visibleExcerpt,
    keywords: lexical.suspiciousKeywords,
    formFields: formInfo.fields,
    paymentIntel,
    lookalike,
  });

  // Real screenshot capture (only if fetch succeeded and safe URL)
  let screenshotUrl: string | undefined;
  let screenshotSha256: string | undefined;
  let screenshotFileName: string | undefined;
  let screenshotEvidenceId: string | undefined;
  let screenshotNote = '';

  const captchaOrAuthBlocked = /captcha|cloudflare|verify you are human|access denied|403 forbidden/i.test(
    `${titleTag} ${visibleExcerpt.slice(0, 400)}`
  );

  if (params.captureScreenshot !== false && finalResponse && !failureReason && !captchaOrAuthBlocked) {
    const safeCheck = await validateSafeRemoteUrl(finalUrl);
    if (safeCheck.ok) {
      const fileName = `${id}_${lexical.domain.replace(/[^a-z0-9]/gi, '_')}.png`;
      const shot = await captureRealScreenshot(finalUrl, fileName);
      if (shot.ok) {
        screenshotFileName = fileName;
        screenshotUrl = `/api/screenshots/${encodeURIComponent(fileName)}`;
        screenshotSha256 = crypto.createHash('sha256').update(shot.buffer).digest('hex');
        try {
          const ev = saveUploadedEvidence(
            {
              caseId: params.caseId || 'UNASSIGNED',
              investigationId: params.investigationId,
              originalFileName: fileName,
              fileType: 'image/png',
              contentBase64: shot.buffer.toString('base64'),
              collectedBy: params.collectedBy || 'CYBERTRACE Passive Inspector',
              storageLocation: 'SQLite Evidence Ledger + Server Vault',
              sourceUrl: finalUrl,
              actionType: 'Auto-Captured Screenshot',
              notes: `Auto-captured passive screenshot of ${finalUrl} (HTTP ${finalResponse.status}).`,
            },
            mode
          );
          screenshotEvidenceId = ev.id;
          screenshotNote = ` Screenshot captured & archived as ${ev.id}.`;
        } catch {
          screenshotNote = ' Screenshot captured and hashed (vault archival skipped).';
        }
      } else {
        screenshotNote = ` Screenshot unavailable: ${shot.reason}`;
      }
    }
  } else if (captchaOrAuthBlocked) {
    screenshotNote = ' Screenshot skipped: site presented access restriction / CAPTCHA challenge (never bypassed).';
  }

  let score = lexical.score;
  if (lookalike) score += 18;
  if (formInfo.loginForm && lexical.suspiciousKeywords.length > 0) score += 20;
  if (formInfo.paymentForm && paymentIntel.paymentRiskScore >= 20) score += 15;
  if (finalResponse && !securityHeaders.hsts && !securityHeaders.csp) score += 8;
  if (finalUrl.startsWith('https:') && !tlsInfo.valid && finalResponse) score += 15;
  score = Math.min(100, Math.round(score));

  const verdict: WebsiteInspectionRecord['verdict'] =
    score >= 70
      ? 'Confirmed Phishing'
      : score >= 45
        ? 'Suspicious'
        : score >= 25
          ? 'Needs Review'
          : 'Benign';

  const notes = failureReason
    ? `Passive live inspection failed: ${failureReason}. Lexical signals retained (${lexical.findings.join(' ')})`
    : `Passive live fetch returned HTTP ${finalResponse?.status ?? 0} (${redirectChain.length} hop(s)).${
        captchaOrAuthBlocked ? ' Site appears protected by anti-bot/CAPTCHA gate.' : ''
      }${screenshotNote} ${lexical.findings.join(' ')}`;

  const record: WebsiteInspectionRecord = {
    id,
    caseId: params.caseId || 'UNASSIGNED',
    url: finalUrl,
    originalUrl: lexical.normalizedUrl,
    finalUrl,
    domain: lexical.domain,
    inspectedAt: ts,
    httpStatus: finalResponse?.status ?? 0,
    tlsValid: tlsInfo.valid,
    tlsIssuer: tlsInfo.issuer,
    tlsFingerprint: tlsInfo.fingerprint || undefined,
    redirectChain,
    redirectHistory,
    targetBrand: lookalike?.matchedBrand || params.targetBrand || 'Unspecified',
    titleTag,
    visibleContentExcerpt: visibleExcerpt || undefined,
    suspiciousKeywords: lexical.suspiciousKeywords,
    formFieldsDetected: formInfo.fields,
    detectedForms: formInfo,
    securityHeaders,
    paymentIntelligence: paymentIntel,
    fraudClassification: fraudClass,
    screenshotUrl,
    screenshotSha256,
    screenshotFileName,
    screenshotEvidenceId,
    contentSha256,
    verdict,
    score,
    notes,
    inspectionMode: failureReason ? 'Failed Live Fetch' : 'Live Passive',
    inspectionFailed: Boolean(failureReason),
    failureReason,
  };
  upsertInspection(mode, record);
  return record;
}
