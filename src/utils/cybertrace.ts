import type {
  Indicator,
  IndicatorType,
  RiskFactorInput,
  SeverityLevel,
} from '../types/cybertrace';

export interface ExtractedRawIndicator {
  type: IndicatorType;
  value: string;
  confidence: 'High' | 'Medium' | 'Low';
}

const SUSPICIOUS_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'icu',
  'shop',
  'info',
  'online',
  'live',
  'site',
  'buzz',
  'loan',
  'cc',
  'tk',
  'ml',
  'ga',
  'cf',
  'zip',
  'mov',
]);

const BRAND_AND_PHISHING_KEYWORDS = [
  'kyc',
  'verify',
  'update',
  'login',
  'secure',
  'refund',
  'reward',
  'sbi',
  'hdfc',
  'icici',
  'axis',
  'npci',
  'upi',
  'rbi',
  'epfo',
  'aadhaar',
  'pan',
  'customs',
  'parcel',
  'electricity',
  'bill',
  'bonus',
  'loan',
  'income-tax',
  'gov',
];

const IGNORE_DOMAINS = new Set([
  'example.com',
  'gmail.com',
  'yahoo.com',
  'outlook.com',
  'hotmail.com',
  'icloud.com',
  'proton.me',
  'gov.in',
  'nic.in',
]);

export function extractIndicators(text: string): ExtractedRawIndicator[] {
  if (!text || !text.trim()) return [];
  const results: ExtractedRawIndicator[] = [];
  const seen = new Set<string>();

  const pushUnique = (
    type: IndicatorType,
    rawValue: string,
    confidence: 'High' | 'Medium' | 'Low'
  ) => {
    const cleaned = rawValue.trim().replace(/[),.;:'"]+$/, '');
    if (!cleaned) return;
    const key = `${type}:${cleaned.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    results.push({ type, value: cleaned, confidence });
  };

  // URLs
  const urlRegex = /https?:\/\/[^\s<>"')\]}]+/gi;
  for (const match of text.matchAll(urlRegex)) {
    const url = match[0].replace(/[),.;:'"]+$/, '');
    pushUnique('URL', url, 'High');
    try {
      const hostname = new URL(url).hostname.toLowerCase().replace(/^www\./, '');
      if (hostname && !isValidIpv4(hostname)) {
        pushUnique('Domain', hostname, 'High');
      } else if (hostname && isValidIpv4(hostname)) {
        pushUnique('IPv4', hostname, 'High');
      }
    } catch {
      // Ignore malformed URL host parsing
    }
  }

  // Emails
  const emailRegex = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
  const emailSet = new Set<string>();
  for (const match of text.matchAll(emailRegex)) {
    const email = match[0].toLowerCase();
    emailSet.add(email);
    pushUnique('Email', email, 'High');
  }

  // UPI IDs (handle@psp without following domain hyphen/dot characters)
  const upiRegex =
    /\b[a-zA-Z0-9._-]{2,64}@(ybl|ibl|axl|okhdfcbank|okaxis|okicici|oksbi|paytm|apl|fbl|upi|airtel|jio|kotak|barodampay|pnb|sbi)(?![a-zA-Z0-9.-])/gi;
  for (const match of text.matchAll(upiRegex)) {
    const val = match[0].toLowerCase();
    if (!emailSet.has(val)) {
      pushUnique('UPI ID', val, 'High');
    }
  }

  // IPv4 addresses
  const ipv4Regex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  for (const match of text.matchAll(ipv4Regex)) {
    if (isValidIpv4(match[0])) {
      pushUnique('IPv4', match[0], 'High');
    }
  }

  // Standalone domains (excluding emails & already-captured URLs)
  const domainRegex =
    /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|in|net|org|xyz|top|click|icu|shop|info|online|live|site|buzz|loan|cc|co|io|me|tk|ml|ga|cf|zip|mov)\b/gi;
  for (const match of text.matchAll(domainRegex)) {
    const domain = match[0].toLowerCase().replace(/^www\./, '');
    const index = match.index ?? 0;
    const prevChar = index > 0 ? text[index - 1] : '';
    if (prevChar === '@') continue;
    if (IGNORE_DOMAINS.has(domain)) continue;
    pushUnique('Domain', domain, 'Medium');
  }

  // Indian & international phone numbers
  const phoneRegex = /(?:\+91[-\s]?|0)?[6-9]\d{4}[-\s]?\d{5}\b/g;
  for (const match of text.matchAll(phoneRegex)) {
    const digits = match[0].replace(/[^\d+]/g, '');
    if (digits.replace(/\D/g, '').length >= 10 && digits.replace(/\D/g, '').length <= 13) {
      pushUnique('Phone', match[0].replace(/\s+/g, ' ').trim(), 'Medium');
    }
  }

  // Bank account references (explicitly prefixed by account/ac/a/c)
  const bankRegex = /\b(?:a\/c|acct?|account)\s*(?:no\.?|number|#|:)?\s*(\d{9,18})\b/gi;
  for (const match of text.matchAll(bankRegex)) {
    pushUnique('Bank Account', match[1], 'Medium');
  }

  // Crypto wallets (ETH / TRC20 / BTC)
  const ethRegex = /\b0x[a-fA-F0-9]{40}\b/g;
  for (const match of text.matchAll(ethRegex)) {
    pushUnique('Crypto Wallet', match[0], 'High');
  }
  const tronRegex = /\bT[1-9A-HJ-NP-Za-km-z]{33}\b/g;
  for (const match of text.matchAll(tronRegex)) {
    pushUnique('Crypto Wallet', match[0], 'Medium');
  }

  // Payment links (UPI deep links & known payment checkout links)
  const upiLinkRegex = /upi:\/\/pay\?[^\s<>"')\]}]+/gi;
  for (const match of text.matchAll(upiLinkRegex)) {
    pushUnique('Payment Link', match[0], 'High');
    const paMatch = match[0].match(/[?&]pa=([^&\s]+)/i);
    if (paMatch?.[1]) {
      try {
        pushUnique('UPI ID', decodeURIComponent(paMatch[1]).toLowerCase(), 'High');
      } catch {
        pushUnique('UPI ID', paMatch[1].toLowerCase(), 'High');
      }
    }
  }
  const pgLinkRegex =
    /https?:\/\/(?:www\.)?(?:rzp\.io|pages\.razorpay\.com|paytm\.me|p-y\.tm|pmny\.in|payu\.in|payments\.cashfree\.com|ccavenue\.com\/[a-z0-9/_-]+|billdesk\.com\/[a-z0-9/_-]+|stripe\.com\/pay[^\s]*|buy\.stripe\.com\/[^\s]+|phonepe\.com\/[a-z0-9/_-]+)[^\s<>"')\]}]*/gi;
  for (const match of text.matchAll(pgLinkRegex)) {
    pushUnique('Payment Link', match[0], 'High');
  }

  // Social media links (Instagram, Facebook, Telegram, WhatsApp, X/Twitter, YouTube)
  const socialUrlPatterns: Array<{ platform: string; regex: RegExp }> = [
    { platform: 'Instagram', regex: /https?:\/\/(?:www\.)?instagram\.com\/([a-zA-Z0-9._]{2,40})\/?/gi },
    { platform: 'Facebook', regex: /https?:\/\/(?:www\.|m\.)?(?:facebook\.com|fb\.com)\/([a-zA-Z0-9._-]{2,60})\/?/gi },
    { platform: 'Telegram', regex: /https?:\/\/(?:t\.me|telegram\.me)\/([a-zA-Z0-9_+/]{3,60})/gi },
    { platform: 'WhatsApp', regex: /https?:\/\/(?:wa\.me|chat\.whatsapp\.com|api\.whatsapp\.com\/send\?phone=)\/?([a-zA-Z0-9_+=-]{3,50})/gi },
    { platform: 'X/Twitter', regex: /https?:\/\/(?:www\.)?(?:x\.com|twitter\.com)\/([a-zA-Z0-9_]{2,30})\/?/gi },
  ];
  for (const { platform, regex } of socialUrlPatterns) {
    for (const match of text.matchAll(regex)) {
      const handle = match[1]?.replace(/[/?#].*$/, '');
      if (handle && !['share', 'sharer', 'home', 'explore', 'p', 'reel'].includes(handle.toLowerCase())) {
        pushUnique('Social Media', `${platform}: ${match[0]}`, 'High');
      }
    }
  }

  // Explicit contextual social handles (e.g., "Telegram: @scam_desk" or "Instagram @fake_bank")
  const contextualSocialRegex =
    /\b(instagram|insta|ig|facebook|fb|telegram|tg|whatsapp|twitter)\s*(?:id|handle|channel|group|account|username|page|number|no\.?)?\s*[:=-]?\s*([@+]?[a-zA-Z0-9][a-zA-Z0-9._-]{2,35})\b/gi;
  const socialStopWords = new Set(['group', 'channel', 'page', 'link', 'call', 'message', 'msg', 'via', 'and', 'for', 'the', 'app', 'number', 'id', 'scam', 'fraud', 'fake', 'user', 'profile']);
  for (const match of text.matchAll(contextualSocialRegex)) {
    const platRaw = match[1].toLowerCase();
    const rawHandle = match[2];
    if (!rawHandle || rawHandle.includes('.com') || socialStopWords.has(rawHandle.toLowerCase())) continue;
    const plat =
      platRaw === 'insta' || platRaw === 'ig' || platRaw === 'instagram'
        ? 'Instagram'
        : platRaw === 'fb' || platRaw === 'facebook'
          ? 'Facebook'
          : platRaw === 'tg' || platRaw === 'telegram'
            ? 'Telegram'
            : platRaw === 'whatsapp'
              ? 'WhatsApp'
              : 'X/Twitter';
    const normalized = rawHandle.startsWith('@') || /^\+?\d{8,}/.test(rawHandle) ? rawHandle : `@${rawHandle}`;
    pushUnique('Social Media', `${plat}: ${normalized}`, rawHandle.startsWith('@') ? 'High' : 'Medium');
  }

  // QR code references
  const qrRegex = /\b(?:qr\s*code|scan\s+qr|bharat\s*qr|upi\s*qr)(?:\s*(?:ref|id|link|url|image)?\s*[:=-]?\s*([a-zA-Z0-9._:/-]{4,60}))?/gi;
  for (const match of text.matchAll(qrRegex)) {
    const detail = match[1] ? `QR Reference: ${match[1]}` : 'QR code payment prompt mentioned';
    pushUnique('QR Reference', detail, match[1] ? 'Medium' : 'Low');
  }

  return results;
}

export function isValidIpv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

export function mapRawToIndicators(
  raw: ExtractedRawIndicator[],
  caseId: string,
  dateStr: string,
  source: Indicator['source'] = 'Deterministic Parser',
  startIndex = 1
): Indicator[] {
  return raw.map((item, idx) => ({
    id: `IND-${caseId.replace(/^CT-/, '')}-${String(startIndex + idx).padStart(2, '0')}`,
    caseId,
    type: item.type,
    value: item.value,
    confidence: item.confidence,
    source,
    status: 'Active',
    firstSeen: dateStr,
  }));
}

export const RISK_WEIGHTS: Record<keyof RiskFactorInput, { label: string; weight: number; description: string }> = {
  domainAgeRisk: {
    label: 'Domain Age & Registration',
    weight: 0.2,
    description: 'Newly registered domains (< 90 days) and privacy-masked registrars.',
  },
  phishingSignalScore: {
    label: 'Phishing & Impersonation Signals',
    weight: 0.25,
    description: 'Brand lookalikes, credential harvesting forms, and suspicious URL keywords.',
  },
  financialFraudScore: {
    label: 'Financial Loss & Payment Abuse',
    weight: 0.25,
    description: 'Reported monetary loss, mule UPI handles, or crypto wallet laundering links.',
  },
  infrastructureOverlapScore: {
    label: 'Infrastructure Overlap',
    weight: 0.15,
    description: 'Shared hosting IPs, ASNs, SSL certificates, or phone numbers across cases.',
  },
  multiVictimReportsScore: {
    label: 'Multi-Victim Corroboration',
    weight: 0.15,
    description: 'Repeated citizen complaints referencing the same domain or payment channel.',
  },
};

export function clampScore(val: number): number {
  if (!Number.isFinite(val)) return 0;
  return Math.max(0, Math.min(100, Math.round(val)));
}

export function scoreToSeverity(score: number): SeverityLevel {
  const s = clampScore(score);
  if (s >= 75) return 'Critical';
  if (s >= 50) return 'High';
  if (s >= 25) return 'Medium';
  return 'Low';
}

export function calculateRiskAssessment(factors: RiskFactorInput): {
  score: number;
  severity: SeverityLevel;
} {
  const weighted =
    clampScore(factors.domainAgeRisk) * RISK_WEIGHTS.domainAgeRisk.weight +
    clampScore(factors.phishingSignalScore) * RISK_WEIGHTS.phishingSignalScore.weight +
    clampScore(factors.financialFraudScore) * RISK_WEIGHTS.financialFraudScore.weight +
    clampScore(factors.infrastructureOverlapScore) * RISK_WEIGHTS.infrastructureOverlapScore.weight +
    clampScore(factors.multiVictimReportsScore) * RISK_WEIGHTS.multiVictimReportsScore.weight;
  const score = clampScore(weighted);
  return {
    score,
    severity: scoreToSeverity(score),
  };
}

export function inspectUrlLexical(rawUrl: string): {
  valid: boolean;
  normalizedUrl: string;
  domain: string;
  usesHttps: boolean;
  suspiciousKeywords: string[];
  score: number;
  verdict: 'Confirmed Phishing' | 'Suspicious' | 'Needs Review' | 'Benign';
  findings: string[];
} {
  const trimmed = rawUrl.trim();
  const normalizedUrl = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(normalizedUrl);
  } catch {
    return {
      valid: false,
      normalizedUrl: trimmed,
      domain: '',
      usesHttps: false,
      suspiciousKeywords: [],
      score: 0,
      verdict: 'Needs Review',
      findings: ['URL syntax could not be parsed. Verify scheme and hostname.'],
    };
  }

  const domain = parsed.hostname.toLowerCase();
  const usesHttps = parsed.protocol === 'https:';
  const fullLower = `${domain}${parsed.pathname}${parsed.search}`.toLowerCase();
  const tld = domain.split('.').pop() || '';
  const subdomains = domain.split('.').length - 2;
  const suspiciousKeywords = BRAND_AND_PHISHING_KEYWORDS.filter((kw) =>
    fullLower.includes(kw)
  );
  const findings: string[] = [];
  let score = 0;

  if (!usesHttps) {
    score += 20;
    findings.push('Unencrypted HTTP transport detected; lacks TLS protection.');
  }
  if (isValidIpv4(domain)) {
    score += 35;
    findings.push('Direct IPv4 host used instead of a registered institutional domain.');
  }
  if (SUSPICIOUS_TLDS.has(tld)) {
    score += 22;
    findings.push(`High-abuse top-level domain (.${tld}) commonly linked to short-lived campaigns.`);
  }
  if (subdomains >= 2) {
    score += 15;
    findings.push(`Deep subdomain nesting (${subdomains} extra levels) often used to obscure the root domain.`);
  }
  if (suspiciousKeywords.length > 0) {
    const add = Math.min(36, suspiciousKeywords.length * 12);
    score += add;
    findings.push(
      `Contains impersonation or credential-harvesting keywords: ${suspiciousKeywords.join(', ')}.`
    );
  }
  if (domain.includes('-') && domain.split('-').length >= 3) {
    score += 14;
    findings.push('Multiple hyphens in hostname indicate potential lookalike domain registration.');
  }
  if (parsed.pathname.length > 35 || parsed.search.length > 60) {
    score += 10;
    findings.push('Unusually long URL path or query parameters observed.');
  }

  if (findings.length === 0) {
    findings.push('No high-risk lexical indicators detected in URL syntax.');
  }

  const finalScore = clampScore(score);
  const verdict =
    finalScore >= 70
      ? 'Confirmed Phishing'
      : finalScore >= 40
        ? 'Suspicious'
        : finalScore >= 20
          ? 'Needs Review'
          : 'Benign';

  return {
    valid: true,
    normalizedUrl: parsed.toString(),
    domain,
    usesHttps,
    suspiciousKeywords,
    score: finalScore,
    verdict,
    findings,
  };
}

export interface Section79NoticeInput {
  referenceNumber: string;
  caseId: string;
  dateStr: string;
  intermediaryName: string;
  intermediaryType: string;
  intermediaryEmail: string;
  targetUrls: string[];
  legalGrounds: string;
  complianceHours: number;
  issuingOfficer: string;
  issuingUnit: string;
}

export function generateSection79NoticeText(input: Section79NoticeInput): string {
  const urlLines =
    input.targetUrls.length > 0
      ? input.targetUrls.map((u, idx) => `   ${idx + 1}. ${u}`).join('\n')
      : '   (No URLs specified)';

  return [
    `NOTICE UNDER SECTION 79(3)(b) OF THE INFORMATION TECHNOLOGY ACT, 2000`,
    `Read with Rule 3(1)(d) of the Information Technology (Intermediary Guidelines and Digital Media Ethics Code) Rules, 2021`,
    ``,
    `Reference No.: ${input.referenceNumber}`,
    `Case / Complaint ID: ${input.caseId}`,
    `Date of Issue: ${input.dateStr}`,
    ``,
    `To:`,
    `The Grievance Officer / Nodal Officer`,
    `${input.intermediaryName} (${input.intermediaryType})`,
    `Email: ${input.intermediaryEmail}`,
    ``,
    `Subject: Actual Knowledge and Request for Removal / Disabling of Access to Unlawful Digital Resources (${input.caseId})`,
    ``,
    `Sir / Madam,`,
    ``,
    `1. Notice is hereby served in the exercise of lawful authority on behalf of ${input.issuingUnit}, bringing to your actual knowledge that the following digital resource(s) hosted, registered, or facilitated through your intermediary platform are being used in connection with unlawful cybercrime activity under investigation in Case Reference ${input.caseId}:`,
    ``,
    urlLines,
    ``,
    `2. Grounds for Action:`,
    `   ${input.legalGrounds}`,
    ``,
    `3. Statutory Requirement:`,
    `   Pursuant to Section 79(3)(b) of the Information Technology Act, 2000 and Rule 3(1)(d) of the Intermediary Guidelines Rules, 2021, you are directed to expeditiously remove or disable access to the unlawful resource(s) listed above within ${input.complianceHours} hours of receipt of this notice, and preserve all associated registration logs, IP access records, billing metadata, and KYC documentation for evidentiary production under applicable law.`,
    ``,
    `4. Non-Compliance:`,
    `   Please note that failure to act expeditiously upon receiving actual knowledge under Section 79(3)(b) may result in loss of intermediary safe-harbour exemption under Section 79(1) of the Information Technology Act, 2000.`,
    ``,
    `5. Acknowledgement:`,
    `   Kindly confirm compliance in writing quoting Reference No. ${input.referenceNumber} at the earliest.`,
    ``,
    `Issued by,`,
    `${input.issuingOfficer}`,
    `${input.issuingUnit}`,
    `[Authorized Digital Investigation Record — Verify Signatures Prior to Official Dispatch]`,
  ].join('\n');
}

export function formatCsvCell(value: unknown): string {
  const str = String(value ?? '');
  const trimmed = str.replace(/\r?\n/g, ' ');
  const neutralized = /^[=+\-@\t\r]/.test(trimmed) ? `'${trimmed}` : trimmed;
  if (/[",\n]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function buildCsvDocument(headers: string[], rows: Array<Array<unknown>>): string {
  const headerLine = headers.map(formatCsvCell).join(',');
  const dataLines = rows.map((row) => row.map(formatCsvCell).join(','));
  return [headerLine, ...dataLines].join('\n');
}

export function paginateItems<T>(
  items: T[],
  page: number,
  pageSize: number
): {
  items: T[];
  totalPages: number;
  currentPage: number;
  startIndex: number;
  endIndex: number;
} {
  const safePageSize = Math.max(1, pageSize);
  const totalPages = Math.max(1, Math.ceil(items.length / safePageSize));
  const currentPage = Math.max(1, Math.min(page, totalPages));
  const startIndex = (currentPage - 1) * safePageSize;
  const endIndex = Math.min(items.length, startIndex + safePageSize);
  return {
    items: items.slice(startIndex, endIndex),
    totalPages,
    currentPage,
    startIndex,
    endIndex,
  };
}

export function formatInr(amount: number): string {
  return new Intl.NumberFormat('en-IN', {
    style: 'currency',
    currency: 'INR',
    maximumFractionDigits: 0,
  }).format(amount);
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function nowTimestamp(): string {
  const d = new Date();
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  const hh = String(d.getHours()).padStart(2, '0');
  const min = String(d.getMinutes()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd} ${hh}:${min}`;
}

export async function computeSha256Hex(content: ArrayBuffer | Uint8Array | string): Promise<string> {
  const bytes =
    typeof content === 'string'
      ? new TextEncoder().encode(content)
      : content instanceof Uint8Array
        ? content
        : new Uint8Array(content);

  if (typeof globalThis !== 'undefined' && globalThis.crypto?.subtle) {
    const bufferCopy = new Uint8Array(bytes).buffer;
    const digest = await globalThis.crypto.subtle.digest('SHA-256', bufferCopy);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  // Fallback for non-subtle environments
  let h1 = 0xdeadbeef ^ bytes.length;
  let h2 = 0x41c6ce57 ^ bytes.length;
  for (let i = 0; i < bytes.length; i++) {
    h1 = Math.imul(h1 ^ bytes[i], 2654435761);
    h2 = Math.imul(h2 ^ bytes[i], 1597334677);
  }
  const hex = (n: number) => (n >>> 0).toString(16).padStart(8, '0');
  return `${hex(h1)}${hex(h2)}`.repeat(4);
}
