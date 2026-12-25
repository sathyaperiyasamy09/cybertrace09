import type {
  AppState,
  BlacklistEntry,
  ConsolidatedIntelligenceRecord,
  CorrelationRelationship,
  DomainRecord,
  Indicator,
  PaymentIntelligenceResult,
  RiskFactorInput,
  RiskRedFlag,
  SeverityLevel,
  WebsiteInspectionRecord,
} from '../types/cybertrace';
import { clampScore, scoreToSeverity } from './cybertrace';

export interface ProtectedBrand {
  name: string;
  canonicalDomain: string;
  tokens: string[];
}

export const PROTECTED_BRANDS: ProtectedBrand[] = [
  { name: 'State Bank of India', canonicalDomain: 'sbi.co.in', tokens: ['sbi', 'onlinesbi', 'yonosbi', 'statebank'] },
  { name: 'HDFC Bank', canonicalDomain: 'hdfcbank.com', tokens: ['hdfc', 'hdfcbank'] },
  { name: 'ICICI Bank', canonicalDomain: 'icicibank.com', tokens: ['icici', 'icicibank'] },
  { name: 'Axis Bank', canonicalDomain: 'axisbank.com', tokens: ['axis', 'axisbank'] },
  { name: 'Punjab National Bank', canonicalDomain: 'pnbindia.in', tokens: ['pnb', 'pnbindia'] },
  { name: 'NPCI / UPI', canonicalDomain: 'npci.org.in', tokens: ['npci', 'bhimupi', 'upi'] },
  { name: 'Income Tax India', canonicalDomain: 'incometax.gov.in', tokens: ['incometax', 'income-tax', 'efiling'] },
  { name: 'EPFO India', canonicalDomain: 'epfindia.gov.in', tokens: ['epfo', 'epfindia'] },
  { name: 'UIDAI / Aadhaar', canonicalDomain: 'uidai.gov.in', tokens: ['uidai', 'aadhaar', 'aadhar'] },
  { name: 'Indian Customs / CBIC', canonicalDomain: 'cbic.gov.in', tokens: ['customs', 'cbic', 'icegate'] },
  { name: 'BESCOM / Power Utility', canonicalDomain: 'bescom.karnataka.gov.in', tokens: ['bescom', 'mahavitaran', 'uppcl', 'tneb'] },
  { name: 'India Post', canonicalDomain: 'indiapost.gov.in', tokens: ['indiapost', 'speedpost'] },
  { name: 'Reserve Bank of India', canonicalDomain: 'rbi.org.in', tokens: ['rbi'] },
  { name: 'Paytm', canonicalDomain: 'paytm.com', tokens: ['paytm'] },
  { name: 'PhonePe', canonicalDomain: 'phonepe.com', tokens: ['phonepe'] },
];

const OFFICIAL_TLD_SET = new Set(['gov.in', 'nic.in', 'co.in', 'org.in', 'ac.in', 'com', 'org', 'in']);
const HIGH_RISK_TLDS = new Set(['xyz', 'top', 'click', 'icu', 'shop', 'info', 'online', 'live', 'site', 'buzz', 'loan', 'cc', 'tk', 'ml', 'ga', 'cf', 'zip', 'mov']);

function normalizeHomoglyphs(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

export function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp: number[] = Array.from({ length: n + 1 }, (_, i) => i);
  for (let i = 1; i <= m; i++) {
    let prev = i - 1;
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[n];
}

export interface LookalikeResult {
  domain: string;
  matchedBrand: string;
  canonicalDomain: string;
  variationType: 'TLD Variation' | 'Typo / Homoglyph' | 'Brand Keyword Spoof' | 'Hyphenated Impersonation';
  similarity: number; // 0-100
  reason: string;
}

export function detectLookalikeDomain(rawDomain: string): LookalikeResult | null {
  const domain = rawDomain.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].replace(/^www\./, '');
  if (!domain || !domain.includes('.')) return null;

  const parts = domain.split('.');
  const sld = parts[0] || '';
  const tld = parts.slice(1).join('.');
  const lastTld = parts[parts.length - 1] || '';
  const normalizedSld = normalizeHomoglyphs(sld.replace(/[^a-z0-9]/g, ''));

  for (const brand of PROTECTED_BRANDS) {
    if (domain === brand.canonicalDomain || domain.endsWith(`.${brand.canonicalDomain}`)) {
      return null; // Authentic domain
    }
    const brandSld = brand.canonicalDomain.split('.')[0];

    // 1. TLD Variation (exact SLD, different TLD)
    if (sld === brandSld && tld !== brand.canonicalDomain.split('.').slice(1).join('.')) {
      return {
        domain,
        matchedBrand: brand.name,
        canonicalDomain: brand.canonicalDomain,
        variationType: 'TLD Variation',
        similarity: 92,
        reason: `Uses identical brand label "${sld}" on alternate TLD (.${tld}) instead of ${brand.canonicalDomain}.`,
      };
    }

    // 2. Typo / Homoglyph variation
    if (brandSld.length >= 4 && normalizedSld.length >= 3) {
      const dist = levenshteinDistance(normalizedSld, brandSld);
      const maxLen = Math.max(normalizedSld.length, brandSld.length);
      const sim = Math.round(((maxLen - dist) / maxLen) * 100);
      if (dist > 0 && dist <= 2 && sim >= 60) {
        return {
          domain,
          matchedBrand: brand.name,
          canonicalDomain: brand.canonicalDomain,
          variationType: 'Typo / Homoglyph',
          similarity: Math.max(70, sim),
          reason: `Label "${sld}" is ${dist} character edit(s) / homoglyph substitution away from "${brandSld}".`,
        };
      }
    }

    // 3. Brand keyword impersonation + suspicious modifiers / hyphens
    const matchedToken = brand.tokens.find((tok) => {
      if (tok.length <= 3) {
        // Require token boundary for short acronyms like sbi, pnb, rbi, upi
        return new RegExp(`(?:^|[^a-z0-9])${tok}(?:[^a-z0-9]|$)`, 'i').test(sld);
      }
      return sld.includes(tok) || normalizedSld.includes(tok);
    });

    if (matchedToken) {
      const hasHyphen = sld.includes('-');
      const hasLure = /(kyc|verify|update|login|secure|bill|desk|pay|pan|refund|portal|alert|clear|support|app)/i.test(sld);
      const riskTld = HIGH_RISK_TLDS.has(lastTld) || !OFFICIAL_TLD_SET.has(tld);
      if (hasHyphen || hasLure || riskTld) {
        return {
          domain,
          matchedBrand: brand.name,
          canonicalDomain: brand.canonicalDomain,
          variationType: hasHyphen ? 'Hyphenated Impersonation' : 'Brand Keyword Spoof',
          similarity: hasHyphen && hasLure ? 88 : 76,
          reason: `Embeds "${matchedToken}" (${brand.name}) with ${[
            hasHyphen ? 'hyphenated spoofing' : '',
            hasLure ? 'credential/payment lure terms' : '',
            riskTld ? `non-official .${lastTld} TLD` : '',
          ]
            .filter(Boolean)
            .join(', ')}.`,
        };
      }
    }
  }

  return null;
}

export function generateLookalikeVariations(rawDomain: string): string[] {
  const clean = rawDomain.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].replace(/^www\./, '');
  if (!clean.includes('.')) return [];
  const [label, ...rest] = clean.split('.');
  const baseTld = rest.join('.');
  const altTlds = ['xyz', 'online', 'site', 'info', 'top', 'co.in', 'net', 'shop'];
  const variants = new Set<string>();

  for (const tld of altTlds) {
    if (tld !== baseTld) variants.add(`${label}.${tld}`);
  }
  if (label.length >= 3) {
    variants.add(`${label}-verify.${baseTld}`);
    variants.add(`${label}-kyc.online`);
    variants.add(`${label}-secure.xyz`);
  }
  if (label.includes('o')) variants.add(`${label.replace('o', '0')}.${baseTld}`);
  if (label.includes('l')) variants.add(`${label.replace('l', '1')}.${baseTld}`);
  if (label.includes('i')) variants.add(`${label.replace('i', '1')}.${baseTld}`);
  if (label.includes('-')) variants.add(`${label.replace(/-/g, '')}.${baseTld}`);

  return Array.from(variants).slice(0, 14);
}

const GATEWAY_SIGNATURES: Array<{ name: string; pattern: RegExp }> = [
  { name: 'Razorpay', pattern: /\b(?:razorpay|checkout\.razorpay\.com|rzp\.io)\b/i },
  { name: 'Cashfree', pattern: /\b(?:cashfree|payments\.cashfree\.com|sdk\.cashfree)\b/i },
  { name: 'PayU', pattern: /\b(?:payu|payumoney|secure\.payu\.in|payu\.in)\b/i },
  { name: 'Paytm Gateway', pattern: /\b(?:securegw\.paytm|paytm\.me|p-y\.tm|paytm\s+checkout)\b/i },
  { name: 'PhonePe Gateway', pattern: /\b(?:api\.phonepe\.com|mercury\.phonepe|phonepe\s+checkout)\b/i },
  { name: 'Stripe', pattern: /\b(?:js\.stripe\.com|buy\.stripe\.com|checkout\.stripe\.com|stripe)\b/i },
  { name: 'CCAvenue', pattern: /\b(?:ccavenue|secure\.ccavenue\.com)\b/i },
  { name: 'BillDesk', pattern: /\b(?:billdesk|pgi\.billdesk\.com)\b/i },
  { name: 'Easebuzz', pattern: /\b(?:easebuzz|pay\.easebuzz\.in)\b/i },
];

export function analyzePaymentIntelligence(
  text: string,
  extraContext?: { html?: string; amountInr?: number; url?: string }
): PaymentIntelligenceResult {
  const combined = [text || '', extraContext?.html || '', extraContext?.url || ''].join('\n');
  const methods = new Set<string>();
  const gateways = new Set<string>();
  const upiIds = new Set<string>();
  const paymentLinks = new Set<string>();
  const qrIndicators = new Set<string>();
  const redFlags: PaymentIntelligenceResult['redFlags'] = [];

  if (/\bupi\b|upi:\/\/|@[a-z]*sbi|@ybl|@ibl|@axl|@paytm|@oksbi|@okhdfcbank|@okaxis|@okicici/i.test(combined)) {
    methods.add('UPI');
  }
  if (/\b(?:credit\s*card|debit\s*card|card\s*number|cvv|expiry\s*date)\b/i.test(combined)) {
    methods.add('Card');
  }
  if (/\b(?:net\s*banking|internet\s*banking|ifsc|rtgs|neft|imps|bank\s*transfer)\b/i.test(combined)) {
    methods.add('NetBanking / Bank Transfer');
  }
  if (/\b(?:wallet|paytm|phonepe|gpay|google\s*pay|amazon\s*pay|mobikwik)\b/i.test(combined)) {
    methods.add('Digital Wallet');
  }
  if (/\b(?:usdt|trc20|erc20|bitcoin|btc|crypto|ethereum|binance)\b/i.test(combined)) {
    methods.add('Cryptocurrency');
  }

  for (const sig of GATEWAY_SIGNATURES) {
    if (sig.pattern.test(combined)) gateways.add(sig.name);
  }

  const upiRegex =
    /\b[a-zA-Z0-9._-]{2,64}@(ybl|ibl|axl|okhdfcbank|okaxis|okicici|oksbi|paytm|apl|fbl|upi|airtel|jio|kotak|barodampay|pnb|sbi)(?![a-zA-Z0-9.-])/gi;
  for (const m of combined.matchAll(upiRegex)) {
    upiIds.add(m[0].toLowerCase());
  }

  const linkRegex =
    /(?:upi:\/\/pay\?[^\s<>"')\]}]+|https?:\/\/(?:www\.)?(?:rzp\.io|pages\.razorpay\.com|paytm\.me|p-y\.tm|pmny\.in|payu\.in|payments\.cashfree\.com|buy\.stripe\.com)[^\s<>"')\]}]*)/gi;
  for (const m of combined.matchAll(linkRegex)) {
    paymentLinks.add(m[0]);
  }

  if (/(?:qr[\s_-]*code|bharat[\s_-]*qr|upi[\s_-]*qr|scan.*to\s*pay|data:image\/[^"']*qr)/i.test(combined)) {
    qrIndicators.add('QR code payment reference or scan prompt detected');
  }

  let score = 0;

  if (upiIds.size > 0) {
    score += 22;
    redFlags.push({
      title: 'Direct personal / unverified UPI handle exposed',
      severity: upiIds.size > 1 ? 'High' : 'Medium',
      reason: 'Fraud portals frequently direct victims to personal or mule UPI handles rather than verified merchant gateways.',
      evidence: Array.from(upiIds).slice(0, 4).join(', '),
    });
  }
  if (paymentLinks.size > 0) {
    score += 18;
    redFlags.push({
      title: 'Embedded direct payment link detected',
      severity: 'Medium',
      reason: 'Direct payment URLs can bypass institutional checkout verification.',
      evidence: Array.from(paymentLinks).slice(0, 3).join(', '),
    });
  }
  if (qrIndicators.size > 0) {
    score += 16;
    redFlags.push({
      title: 'QR payment solicitation detected',
      severity: 'Medium',
      reason: 'Scam pages often display static QR codes to push irreversible instant transfers.',
      evidence: Array.from(qrIndicators).join('; '),
    });
  }
  if (methods.has('Cryptocurrency')) {
    score += 26;
    redFlags.push({
      title: 'Cryptocurrency deposit channel referenced',
      severity: 'High',
      reason: 'Irreversible crypto transfers are commonly used to launder investment and impersonation proceeds.',
      evidence: 'Crypto terms / wallet reference detected',
    });
  }
  if (/\b(?:verification\s*fee|processing\s*fee|registration\s*charge|clearance\s*fee|rs\.?\s*10\b|pay\s*now|urgent.*pay|avoid\s*disconnection)\b/i.test(combined)) {
    score += 22;
    redFlags.push({
      title: 'Advance-fee / urgency payment lure',
      severity: 'High',
      reason: 'Coercive urgency language paired with nominal verification/clearance fees indicates payment fraud.',
      evidence: 'Urgency or verification/clearance fee phrasing detected in text',
    });
  }
  if ((extraContext?.amountInr ?? 0) >= 100000) {
    score += 18;
  } else if ((extraContext?.amountInr ?? 0) >= 25000) {
    score += 10;
  }
  if (methods.has('Card') && /\b(?:cvv|otp|pin)\b/i.test(combined) && gateways.size === 0) {
    score += 25;
    redFlags.push({
      title: 'Card / OTP collection without recognized gateway',
      severity: 'Critical',
      reason: 'Collects sensitive card/OTP fields directly without an identified PCI-compliant payment processor.',
      evidence: 'Card/CVV/OTP terms present with zero recognized gateway scripts',
    });
  }

  const finalScore = clampScore(score);
  return {
    paymentMethods: Array.from(methods),
    paymentGateways: Array.from(gateways),
    upiIds: Array.from(upiIds),
    paymentLinks: Array.from(paymentLinks),
    qrIndicators: Array.from(qrIndicators),
    redFlags,
    paymentRiskScore: finalScore,
    paymentRiskLevel: scoreToSeverity(finalScore),
  };
}

export function classifyWebsiteFraud(params: {
  url: string;
  title?: string;
  text?: string;
  keywords: string[];
  formFields: string[];
  paymentIntel: PaymentIntelligenceResult;
  lookalike?: LookalikeResult | null;
}): {
  category: string;
  confidence: 'High' | 'Medium' | 'Low';
  supportingEvidence: string[];
} {
  const corpus = `${params.url} ${params.title || ''} ${params.text || ''} ${params.keywords.join(' ')}`.toLowerCase();
  const evidence: string[] = [];

  if (params.lookalike) {
    evidence.push(`Lookalike match: ${params.lookalike.reason}`);
  }
  if (params.formFields.length > 0) {
    evidence.push(`Form fields observed: ${params.formFields.slice(0, 6).join(', ')}`);
  }
  if (params.paymentIntel.paymentRiskScore >= 25) {
    evidence.push(`Payment risk score ${params.paymentIntel.paymentRiskScore}/100 (${params.paymentIntel.paymentMethods.join(', ')})`);
  }

  if (/(kyc|net\s*banking|otp|pan|aadhaar|sbi|hdfc|icici|axis)/.test(corpus) && (params.formFields.some((f) => /pass|otp|pin|pan|user/i.test(f)) || /(login|verify|update)/.test(corpus))) {
    evidence.push('Banking / KYC credential harvesting terminology detected');
    return {
      category: 'Phishing / Credential Harvesting',
      confidence: evidence.length >= 2 ? 'High' : 'Medium',
      supportingEvidence: evidence,
    };
  }
  if (/(electricity|bescom|bill|disconnection|power\s*cut|consumer\s*id)/.test(corpus)) {
    evidence.push('Utility disconnection impersonation terminology detected');
    return {
      category: 'Utility Bill / Disconnection Scam',
      confidence: evidence.length >= 2 ? 'High' : 'Medium',
      supportingEvidence: evidence,
    };
  }
  if (/(trading|equity|stock|crypto|usdt|profit|guaranteed\s*return|capital)/.test(corpus)) {
    evidence.push('Investment / trading return solicitation detected');
    return {
      category: 'Fake Investment / Trading Scam',
      confidence: evidence.length >= 2 ? 'High' : 'Medium',
      supportingEvidence: evidence,
    };
  }
  if (/(customs|parcel|courier|cbic|police|arrest|warrant|clearance|admit\s*card|recruitment)/.test(corpus)) {
    evidence.push('Government / law-enforcement impersonation language detected');
    return {
      category: 'Government / Customs Impersonation',
      confidence: evidence.length >= 2 ? 'High' : 'Medium',
      supportingEvidence: evidence,
    };
  }
  if (/(loan|credit|instant\s*approval|job\s*offer|part[\s-]time|work\s*from\s*home|repay)/.test(corpus)) {
    evidence.push('Loan / job offer advance-fee keywords detected');
    return {
      category: 'Loan / Job Fraud Portal',
      confidence: 'Medium',
      supportingEvidence: evidence,
    };
  }
  if (params.paymentIntel.upiIds.length > 0 || params.paymentIntel.paymentLinks.length > 0) {
    return {
      category: 'Payment Diversion / UPI Mule Page',
      confidence: 'Medium',
      supportingEvidence: evidence.length > 0 ? evidence : ['Direct payment handle or checkout link identified'],
    };
  }
  return {
    category: 'Unclassified / Requires Manual Review',
    confidence: 'Low',
    supportingEvidence: evidence.length > 0 ? evidence : ['Insufficient conclusive fraud signatures in passive signals'],
  };
}

export function calculateExplainableRisk(params: {
  factors: RiskFactorInput;
  weights?: Record<keyof RiskFactorInput, number>;
  paymentRiskScore?: number;
  blacklistListed?: boolean;
  blacklistReason?: string;
  lookalike?: LookalikeResult | null;
  sharedSignalsCount?: number;
  hasContentPhishingSignals?: boolean;
}): {
  overallScore: number;
  severity: SeverityLevel;
  paymentRiskScore: number;
  redFlags: RiskRedFlag[];
  singleSignalGuardTriggered: boolean;
  normalizedWeights: Record<keyof RiskFactorInput, number>;
} {
  const defaultWeights: Record<keyof RiskFactorInput, number> = {
    domainAgeRisk: 20,
    phishingSignalScore: 25,
    financialFraudScore: 25,
    infrastructureOverlapScore: 15,
    multiVictimReportsScore: 15,
  };
  const rawW = params.weights || defaultWeights;
  const totalW =
    Math.max(0, rawW.domainAgeRisk) +
    Math.max(0, rawW.phishingSignalScore) +
    Math.max(0, rawW.financialFraudScore) +
    Math.max(0, rawW.infrastructureOverlapScore) +
    Math.max(0, rawW.multiVictimReportsScore);
  const denom = totalW > 0 ? totalW : 100;

  const normalizedWeights: Record<keyof RiskFactorInput, number> = {
    domainAgeRisk: Math.max(0, rawW.domainAgeRisk) / denom,
    phishingSignalScore: Math.max(0, rawW.phishingSignalScore) / denom,
    financialFraudScore: Math.max(0, rawW.financialFraudScore) / denom,
    infrastructureOverlapScore: Math.max(0, rawW.infrastructureOverlapScore) / denom,
    multiVictimReportsScore: Math.max(0, rawW.multiVictimReportsScore) / denom,
  };

  let weighted =
    clampScore(params.factors.domainAgeRisk) * normalizedWeights.domainAgeRisk +
    clampScore(params.factors.phishingSignalScore) * normalizedWeights.phishingSignalScore +
    clampScore(params.factors.financialFraudScore) * normalizedWeights.financialFraudScore +
    clampScore(params.factors.infrastructureOverlapScore) * normalizedWeights.infrastructureOverlapScore +
    clampScore(params.factors.multiVictimReportsScore) * normalizedWeights.multiVictimReportsScore;

  const redFlags: RiskRedFlag[] = [];
  if (params.blacklistListed) {
    weighted = Math.min(100, weighted + 15);
    redFlags.push({
      id: 'rf-blacklist',
      category: 'Blacklist',
      title: 'Matched internal / configured blacklist',
      severity: 'Critical',
      explanation: 'Indicator appears on an active cyber patrolling blocklist.',
      evidence: params.blacklistReason || 'Listed in CYBERTRACE blacklist store.',
    });
  }
  if (params.lookalike) {
    redFlags.push({
      id: 'rf-lookalike',
      category: 'Lookalike',
      title: `Possible ${params.lookalike.matchedBrand} lookalike (${params.lookalike.variationType})`,
      severity: params.lookalike.similarity >= 85 ? 'Critical' : 'High',
      explanation: params.lookalike.reason,
      evidence: `${params.lookalike.domain} vs ${params.lookalike.canonicalDomain} (${params.lookalike.similarity}% similarity)`,
    });
  }
  if (params.factors.domainAgeRisk >= 60) {
    redFlags.push({
      id: 'rf-domain-age',
      category: 'Domain',
      title: 'Recently registered / elevated domain risk',
      severity: 'Medium',
      explanation: 'New domains alone are not proof of fraud, but correlate strongly with short-lived campaigns.',
      evidence: `Domain age factor score: ${params.factors.domainAgeRisk}/100`,
    });
  }
  if (params.factors.phishingSignalScore >= 55) {
    redFlags.push({
      id: 'rf-phishing',
      category: 'Content',
      title: 'Phishing / credential harvesting signals',
      severity: params.factors.phishingSignalScore >= 75 ? 'Critical' : 'High',
      explanation: 'Observed impersonation keywords, suspicious URL structure, or credential collection fields.',
      evidence: `Phishing signal factor score: ${params.factors.phishingSignalScore}/100`,
    });
  }
  const paymentScore = clampScore(params.paymentRiskScore ?? params.factors.financialFraudScore);
  if (paymentScore >= 50) {
    redFlags.push({
      id: 'rf-payment',
      category: 'Payment',
      title: 'Elevated payment / financial abuse risk',
      severity: paymentScore >= 75 ? 'Critical' : 'High',
      explanation: 'Substantial reported financial loss, direct UPI/QR solicitation, or high-risk payment channel.',
      evidence: `Payment Risk Score: ${paymentScore}/100`,
    });
  }
  if (params.factors.infrastructureOverlapScore >= 50) {
    redFlags.push({
      id: 'rf-infra',
      category: 'Infrastructure',
      title: 'Shared hosting or multi-case infrastructure overlap',
      severity: 'Medium',
      explanation: 'Shared infrastructure warrants investigation alongside content/payment evidence (not proof of common ownership alone).',
      evidence: `Infrastructure overlap score: ${params.factors.infrastructureOverlapScore}/100`,
    });
  }

  // CRITICAL GUARD: Do NOT classify a website as fraudulent/High+ based ONLY on domain age, shared hosting, or a single matching identifier.
  const strongIndependentSignals = [
    params.factors.phishingSignalScore >= 55 || Boolean(params.hasContentPhishingSignals),
    paymentScore >= 55,
    Boolean(params.blacklistListed),
    Boolean(params.lookalike),
    params.factors.multiVictimReportsScore >= 60,
  ].filter(Boolean).length;

  let finalScore = clampScore(weighted);
  let singleSignalGuardTriggered = false;
  if (strongIndependentSignals <= 1 && finalScore >= 65 && !params.blacklistListed) {
    finalScore = 49; // Cap at Medium ("Needs Review") until corroborated by multiple independent signals
    singleSignalGuardTriggered = true;
    redFlags.push({
      id: 'rf-guard',
      category: 'Domain',
      title: 'Multi-signal safeguard applied',
      severity: 'Low',
      explanation:
        'Prevented automatic High/Critical classification because fewer than two independent fraud signals were corroborated. Domain age, shared hosting, or a single matching identifier alone cannot confirm fraud.',
      evidence: `Corroborated independent signals: ${strongIndependentSignals}`,
    });
  }

  return {
    overallScore: finalScore,
    severity: scoreToSeverity(finalScore),
    paymentRiskScore: paymentScore,
    redFlags,
    singleSignalGuardTriggered,
    normalizedWeights,
  };
}

export function buildCorrelationRelationships(params: {
  domains: DomainRecord[];
  indicators: Indicator[];
  inspections?: WebsiteInspectionRecord[];
}): CorrelationRelationship[] {
  const rels: CorrelationRelationship[] = [];
  const seen = new Set<string>();

  const push = (r: CorrelationRelationship) => {
    const key = `${r.relationshipType}:${r.matchingIndicator.toLowerCase()}:${[...r.linkedCases].sort().join(',')}`;
    if (seen.has(key) || r.linkedCases.length < 2) return;
    seen.add(key);
    rels.push(r);
  };

  // 1. Exact domain matches across complaints
  const domainCases = new Map<string, Set<string>>();
  for (const d of params.domains) {
    const set = domainCases.get(d.domain.toLowerCase()) || new Set<string>();
    d.caseIds.forEach((c) => set.add(c));
    domainCases.set(d.domain.toLowerCase(), set);
  }
  for (const ind of params.indicators.filter((i) => i.type === 'Domain')) {
    const set = domainCases.get(ind.value.toLowerCase()) || new Set<string>();
    set.add(ind.caseId);
    domainCases.set(ind.value.toLowerCase(), set);
  }
  domainCases.forEach((cases, dom) => {
    if (cases.size >= 2) {
      push({
        id: `cor-dom-${dom}`,
        relationshipType: 'Exact Domain Match',
        matchingIndicator: dom,
        source: 'Complaint Indicators & Domain Records',
        linkedCases: Array.from(cases),
        confidenceLabel: 'Confirmed Common Ownership',
        strength: 'Strong',
        explanation: `Identical domain "${dom}" is explicitly referenced across ${cases.size} separate complaints.`,
      });
    }
  });

  // 2. Lookalike domains targeting the same brand across cases
  const brandGroups = new Map<string, { cases: Set<string>; domains: Set<string> }>();
  for (const d of params.domains) {
    const hit = detectLookalikeDomain(d.domain);
    if (!hit) continue;
    const grp = brandGroups.get(hit.matchedBrand) || { cases: new Set(), domains: new Set() };
    d.caseIds.forEach((c) => grp.cases.add(c));
    grp.domains.add(d.domain);
    brandGroups.set(hit.matchedBrand, grp);
  }
  brandGroups.forEach((grp, brand) => {
    if (grp.cases.size >= 2 && grp.domains.size >= 2) {
      push({
        id: `cor-lookalike-${brand}`,
        relationshipType: 'Lookalike Domain',
        matchingIndicator: Array.from(grp.domains).join(' / '),
        source: 'Lookalike Domain Detector',
        linkedCases: Array.from(grp.cases),
        confidenceLabel: 'Possible Connection',
        strength: 'Moderate',
        explanation: `Multiple lookalike domains impersonating ${brand} appear across distinct complaints; requires registrar/content corroboration to confirm common operator.`,
      });
    }
  });

  // 3. Shared hosting IP (Possible Connection, NOT confirmed common ownership by itself!)
  const ipMap = new Map<string, Set<string>>();
  for (const d of params.domains) {
    if (!d.ipAddress || d.ipAddress === 'Unresolved') continue;
    const set = ipMap.get(d.ipAddress) || new Set<string>();
    d.caseIds.forEach((c) => set.add(c));
    ipMap.set(d.ipAddress, set);
  }
  ipMap.forEach((cases, ip) => {
    if (cases.size >= 2) {
      push({
        id: `cor-ip-${ip}`,
        relationshipType: 'Shared Hosting IP',
        matchingIndicator: ip,
        source: 'Domain Intelligence DNS A-Records',
        linkedCases: Array.from(cases),
        confidenceLabel: 'Possible Connection',
        strength: 'Moderate',
        explanation: `Domains from ${cases.size} cases resolve to IP ${ip}. Shared hosting can occur on multi-tenant clouds/CDNs, so this indicates a possible connection rather than confirmed common ownership.`,
      });
    }
  });

  // 4. Shared nameservers
  const nsMap = new Map<string, Set<string>>();
  for (const d of params.domains) {
    for (const ns of d.nameservers || []) {
      const key = ns.toLowerCase();
      const set = nsMap.get(key) || new Set<string>();
      d.caseIds.forEach((c) => set.add(c));
      nsMap.set(key, set);
    }
  }
  nsMap.forEach((cases, ns) => {
    if (cases.size >= 2) {
      push({
        id: `cor-ns-${ns}`,
        relationshipType: 'Shared Nameservers',
        matchingIndicator: ns,
        source: 'Domain Intelligence NS Records',
        linkedCases: Array.from(cases),
        confidenceLabel: 'Possible Connection',
        strength: 'Moderate',
        explanation: `Nameserver ${ns} serves domains across ${cases.size} complaints. Common DNS infrastructure may reflect either shared operator templates or a shared registrar.`,
      });
    }
  });

  // 5. Shared SSL certificates / issuer+validity
  const sslMap = new Map<string, Set<string>>();
  for (const d of params.domains) {
    const key = d.sslFingerprint || d.sslIssuer;
    if (!key) continue;
    const set = sslMap.get(key) || new Set<string>();
    d.caseIds.forEach((c) => set.add(c));
    sslMap.set(key, set);
  }
  sslMap.forEach((cases, sslKey) => {
    if (cases.size >= 2) {
      const isFingerprint = sslKey.includes(':') && sslKey.length > 25;
      push({
        id: `cor-ssl-${sslKey}`,
        relationshipType: 'Shared SSL Certificate',
        matchingIndicator: sslKey,
        source: 'TLS Certificate Metadata',
        linkedCases: Array.from(cases),
        confidenceLabel: isFingerprint ? 'Confirmed Common Ownership' : 'Possible Connection',
        strength: isFingerprint ? 'Strong' : 'Moderate',
        explanation: isFingerprint
          ? `Exact TLS certificate fingerprint matches across ${cases.size} cases.`
          : `Domains share TLS issuer "${sslKey}" — common across free CAs, so treat strictly as a supporting signal.`,
      });
    }
  });

  // 6. Historical IP overlap
  const histIpMap = new Map<string, Set<string>>();
  for (const d of params.domains) {
    for (const h of d.historicalIps || []) {
      const set = histIpMap.get(h.ip) || new Set<string>();
      d.caseIds.forEach((c) => set.add(c));
      histIpMap.set(h.ip, set);
    }
  }
  histIpMap.forEach((cases, ip) => {
    if (cases.size >= 2) {
      push({
        id: `cor-hip-${ip}`,
        relationshipType: 'Historical IP Overlap',
        matchingIndicator: ip,
        source: 'Historical DNS Cache',
        linkedCases: Array.from(cases),
        confidenceLabel: 'Possible Connection',
        strength: 'Moderate',
        explanation: `Previously cached DNS history shows domains from ${cases.size} complaints pointed to IP ${ip}.`,
      });
    }
  });

  // 7. Shared phones, emails, UPI/payment IDs, and repeated indicators
  const iocMap = new Map<string, { type: Indicator['type']; val: string; cases: Set<string> }>();
  for (const ind of params.indicators) {
    const norm = ind.value.trim().toLowerCase().replace(/\s+/g, ' ');
    const key = `${ind.type}:${norm}`;
    const entry = iocMap.get(key) || { type: ind.type, val: ind.value, cases: new Set<string>() };
    entry.cases.add(ind.caseId);
    iocMap.set(key, entry);
  }
  iocMap.forEach((entry) => {
    if (entry.cases.size < 2) return;
    if (entry.type === 'Domain') return; // already captured above
    const relType: CorrelationRelationship['relationshipType'] =
      entry.type === 'Phone'
        ? 'Shared Phone'
        : entry.type === 'Email'
          ? 'Shared Email'
          : entry.type === 'UPI ID' || entry.type === 'Bank Account' || entry.type === 'Crypto Wallet' || entry.type === 'Payment Link'
            ? 'Shared UPI / Payment ID'
            : 'Repeated Indicator';
    const isDirectActorAsset =
      relType === 'Shared Phone' || relType === 'Shared Email' || relType === 'Shared UPI / Payment ID';
    push({
      id: `cor-ioc-${entry.type}-${entry.val}`,
      relationshipType: relType,
      matchingIndicator: entry.val,
      source: 'Extracted Complaint Indicators',
      linkedCases: Array.from(entry.cases),
      confidenceLabel: isDirectActorAsset ? 'Confirmed Common Ownership' : 'Possible Connection',
      strength: 'Strong',
      explanation: isDirectActorAsset
        ? `Identical ${entry.type.toLowerCase()} "${entry.val}" was directly reported across ${entry.cases.size} complaints, strongly indicating shared beneficiary or operator control.`
        : `Repeated ${entry.type} "${entry.val}" appears in ${entry.cases.size} complaints.`,
    });
  });

  // 8. Shared Payment Gateway across inspections
  const gwMap = new Map<string, Set<string>>();
  for (const ins of params.inspections || []) {
    for (const gw of ins.paymentIntelligence?.paymentGateways || []) {
      const set = gwMap.get(gw) || new Set<string>();
      set.add(ins.caseId);
      gwMap.set(gw, set);
    }
  }
  gwMap.forEach((cases, gw) => {
    if (cases.size >= 2) {
      push({
        id: `cor-gw-${gw}`,
        relationshipType: 'Shared Payment Gateway',
        matchingIndicator: gw,
        source: 'Website Inspection Payment Analysis',
        linkedCases: Array.from(cases),
        confidenceLabel: 'Possible Connection',
        strength: 'Moderate',
        explanation: `Inspected pages in ${cases.size} cases reference ${gw}. Commercial gateways serve thousands of merchants, so merchant ID subpoena is needed to confirm linkage.`,
      });
    }
  });

  return rels.sort((a, b) => {
    if (a.confidenceLabel !== b.confidenceLabel) {
      return a.confidenceLabel === 'Confirmed Common Ownership' ? -1 : 1;
    }
    return b.linkedCases.length - a.linkedCases.length;
  });
}

export interface NormalizedNcrpRow {
  ncrpAckNo?: string;
  title: string;
  category: 'Phishing Portal' | 'UPI / Financial Fraud' | 'Investment Scam' | 'Identity Impersonation' | 'Malware Distribution' | 'Job / Loan Fraud';
  complainant: string;
  station: string;
  stateName?: string;
  districtName?: string;
  amountInr: number;
  reportedAt: string;
  crimeAdditionalInfo: string;
  suspectDetails: string;
  narrative: string;
  sourcePlatform?: string;
  missingFields: string[];
  validationWarnings: string[];
}

function pickField(row: Record<string, unknown>, candidates: string[]): string {
  const entries = Object.entries(row);
  for (const cand of candidates) {
    const target = cand.toLowerCase();
    for (const [k, v] of entries) {
      const norm = k.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (norm === target || norm.includes(target)) {
        const s = String(v ?? '').trim();
        if (s) return s;
      }
    }
  }
  return '';
}

function mapCategory(raw: string): NormalizedNcrpRow['category'] {
  const s = raw.toLowerCase();
  if (/phish|kyc|bank|portal|fake\s*website/.test(s)) return 'Phishing Portal';
  if (/invest|trading|stock|crypto|ponzi/.test(s)) return 'Investment Scam';
  if (/job|loan|extort|credit/.test(s)) return 'Job / Loan Fraud';
  if (/malware|apk|ransom|virus/.test(s)) return 'Malware Distribution';
  if (/impersonat|customs|parcel|identity|sextort/.test(s)) return 'Identity Impersonation';
  return 'UPI / Financial Fraud';
}

export function normalizeNcrpRecord(row: Record<string, unknown>, fallbackIndex = 1): NormalizedNcrpRow {
  const ackNo = pickField(row, ['acknowledgementno', 'acknowledgementnumber', 'ackno', 'complaintid', 'ncrpid', 'srlno']);
  const categoryRaw = pickField(row, ['subcategoryofcomplaint', 'categoryofcomplaint', 'subcategory', 'category', 'crimecategory', 'offencetype']);
  const crimeAdditional = pickField(row, ['crimeadditionalinformation', 'additionalinformation', 'additionalinfo', 'description', 'narrative', 'complainttext', 'brief']);
  const suspectDetails = pickField(row, ['suspectdetails', 'suspectinfo', 'suspecturl', 'suspectwebsite', 'suspectmobile', 'accuseddetails', 'suspect']);
  const suspectWebsite = pickField(row, ['suspectwebsite', 'websiteurl', 'url', 'domain']);
  const suspectPayment = pickField(row, ['suspectupi', 'upiid', 'bankaccount', 'paymentid', 'transactionid']);
  const complainantRaw = pickField(row, ['complainantname', 'complainant', 'victimname', 'applicant']);
  const state = pickField(row, ['state', 'statename']);
  const district = pickField(row, ['district', 'districtname']);
  const stationRaw = pickField(row, ['policestation', 'station', 'unit', 'ps']) || [district, state].filter(Boolean).join(', ');
  const amountRaw = pickField(row, ['fraudulentamount', 'fraudamount', 'amountinr', 'amount', 'loss', 'disputedamount']);
  const parsedAmount = amountRaw ? Number(amountRaw.replace(/[^0-9.]/g, '')) : NaN;
  const amountInr = Number.isFinite(parsedAmount) && parsedAmount >= 0 ? parsedAmount : 0;
  const reportedAtRaw = pickField(row, ['complaintdate', 'incidentdate', 'reportedat', 'date', 'createdat']);
  const sourcePlatform = pickField(row, ['sourceofcomplaint', 'platform', 'mode', 'channel']);

  const missingFields: string[] = [];
  const validationWarnings: string[] = [];
  if (!ackNo) missingFields.push('Acknowledgement No');
  if (!categoryRaw) missingFields.push('Category / Sub Category');
  if (!crimeAdditional && !suspectDetails) missingFields.push('Crime Additional Information / Suspect Details');
  if (!complainantRaw) missingFields.push('Complainant Name');
  if (!stationRaw) missingFields.push('Police Station / District / State');
  if (!reportedAtRaw) missingFields.push('Complaint / Incident Date');
  if (amountRaw && (!Number.isFinite(parsedAmount) || parsedAmount < 0)) {
    validationWarnings.push(`Invalid amount value "${amountRaw}" treated as 0`);
  }

  const combinedParts = [
    crimeAdditional,
    suspectDetails ? `Suspect Details: ${suspectDetails}` : '',
    suspectWebsite ? `Suspect Website/URL: ${suspectWebsite}` : '',
    suspectPayment ? `Suspect Payment/UPI: ${suspectPayment}` : '',
  ].filter(Boolean);

  const titleBase = categoryRaw || (ackNo ? `NCRP Complaint ${ackNo}` : `Complaint Row #${fallbackIndex}`);
  const title = ackNo && !titleBase.includes(ackNo) ? `${titleBase} (${ackNo})` : titleBase;

  return {
    ncrpAckNo: ackNo || undefined,
    title: title.slice(0, 180),
    category: mapCategory(`${categoryRaw} ${crimeAdditional}`),
    complainant: complainantRaw || 'Not provided',
    station: stationRaw || 'Not provided',
    stateName: state || undefined,
    districtName: district || undefined,
    amountInr,
    reportedAt: reportedAtRaw || 'Not provided',
    crimeAdditionalInfo: crimeAdditional,
    suspectDetails,
    narrative: combinedParts.join('\n\n'),
    sourcePlatform: sourcePlatform || undefined,
    missingFields,
    validationWarnings,
  };
}

export function buildConsolidatedIntelligenceRecords(params: {
  state: AppState;
  blacklist: BlacklistEntry[];
}): ConsolidatedIntelligenceRecord[] {
  const { state, blacklist } = params;
  const correlations = buildCorrelationRelationships({
    domains: state.domains,
    indicators: state.indicators,
    inspections: state.inspections,
  });

  return state.domains.map((dom) => {
    const associatedComplaints = Array.from(
      new Set([
        ...dom.caseIds,
        ...state.indicators
          .filter((i) => i.value.toLowerCase().includes(dom.domain.toLowerCase()))
          .map((i) => i.caseId),
      ])
    );
    const domainIocs = state.indicators.filter(
      (i) => associatedComplaints.includes(i.caseId) || i.value.toLowerCase().includes(dom.domain.toLowerCase())
    );
    const inspection = state.inspections.find((i) => i.domain.toLowerCase() === dom.domain.toLowerCase());
    const primaryCaseId = associatedComplaints[0];
    const risk = primaryCaseId ? state.riskAssessments.find((r) => r.caseId === primaryCaseId) : undefined;
    const monitor = state.watchlist.find((w) => w.domain.toLowerCase() === dom.domain.toLowerCase());
    const caseEvidence = state.evidence.filter((e) => associatedComplaints.includes(e.caseId));
    const blMatch = blacklist.find(
      (b) => b.indicator.toLowerCase() === dom.domain.toLowerCase() || b.indicator.toLowerCase() === dom.ipAddress.toLowerCase()
    );
    const lookalike = detectLookalikeDomain(dom.domain);
    const relatedCorrs = correlations.filter((c) =>
      c.linkedCases.some((cid) => associatedComplaints.includes(cid))
    );

    const paymentIntel = inspection?.paymentIntelligence;
    const redFlags: string[] = [
      ...(risk?.redFlags?.map((f) => f.title) || []),
      ...(lookalike ? [`Lookalike: ${lookalike.matchedBrand} (${lookalike.variationType})`] : []),
      ...(blMatch ? [`Blacklisted: ${blMatch.reason}`] : []),
    ];

    return {
      domain: dom.domain,
      url: inspection?.url || `https://${dom.domain}`,
      associatedComplaints,
      indicators: domainIocs.map((i) => `${i.type}: ${i.value}`).slice(0, 20),
      blacklistStatus: blMatch ? `Listed (${blMatch.severity})` : 'Not Listed',
      blacklistSource: blMatch ? `${blMatch.source} (${blMatch.lastChecked})` : 'Internal Blacklist (Clean)',
      domainIntelSummary: `Registrar: ${dom.registrar || 'Unavailable'}; Age: ${dom.ageDays > 0 ? `${dom.ageDays}d` : 'Unavailable'}; IP: ${dom.ipAddress || 'Unresolved'}; ASN: ${dom.asn || 'Unavailable'} (${dom.country || 'Unknown'}); SSL: ${dom.sslIssuer || 'Unavailable'}`,
      paymentMethods: paymentIntel?.paymentMethods || [],
      paymentGateways: paymentIntel?.paymentGateways || [],
      paymentIds: [
        ...(paymentIntel?.upiIds || []),
        ...domainIocs.filter((i) => i.type === 'UPI ID' || i.type === 'Bank Account' || i.type === 'Crypto Wallet').map((i) => i.value),
      ],
      paymentRiskScore: paymentIntel?.paymentRiskScore ?? risk?.paymentRiskScore ?? 0,
      websiteClassification:
        inspection?.fraudClassification?.category ||
        inspection?.verdict ||
        'Not Yet Inspected',
      redFlags: Array.from(new Set(redFlags)),
      overallRiskScore: risk?.overrideScore ?? risk?.overallWebsiteRiskScore ?? risk?.calculatedScore ?? inspection?.score ?? 0,
      riskSeverity: risk?.overrideSeverity ?? risk?.calculatedSeverity ?? dom.riskLevel,
      infrastructureLinks: relatedCorrs.map((c) => `${c.relationshipType} (${c.matchingIndicator}) → ${c.linkedCases.join(', ')} [${c.confidenceLabel}]`),
      evidenceRefs: caseEvidence.map((e) => `${e.id} (${e.fileName})`),
      sha256Hashes: caseEvidence.map((e) => e.sha256),
      humanVerification: risk?.verificationStatus || 'Pending Verification',
      monitoringHistoryCount: (monitor?.history?.length || 0) + (monitor ? 1 : 0),
      latestMonitoringStatus: monitor ? `${monitor.availability} (HTTP ${monitor.httpCode}, checked ${monitor.lastChecked})` : 'Not Monitored',
    };
  });
}
