import test from 'node:test';
import assert from 'node:assert/strict';
import { extractIndicators } from './cybertrace';
import {
  analyzePaymentIntelligence,
  buildCorrelationRelationships,
  calculateExplainableRisk,
  classifyWebsiteFraud,
  detectLookalikeDomain,
  generateLookalikeVariations,
  normalizeNcrpRecord,
} from './intelligence';

test('extractIndicators parses Instagram, Facebook, Telegram, WhatsApp, payment links, and QR refs', () => {
  const sample =
    'Contact via https://instagram.com/fake_sbi_desk and https://t.me/instant_loans_vip or WhatsApp: +919820451120 or Facebook @kyc_alerts. Pay via upi://pay?pa=scamdesk@ybl&pn=Verify or https://rzp.io/l/fake123 and scan QR code ref:QR-9988.';
  const iocs = extractIndicators(sample);
  const byType = (t: string) => iocs.filter((i) => i.type === t).map((i) => i.value);

  assert.ok(byType('Social Media').some((v) => v.includes('Instagram')));
  assert.ok(byType('Social Media').some((v) => v.includes('Telegram')));
  assert.ok(byType('Social Media').some((v) => v.includes('WhatsApp')));
  assert.ok(byType('Social Media').some((v) => v.includes('Facebook')));
  assert.ok(byType('Payment Link').some((v) => v.startsWith('upi://pay?')));
  assert.ok(byType('Payment Link').some((v) => v.includes('rzp.io')));
  assert.ok(byType('UPI ID').includes('scamdesk@ybl'));
  assert.ok(byType('QR Reference').length >= 1);
});

test('detectLookalikeDomain catches TLD variations, homoglyphs, and brand keyword spoofs', () => {
  const tldHit = detectLookalikeDomain('hdfcbank.xyz');
  assert.ok(tldHit);
  assert.equal(tldHit.variationType, 'TLD Variation');

  const typoHit = detectLookalikeDomain('h0fcbank.com');
  assert.ok(typoHit);

  const spoofHit = detectLookalikeDomain('sbi-kyc-update-alert.xyz');
  assert.ok(spoofHit);
  assert.equal(spoofHit.matchedBrand, 'State Bank of India');

  assert.equal(detectLookalikeDomain('sbi.co.in'), null);

  const variations = generateLookalikeVariations('sbi.co.in');
  assert.ok(variations.includes('sbi.xyz'));
  assert.ok(variations.length >= 5);
});

test('analyzePaymentIntelligence detects gateways, methods, UPI IDs, QR prompts, and risk score', () => {
  const result = analyzePaymentIntelligence(
    'Urgent! Pay Rs. 10 verification fee via UPI quick.verify88@ybl or scan QR code on https://rzp.io/l/test to avoid disconnection.',
    { amountInr: 120000 }
  );
  assert.ok(result.paymentMethods.includes('UPI'));
  assert.ok(result.paymentGateways.includes('Razorpay'));
  assert.ok(result.upiIds.includes('quick.verify88@ybl'));
  assert.ok(result.qrIndicators.length > 0);
  assert.ok(result.paymentRiskScore >= 60);
  assert.ok(result.redFlags.length >= 2);
});

test('calculateExplainableRisk prevents High/Critical rating from single signal alone', () => {
  const singleSignal = calculateExplainableRisk({
    factors: {
      domainAgeRisk: 95,
      phishingSignalScore: 10,
      financialFraudScore: 10,
      infrastructureOverlapScore: 90,
      multiVictimReportsScore: 10,
    },
    weights: {
      domainAgeRisk: 50,
      phishingSignalScore: 5,
      financialFraudScore: 5,
      infrastructureOverlapScore: 35,
      multiVictimReportsScore: 5,
    },
    paymentRiskScore: 10,
    blacklistListed: false,
    lookalike: null,
  });
  assert.equal(singleSignal.singleSignalGuardTriggered, true);
  assert.ok(singleSignal.overallScore <= 49);

  const multiSignal = calculateExplainableRisk({
    factors: {
      domainAgeRisk: 85,
      phishingSignalScore: 88,
      financialFraudScore: 80,
      infrastructureOverlapScore: 70,
      multiVictimReportsScore: 75,
    },
    paymentRiskScore: 78,
    blacklistListed: true,
    blacklistReason: 'Internal blocklist match',
    lookalike: detectLookalikeDomain('sbi-kyc-update-alert.xyz'),
  });
  assert.equal(multiSignal.singleSignalGuardTriggered, false);
  assert.ok(multiSignal.overallScore >= 75);
});

test('classifyWebsiteFraud returns category with supporting evidence', () => {
  const pay = analyzePaymentIntelligence('Pay via verify@ybl');
  const cls = classifyWebsiteFraud({
    url: 'https://sbi-kyc-update.xyz/login',
    title: 'Online KYC Verification',
    keywords: ['sbi', 'kyc', 'verify'],
    formFields: ['username', 'password', 'otp'],
    paymentIntel: pay,
    lookalike: detectLookalikeDomain('sbi-kyc-update.xyz'),
  });
  assert.equal(cls.category, 'Phishing / Credential Harvesting');
  assert.equal(cls.confidence, 'High');
  assert.ok(cls.supportingEvidence.length >= 2);
});

test('buildCorrelationRelationships distinguishes Possible Connection from Confirmed Common Ownership', () => {
  const rels = buildCorrelationRelationships({
    domains: [
      {
        id: 'd1',
        domain: 'sbi-kyc-alert.xyz',
        caseIds: ['CT-1'],
        registrar: 'RegA',
        createdDate: '2026-12-01',
        ageDays: 10,
        ipAddress: '185.220.101.44',
        asn: 'AS1',
        hostingProvider: 'Host1',
        country: 'NL',
        nameservers: ['ns1.shared.net'],
        sslIssuer: 'Lets Encrypt',
        sslValid: true,
        dnsRecords: { A: ['185.220.101.44'], MX: [], NS: ['ns1.shared.net'], TXT: [] },
        riskLevel: 'High',
        status: 'Active',
        lastQueried: '2026-12-24',
      },
      {
        id: 'd2',
        domain: 'sbi-pan-verify.online',
        caseIds: ['CT-2'],
        registrar: 'RegA',
        createdDate: '2026-12-02',
        ageDays: 9,
        ipAddress: '185.220.101.44',
        asn: 'AS1',
        hostingProvider: 'Host1',
        country: 'NL',
        nameservers: ['ns1.shared.net'],
        sslIssuer: 'Lets Encrypt',
        sslValid: true,
        dnsRecords: { A: ['185.220.101.44'], MX: [], NS: ['ns1.shared.net'], TXT: [] },
        riskLevel: 'High',
        status: 'Active',
        lastQueried: '2026-12-24',
      },
    ],
    indicators: [
      { id: 'i1', caseId: 'CT-1', type: 'UPI ID', value: 'mule@ybl', confidence: 'High', source: 'Deterministic Parser', status: 'Active', firstSeen: '2026-12-24' },
      { id: 'i2', caseId: 'CT-2', type: 'UPI ID', value: 'mule@ybl', confidence: 'High', source: 'Deterministic Parser', status: 'Active', firstSeen: '2026-12-24' },
    ],
  });

  const ipRel = rels.find((r) => r.relationshipType === 'Shared Hosting IP');
  const upiRel = rels.find((r) => r.relationshipType === 'Shared UPI / Payment ID');
  const lookRel = rels.find((r) => r.relationshipType === 'Lookalike Domain');
  assert.ok(ipRel && ipRel.confidenceLabel === 'Possible Connection');
  assert.ok(lookRel && lookRel.confidenceLabel === 'Possible Connection');
  assert.ok(upiRel && upiRel.confidenceLabel === 'Confirmed Common Ownership');
});

test('normalizeNcrpRecord maps Crime Additional Information and Suspect Details without inventing missing fields', () => {
  const row = normalizeNcrpRecord({
    'Acknowledgement No': '31405260012345',
    'Sub Category of Complaint': 'Online Financial Fraud',
    'Crime Additional Information': 'Victim received KYC message linking to https://sbi-alert.xyz',
    'Suspect Details': 'Mobile: +91 98204 51120, UPI: mule@ybl',
    'Fraudulent Amount': '₹1,25,000',
    District: 'Pune',
    State: 'Maharashtra',
  });
  assert.equal(row.ncrpAckNo, '31405260012345');
  assert.equal(row.amountInr, 125000);
  assert.ok(row.narrative.includes('https://sbi-alert.xyz'));
  assert.ok(row.narrative.includes('Suspect Details:'));
  assert.equal(row.station, 'Pune, Maharashtra');
  assert.equal(row.complainant, 'Not provided');
  assert.ok(row.missingFields.includes('Complainant Name'));
});
