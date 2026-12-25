import test from 'node:test';
import assert from 'node:assert/strict';
import {
  extractIndicators,
  calculateRiskAssessment,
  scoreToSeverity,
  inspectUrlLexical,
  generateSection79NoticeText,
  buildCsvDocument,
  paginateItems,
  isValidIpv4,
} from './cybertrace';

test('extractIndicators parses URLs, domains, IPv4, emails, UPI IDs, phones, bank refs, and crypto wallets', () => {
  const sample = `
    Victim received SMS from +91 9876543210 asking to update KYC at
    https://sbi-kyc-update-alert.xyz/login?id=42 hosted on 185.220.101.44.
    Contact support@sbi-kyc-update-alert.xyz and pay Rs 25000 to verify.refund@ybl
    or account no. 40981234567890. Wallet: 0xAbCdEf0123456789AbCdEf0123456789AbCdEf01.
    Duplicate URL https://sbi-kyc-update-alert.xyz/login?id=42 should deduplicate.
  `;

  const extracted = extractIndicators(sample);
  const byType = (t: string) => extracted.filter((i) => i.type === t).map((i) => i.value);

  assert.deepEqual(byType('URL'), ['https://sbi-kyc-update-alert.xyz/login?id=42']);
  assert.ok(byType('Domain').includes('sbi-kyc-update-alert.xyz'));
  assert.deepEqual(byType('IPv4'), ['185.220.101.44']);
  assert.deepEqual(byType('Email'), ['support@sbi-kyc-update-alert.xyz']);
  assert.deepEqual(byType('UPI ID'), ['verify.refund@ybl']);
  assert.ok(byType('Phone').length === 1);
  assert.deepEqual(byType('Bank Account'), ['40981234567890']);
  assert.deepEqual(byType('Crypto Wallet'), ['0xAbCdEf0123456789AbCdEf0123456789AbCdEf01']);
});

test('isValidIpv4 rejects out-of-range octets', () => {
  assert.equal(isValidIpv4('103.42.88.14'), true);
  assert.equal(isValidIpv4('999.1.2.3'), false);
  assert.equal(isValidIpv4('10.0.0'), false);
});

test('calculateRiskAssessment applies weights and severity thresholds accurately', () => {
  const critical = calculateRiskAssessment({
    domainAgeRisk: 95,
    phishingSignalScore: 90,
    financialFraudScore: 85,
    infrastructureOverlapScore: 80,
    multiVictimReportsScore: 70,
  });
  assert.equal(critical.score, 85);
  assert.equal(critical.severity, 'Critical');

  const low = calculateRiskAssessment({
    domainAgeRisk: 10,
    phishingSignalScore: 5,
    financialFraudScore: 0,
    infrastructureOverlapScore: 10,
    multiVictimReportsScore: 5,
  });
  assert.equal(low.severity, 'Low');
  assert.equal(scoreToSeverity(75), 'Critical');
  assert.equal(scoreToSeverity(50), 'High');
  assert.equal(scoreToSeverity(25), 'Medium');
  assert.equal(scoreToSeverity(24), 'Low');
});

test('inspectUrlLexical flags high-risk phishing URLs and accepts clean URLs', () => {
  const bad = inspectUrlLexical('http://sbi-kyc-verify-portal.xyz/secure/login/update');
  assert.equal(bad.valid, true);
  assert.equal(bad.usesHttps, false);
  assert.ok(bad.score >= 70);
  assert.equal(bad.verdict, 'Confirmed Phishing');
  assert.ok(bad.suspiciousKeywords.includes('kyc'));

  const clean = inspectUrlLexical('https://cybercrime.gov.in/home');
  assert.equal(clean.valid, true);
  assert.equal(clean.usesHttps, true);
  assert.ok(clean.score < 25);
});

test('generateSection79NoticeText produces statutory notice with required identifiers', () => {
  const notice = generateSection79NoticeText({
    referenceNumber: 'CT/S79/2026/041',
    caseId: 'CT-2026-0142',
    dateStr: '2026-12-25',
    intermediaryName: 'Apex Registrar Pvt Ltd',
    intermediaryType: 'Domain Registrar',
    intermediaryEmail: 'abuse@apexregistrar.example',
    targetUrls: ['https://sbi-kyc-update-alert.xyz'],
    legalGrounds: 'Phishing impersonation targeting banking customers.',
    complianceHours: 36,
    issuingOfficer: 'Inspector R. Deshmukh',
    issuingUnit: 'State Cyber Crime Investigation Cell',
  });

  assert.match(notice, /Section 79\(3\)\(b\)/i);
  assert.match(notice, /CT\/S79\/2026\/041/);
  assert.match(notice, /CT-2026-0142/);
  assert.match(notice, /36 hours/);
  assert.match(notice, /sbi-kyc-update-alert\.xyz/);
});

test('buildCsvDocument escapes quotes and neutralizes formula injection', () => {
  const csv = buildCsvDocument(
    ['Case', 'Note'],
    [['CT-1', '=SUM(A1:A2), "quoted"']]
  );
  assert.equal(csv, 'Case,Note\nCT-1,"\'=SUM(A1:A2), ""quoted"""');
});

test('paginateItems slices accurately and clamps out-of-range pages', () => {
  const data = Array.from({ length: 12 }, (_, i) => i + 1);
  const page2 = paginateItems(data, 2, 5);
  assert.deepEqual(page2.items, [6, 7, 8, 9, 10]);
  assert.equal(page2.totalPages, 3);
  assert.equal(page2.startIndex, 5);
  assert.equal(page2.endIndex, 10);

  const clamped = paginateItems(data, 99, 5);
  assert.equal(clamped.currentPage, 3);
  assert.deepEqual(clamped.items, [11, 12]);
});
