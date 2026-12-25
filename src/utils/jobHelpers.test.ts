import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateInvestigatorProfile,
  determineRequiredStages,
  computeJobProgress,
  shouldDeduplicateJob,
  isSafePublicHostname,
  formatElapsedTime,
} from './jobHelpers';
import type { InvestigationJobStage } from '../types/cybertrace';

test('validateInvestigatorProfile enforces required fields and optional email format', () => {
  assert.ok(validateInvestigatorProfile({ fullName: 'AB' }));
  assert.ok(
    validateInvestigatorProfile({
      fullName: 'Insp. Priya Sharma',
      station: 'Cyber Crime PS',
      designation: 'Inspector',
      district: 'Central',
      referenceNumber: 'INV/2026/001',
      email: 'not-an-email',
    })
  );
  assert.equal(
    validateInvestigatorProfile({
      fullName: 'Insp. Priya Sharma',
      station: 'Cyber Crime PS',
      designation: 'Inspector',
      district: 'Central',
      referenceNumber: 'INV/2026/001',
      email: 'priya.sharma@police.gov.in',
    }),
    null
  );
  assert.equal(
    validateInvestigatorProfile({
      fullName: 'Insp. Priya Sharma',
      station: 'Cyber Crime PS',
      designation: 'Inspector',
      district: 'Central',
      referenceNumber: 'INV/2026/001',
      email: '',
    }),
    null
  );
});

test('determineRequiredStages omits domain/website/notice stages when case lacks URLs or domains', () => {
  assert.deepEqual(
    determineRequiredStages({ hasUrlsOrDomains: false, amountInr: 5000 }),
    [1, 2, 5, 6]
  );
  assert.deepEqual(
    determineRequiredStages({ hasUrlsOrDomains: true, amountInr: 50000 }),
    [1, 2, 3, 4, 5, 6, 7]
  );
  assert.deepEqual(
    determineRequiredStages({
      hasUrlsOrDomains: true,
      amountInr: 0,
      requestedOrders: [3, 6],
    }),
    [1, 2, 3, 6]
  );
});

test('computeJobProgress counts only required stages and accurately reflects Failed / Review / Completed', () => {
  const base = (order: number, required: boolean, status: InvestigationJobStage['status']): InvestigationJobStage => ({
    order,
    name: `Stage ${order}`,
    role: 'Role',
    required,
    status,
    summary: '',
    findings: [],
  });

  const running = computeJobProgress([
    base(1, true, 'Completed'),
    base(2, true, 'Processing'),
    base(3, false, 'Skipped'),
    base(6, true, 'Pending'),
  ]);
  assert.equal(running.status, 'Running');
  assert.equal(running.completedStages, 1);
  assert.equal(running.totalRequiredStages, 3);
  assert.equal(running.progressPercent, 33);

  const failed = computeJobProgress([
    base(1, true, 'Completed'),
    base(6, true, 'Failed'),
    base(7, true, 'Pending'),
  ]);
  assert.equal(failed.status, 'Failed');

  const review = computeJobProgress([
    base(1, true, 'Completed'),
    base(7, true, 'Requires human review'),
  ]);
  assert.equal(review.status, 'Requires human review');

  const done = computeJobProgress([
    base(1, true, 'Completed'),
    base(2, true, 'Completed'),
    base(7, false, 'Skipped'),
  ]);
  assert.equal(done.status, 'Completed');
  assert.equal(done.progressPercent, 100);
});

test('shouldDeduplicateJob prevents concurrent duplicate jobs for same case only', () => {
  const jobs = [
    { caseId: 'CT-2026-0142', status: 'Running' as const },
    { caseId: 'CT-2026-0141', status: 'Completed' as const },
  ];
  assert.equal(shouldDeduplicateJob(jobs, 'CT-2026-0142'), true);
  assert.equal(shouldDeduplicateJob(jobs, 'CT-2026-0141'), false);
  assert.equal(shouldDeduplicateJob(jobs, 'CT-2026-0140'), false);
});

test('isSafePublicHostname blocks loopback, private IPs, internal hostnames, and allows real domains', () => {
  assert.equal(isSafePublicHostname('localhost'), false);
  assert.equal(isSafePublicHostname('127.0.0.1'), false);
  assert.equal(isSafePublicHostname('169.254.169.254'), false);
  assert.equal(isSafePublicHostname('10.0.0.1'), false);
  assert.equal(isSafePublicHostname('service.internal'), false);
  assert.equal(isSafePublicHostname('sbi-kyc-update-alert.xyz'), true);
});

test('formatElapsedTime formats seconds and minutes cleanly', () => {
  assert.equal(
    formatElapsedTime('2026-12-25T10:00:00.000Z', '2026-12-25T10:00:42.000Z'),
    '42s'
  );
  assert.equal(
    formatElapsedTime('2026-12-25T10:00:00.000Z', '2026-12-25T10:02:05.000Z'),
    '2m 05s'
  );
});
