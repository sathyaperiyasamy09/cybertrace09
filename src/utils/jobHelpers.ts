import type {
  InvestigationJob,
  InvestigationJobStage,
  InvestigationJobStatus,
  InvestigatorProfile,
} from '../types/cybertrace';

export interface StageDefinition {
  order: number;
  name: string;
  role: string;
}

export const INVESTIGATION_STAGES: StageDefinition[] = [
  {
    order: 1,
    name: 'Complaint Ingestion',
    role: 'Validates mandatory case fields, financial loss, investigator attribution, and intake timestamp.',
  },
  {
    order: 2,
    name: 'Indicator Extraction',
    role: 'Runs fast local regex parsing for URLs, domains, IPv4s, emails, phones, UPI handles, bank refs, and crypto wallets.',
  },
  {
    order: 3,
    name: 'Domain Intelligence',
    role: 'Checks persistent domain cache first, then performs bounded DNS resolution without fabricating WHOIS records.',
  },
  {
    order: 4,
    name: 'Website Inspection',
    role: 'Executes passive lexical phishing inspection on extracted URLs and flags suspicious keywords.',
  },
  {
    order: 5,
    name: 'Connection Detection',
    role: 'Correlates extracted domains, IPs, phones, and payment handles against existing case records.',
  },
  {
    order: 6,
    name: 'Risk Assessment',
    role: 'Computes deterministic weighted risk score and optionally enriches summary in one batched Gemini API request.',
  },
  {
    order: 7,
    name: 'Notice Drafting',
    role: 'Prepares a Section 79(3)(b) draft only when warranted by case findings; always pauses for investigator approval.',
  },
];

export function validateInvestigatorProfile(
  profile: Partial<InvestigatorProfile>
): string | null {
  if (!profile.fullName || profile.fullName.trim().length < 3) {
    return 'Enter the investigator full name (at least 3 characters).';
  }
  if (!profile.station || profile.station.trim().length < 3) {
    return 'Enter the police station or cyber crime unit.';
  }
  if (!profile.designation || profile.designation.trim().length < 2) {
    return 'Enter the designation or rank.';
  }
  if (!profile.district || profile.district.trim().length < 2) {
    return 'Enter the district.';
  }
  if (!profile.referenceNumber || profile.referenceNumber.trim().length < 3) {
    return 'Enter the investigation reference number.';
  }
  if (
    profile.email &&
    profile.email.trim().length > 0 &&
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(profile.email.trim())
  ) {
    return 'Enter a valid official email address or leave it blank.';
  }
  return null;
}

export function determineRequiredStages(params: {
  hasUrlsOrDomains: boolean;
  amountInr: number;
  requestedOrders?: number[];
}): number[] {
  if (Array.isArray(params.requestedOrders) && params.requestedOrders.length > 0) {
    const allowed = new Set<number>([1, 2]);
    for (const o of params.requestedOrders) {
      if (o >= 1 && o <= 7) allowed.add(Math.round(o));
    }
    return Array.from(allowed).sort((a, b) => a - b);
  }
  const stages = [1, 2, 5, 6];
  if (params.hasUrlsOrDomains) {
    stages.push(3, 4);
    if (params.amountInr >= 10000 || params.hasUrlsOrDomains) {
      stages.push(7);
    }
  }
  return stages.sort((a, b) => a - b);
}

export function computeJobProgress(stages: InvestigationJobStage[]): {
  completedStages: number;
  totalRequiredStages: number;
  progressPercent: number;
  status: InvestigationJobStatus;
} {
  const required = stages.filter((s) => s.required);
  const totalRequiredStages = required.length;
  const completedStages = required.filter((s) => s.status === 'Completed').length;
  const progressPercent =
    totalRequiredStages > 0
      ? Math.round((completedStages / totalRequiredStages) * 100)
      : 0;

  let status: InvestigationJobStatus;
  if (required.some((s) => s.status === 'Processing')) {
    status = 'Running';
  } else if (required.some((s) => s.status === 'Failed')) {
    status = 'Failed';
  } else if (required.some((s) => s.status === 'Requires human review')) {
    status = 'Requires human review';
  } else if (completedStages === totalRequiredStages && totalRequiredStages > 0) {
    status = 'Completed';
  } else {
    status = 'Queued';
  }

  return {
    completedStages,
    totalRequiredStages,
    progressPercent,
    status,
  };
}

export function shouldDeduplicateJob(
  existingJobs: Pick<InvestigationJob, 'caseId' | 'status'>[],
  caseId: string
): boolean {
  return existingJobs.some(
    (j) =>
      j.caseId === caseId && (j.status === 'Queued' || j.status === 'Running')
  );
}

export function isSafePublicHostname(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!h || h.length > 253) return false;
  if (
    h === 'localhost' ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.localhost')
  ) {
    return false;
  }
  // Reject raw IPv4 private / loopback / link-local / metadata ranges
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    const octets = h.split('.').map(Number);
    if (octets.some((n) => n < 0 || n > 255)) return false;
    const [a, b] = octets;
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    ) {
      return false;
    }
    return false; // DNS lookup is only for hostnames, not raw IPs
  }
  if (!h.includes('.')) return false;
  const labels = h.split('.');
  return labels.every(
    (label) =>
      label.length > 0 &&
      label.length <= 63 &&
      /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  );
}

export function formatElapsedTime(startedAtIso: string, endedAtIso?: string): string {
  const start = Date.parse(startedAtIso);
  const end = endedAtIso ? Date.parse(endedAtIso) : Date.now();
  if (!Number.isFinite(start) || !Number.isFinite(end)) return '0s';
  const totalSeconds = Math.max(0, Math.floor((end - start) / 1000));
  const mins = Math.floor(totalSeconds / 60);
  const secs = totalSeconds % 60;
  if (mins > 0) return `${mins}m ${String(secs).padStart(2, '0')}s`;
  return `${secs}s`;
}

export function formatShortTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}
