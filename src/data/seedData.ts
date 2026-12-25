import type { AppState } from '../types/cybertrace';

export const EMPTY_STATE: AppState = {
  investigator: null,
  complaints: [],
  indicators: [],
  domains: [],
  inspections: [],
  workflows: [],
  riskAssessments: [],
  evidence: [],
  watchlist: [],
  notices: [],
  auditLogs: [],
  reportBriefs: {},
};

// Backwards-compatible alias pointing strictly to an empty state — no fabricated records ever exist.
export const SEED_STATE: AppState = EMPTY_STATE;
