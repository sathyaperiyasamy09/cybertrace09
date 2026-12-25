export type DataMode = 'production' | 'test';
export type DatabaseId = 'default' | 'banking_fraud' | 'digital_arrest' | 'infra_ransomware';

export interface DatabaseCatalogEntry {
  id: DatabaseId;
  label: string;
  shortLabel: string;
  fileName: string;
  path: string;
  description: string;
  isArchive: boolean;
  counts: {
    complaints: number;
    testComplaints: number;
    indicators: number;
    riskAssessments: number;
    jobs: number;
    auditLogs: number;
  };
}

let currentMode: DataMode = 'production';
let currentDatabaseId: DatabaseId = 'default';

export function getApiDataMode(): DataMode {
  return currentMode;
}

export function setApiDataMode(mode: DataMode): void {
  currentMode = mode === 'test' ? 'test' : 'production';
}

export function getApiDatabaseId(): DatabaseId {
  return currentDatabaseId;
}

export function setApiDatabaseId(dbId: DatabaseId): void {
  currentDatabaseId =
    dbId === 'banking_fraud' || dbId === 'digital_arrest' || dbId === 'infra_ransomware'
      ? dbId
      : 'default';
}

export function withDataMode(
  path: string,
  mode: DataMode = currentMode,
  dbId: DatabaseId = currentDatabaseId
): string {
  const sep = path.includes('?') ? '&' : '?';
  return `${path}${sep}mode=${encodeURIComponent(mode)}&db=${encodeURIComponent(dbId)}`;
}
