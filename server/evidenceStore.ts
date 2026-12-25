import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type { CustodyEvent, EvidenceItem } from '../src/types/cybertrace';
import {
  getEvidenceRow,
  listEvidenceRows,
  upsertEvidenceRow,
  type DataMode,
  type StoredEvidenceRow,
} from './db';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const EVIDENCE_DIR = path.join(DATA_DIR, 'evidence-files');
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB

function ensureDirs() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(EVIDENCE_DIR)) fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
}

function safeFilePath(baseDir: string, fileName: string): string {
  const base = path.basename(fileName).replace(/[^a-zA-Z0-9._-]/g, '_');
  const resolved = path.resolve(baseDir, base);
  if (!resolved.startsWith(baseDir + path.sep)) {
    throw new Error('Invalid file path.');
  }
  return resolved;
}

function nowStamp(): string {
  return new Date().toISOString().slice(0, 16).replace('T', ' ');
}

export function sha256Buffer(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function listServerEvidence(mode: DataMode = 'production'): EvidenceItem[] {
  return listEvidenceRows(mode).map(({ storedFileName: _s, ...item }) => item);
}

export function saveUploadedEvidence(
  input: {
    caseId: string;
    investigationId?: string;
    originalFileName: string;
    fileType: string;
    contentBase64: string;
    collectedBy: string;
    storageLocation: string;
    notes: string;
    sourceUrl?: string;
    actionType?: CustodyEvent['action'];
  },
  mode: DataMode = 'production'
): EvidenceItem {
  ensureDirs();
  const cleanName = path.basename(input.originalFileName || 'artifact.bin').replace(/[\r\n]/g, '').slice(0, 180);
  const buffer = Buffer.from(input.contentBase64, 'base64');
  if (buffer.length === 0) throw new Error('Uploaded file content is empty.');
  if (buffer.length > MAX_UPLOAD_BYTES) {
    throw new Error('File exceeds the 10 MB server evidence vault limit.');
  }

  const sha256 = sha256Buffer(buffer);
  const id = `EVD-${mode === 'test' ? 'T' : 'S'}-${Date.now().toString().slice(-6)}-${Math.floor(Math.random() * 90 + 10)}`;
  const ext = path.extname(cleanName).replace(/[^a-zA-Z0-9.]/g, '').slice(0, 12) || '.bin';
  const storedFileName = `${id}_${sha256.slice(0, 12)}${ext}`;
  const filePath = safeFilePath(EVIDENCE_DIR, storedFileName);
  fs.writeFileSync(filePath, buffer);

  const ts = nowStamp();
  const action = input.actionType || 'Uploaded';
  const record: StoredEvidenceRow = {
    id,
    caseId: input.caseId || 'UNASSIGNED',
    investigationId: input.investigationId || undefined,
    fileName: cleanName,
    fileType: input.fileType || 'application/octet-stream',
    sizeBytes: buffer.length,
    sha256,
    collectedBy: input.collectedBy || 'Investigator',
    collectedAt: ts,
    custodyStatus: 'Verified',
    storageLocation: input.storageLocation || 'SQLite Evidence Ledger + Server Vault',
    verifiedAt: ts,
    lastVerificationResult: 'Match',
    storedOnServer: true,
    storedFileName,
    sourceUrl: input.sourceUrl,
    notes: input.notes || 'Digital evidence preserved with server-calculated SHA-256 hash.',
    chainOfCustody: [
      {
        id: `COC-${Date.now()}`,
        timestamp: ts,
        actor: input.collectedBy || 'Investigator',
        action,
        sha256,
        verificationResult: 'Match',
        notes: input.notes || `Preserved original file "${cleanName}" (${buffer.length} bytes).`,
      },
    ],
  };

  upsertEvidenceRow(mode, record);
  const { storedFileName: _s, ...pub } = record;
  return pub;
}

export function verifyServerEvidence(
  id: string,
  actor: string,
  mode: DataMode = 'production'
): { item: EvidenceItem; result: 'Match' | 'Mismatch'; recalculatedHash: string; expectedHash: string } {
  const target = getEvidenceRow(mode, id);
  if (!target) throw new Error(`Evidence item ${id} not found in ${mode} vault.`);
  if (!target.storedFileName) {
    throw new Error(`No binary file stored on server for ${id} to recalculate hash.`);
  }
  const filePath = safeFilePath(EVIDENCE_DIR, target.storedFileName);
  if (!fs.existsSync(filePath)) {
    throw new Error(`Stored artifact file missing from server vault for ${id}.`);
  }
  const actualBuf = fs.readFileSync(filePath);
  const recalculatedHash = sha256Buffer(actualBuf);
  const result: 'Match' | 'Mismatch' = recalculatedHash === target.sha256 ? 'Match' : 'Mismatch';
  const ts = nowStamp();

  target.verifiedAt = ts;
  target.lastVerificationResult = result;
  target.custodyStatus = result === 'Match' ? 'Sealed' : 'Integrity Mismatch';
  target.chainOfCustody = [
    ...(target.chainOfCustody || []),
    {
      id: `COC-${Date.now()}`,
      timestamp: ts,
      actor: actor || 'Investigator',
      action: result === 'Match' ? 'Hash Verified (Match)' : 'Hash Verified (Mismatch)',
      sha256: recalculatedHash,
      verificationResult: result,
      notes:
        result === 'Match'
          ? 'Recalculated SHA-256 matches recorded baseline hash.'
          : `ALERT: Recalculated SHA-256 (${recalculatedHash.slice(0, 12)}…) differs from baseline (${target.sha256.slice(0, 12)}…).`,
    },
  ];
  upsertEvidenceRow(mode, target);
  const { storedFileName: _s, ...pub } = target;
  return { item: pub, result, recalculatedHash, expectedHash: target.sha256 };
}

export function getServerEvidenceFile(
  id: string,
  mode: DataMode = 'production'
): { path: string; fileName: string; mimeType: string } | null {
  const target = getEvidenceRow(mode, id) || getEvidenceRow(mode === 'production' ? 'test' : 'production', id);
  if (!target?.storedFileName) return null;
  const filePath = safeFilePath(EVIDENCE_DIR, target.storedFileName);
  if (!fs.existsSync(filePath)) return null;
  return {
    path: filePath,
    fileName: target.fileName,
    mimeType: target.fileType || 'application/octet-stream',
  };
}
