import ExcelJS from 'exceljs';
import type { ConsolidatedIntelligenceRecord } from '../src/types/cybertrace';
import { normalizeNcrpRecord, type NormalizedNcrpRow } from '../src/utils/intelligence';

export interface NcrpParseResult {
  fileName: string;
  format: 'xlsx' | 'csv' | 'json';
  totalRows: number;
  validRows: number;
  skippedRows: number;
  missingFieldCounts: Record<string, number>;
  errors: string[];
  rows: NormalizedNcrpRow[];
}

export async function parseNcrpUpload(params: {
  fileName: string;
  contentBase64: string;
}): Promise<NcrpParseResult> {
  const buf = Buffer.from(params.contentBase64, 'base64');
  if (buf.length === 0) throw new Error('Uploaded file is empty.');
  if (buf.length > 8 * 1024 * 1024) throw new Error('NCRP upload exceeds 8 MB limit.');

  const lowerName = params.fileName.toLowerCase();
  const rawObjects: Array<Record<string, unknown>> = [];
  const errors: string[] = [];
  let format: 'xlsx' | 'csv' | 'json' = 'csv';

  if (lowerName.endsWith('.xlsx')) {
    format = 'xlsx';
    const workbook = new ExcelJS.Workbook();
    const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    await workbook.xlsx.load(ab as ArrayBuffer);
    const sheet = workbook.worksheets[0];
    if (!sheet || sheet.rowCount < 2) {
      throw new Error('Spreadsheet must include a header row and at least one complaint row.');
    }
    const headers: string[] = [];
    sheet.getRow(1).eachCell({ includeEmpty: true }, (cell, colNumber) => {
      headers[colNumber] = String(cell.value ?? '').trim();
    });
    if (headers.filter(Boolean).length === 0) {
      throw new Error('Spreadsheet header row is empty.');
    }
    for (let r = 2; r <= Math.min(sheet.rowCount, 501); r++) {
      const rowObj: Record<string, unknown> = {};
      let hasData = false;
      sheet.getRow(r).eachCell({ includeEmpty: false }, (cell, colNumber) => {
        const h = headers[colNumber];
        if (!h) return;
        const v =
          cell.text ||
          (typeof cell.value === 'object' && cell.value && 'result' in cell.value
            ? String((cell.value as { result: unknown }).result)
            : String(cell.value ?? ''));
        if (v.trim()) {
          hasData = true;
          rowObj[h] = v.trim();
        }
      });
      if (hasData) rawObjects.push(rowObj);
    }
  } else if (lowerName.endsWith('.csv')) {
    format = 'csv';
    const text = buf.toString('utf8');
    const lines = parseCsvLines(text);
    if (lines.length < 2) {
      throw new Error('CSV must include a header row and at least one complaint row.');
    }
    const headers = lines[0].map((h) => h.trim());
    if (headers.filter(Boolean).length === 0) {
      throw new Error('CSV header row is empty.');
    }
    for (let r = 1; r < Math.min(lines.length, 501); r++) {
      const rowObj: Record<string, unknown> = {};
      let hasData = false;
      for (let c = 0; c < headers.length; c++) {
        const h = headers[c];
        if (!h) continue;
        const val = (lines[r][c] || '').trim();
        if (val) {
          hasData = true;
          rowObj[h] = val;
        }
      }
      if (hasData) rawObjects.push(rowObj);
    }
  } else if (lowerName.endsWith('.json')) {
    format = 'json';
    const parsed = JSON.parse(buf.toString('utf8'));
    const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.complaints) ? parsed.complaints : null;
    if (!list) {
      throw new Error('JSON file must be an array of complaint objects or an object with a "complaints" array.');
    }
    for (const item of list.slice(0, 500)) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        rawObjects.push(item as Record<string, unknown>);
      } else {
        errors.push('Skipped non-object entry inside JSON array.');
      }
    }
  } else {
    throw new Error('Unsupported format. Please upload an .xlsx, .csv, or .json NCRP complaint export.');
  }

  const normalized: NormalizedNcrpRow[] = [];
  const missingFieldCounts: Record<string, number> = {};
  let skippedRows = 0;

  for (let i = 0; i < rawObjects.length; i++) {
    const rec = normalizeNcrpRecord(rawObjects[i], i + 1);
    if (!rec.ncrpAckNo && !rec.crimeAdditionalInfo && !rec.suspectDetails && !rec.narrative) {
      skippedRows++;
      errors.push(`Row ${i + 1}: Missing Acknowledgement No, Crime Additional Information, and Suspect Details.`);
      continue;
    }
    for (const mf of rec.missingFields) {
      missingFieldCounts[mf] = (missingFieldCounts[mf] || 0) + 1;
    }
    normalized.push(rec);
  }

  if (normalized.length === 0) {
    throw new Error('No valid complaint rows found in uploaded file. Ensure headers include NCRP fields.');
  }

  return {
    fileName: params.fileName,
    format,
    totalRows: rawObjects.length,
    validRows: normalized.length,
    skippedRows,
    missingFieldCounts,
    errors,
    rows: normalized,
  };
}

function parseCsvLines(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\n' || (ch === '\r' && next === '\n')) {
      row.push(field);
      if (row.some((c) => c.trim().length > 0)) rows.push(row);
      row = [];
      field = '';
      if (ch === '\r') i++;
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    if (row.some((c) => c.trim().length > 0)) rows.push(row);
  }
  return rows;
}

function safeCell(val: unknown): string {
  const s = String(val ?? '');
  return /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
}

export async function buildConsolidatedXlsxBuffer(
  records: ConsolidatedIntelligenceRecord[]
): Promise<Buffer> {
  const workbook = new ExcelJS.Workbook();
  workbook.creator = 'CYBERTRACE';
  workbook.created = new Date();

  const sheet = workbook.addWorksheet('Consolidated Intelligence');
  sheet.columns = [
    { header: 'Domain', key: 'domain', width: 28 },
    { header: 'Primary URL', key: 'url', width: 38 },
    { header: 'Associated Complaints', key: 'associatedComplaints', width: 24 },
    { header: 'Blacklist Status', key: 'blacklistStatus', width: 20 },
    { header: 'Blacklist Source', key: 'blacklistSource', width: 28 },
    { header: 'Domain Intelligence', key: 'domainIntelSummary', width: 42 },
    { header: 'Payment Methods', key: 'paymentMethods', width: 22 },
    { header: 'Payment Gateways', key: 'paymentGateways', width: 22 },
    { header: 'Payment IDs', key: 'paymentIds', width: 28 },
    { header: 'Payment Risk Score', key: 'paymentRiskScore', width: 16 },
    { header: 'Website Classification', key: 'websiteClassification', width: 28 },
    { header: 'Red Flags', key: 'redFlags', width: 38 },
    { header: 'Overall Risk Score', key: 'overallRiskScore', width: 16 },
    { header: 'Risk Severity', key: 'riskSeverity', width: 14 },
    { header: 'Infrastructure Links', key: 'infrastructureLinks', width: 42 },
    { header: 'Evidence Refs', key: 'evidenceRefs', width: 28 },
    { header: 'SHA-256 Hashes', key: 'sha256Hashes', width: 44 },
    { header: 'Human Verification', key: 'humanVerification', width: 22 },
    { header: 'Monitoring Checks', key: 'monitoringHistoryCount', width: 16 },
    { header: 'Latest Monitoring Status', key: 'latestMonitoringStatus', width: 30 },
  ];

  sheet.getRow(1).font = { bold: true, color: { argb: 'FFFFFFFF' } };
  sheet.getRow(1).fill = {
    type: 'pattern',
    pattern: 'solid',
    fgColor: { argb: 'FF183153' },
  };

  for (const r of records) {
    sheet.addRow({
      domain: safeCell(r.domain),
      url: safeCell(r.url),
      associatedComplaints: safeCell(r.associatedComplaints.join(', ')),
      blacklistStatus: safeCell(r.blacklistStatus),
      blacklistSource: safeCell(r.blacklistSource),
      domainIntelSummary: safeCell(r.domainIntelSummary),
      paymentMethods: safeCell(r.paymentMethods.join(', ')),
      paymentGateways: safeCell(r.paymentGateways.join(', ')),
      paymentIds: safeCell(r.paymentIds.join(', ')),
      paymentRiskScore: r.paymentRiskScore,
      websiteClassification: safeCell(r.websiteClassification),
      redFlags: safeCell(r.redFlags.join('; ')),
      overallRiskScore: r.overallRiskScore,
      riskSeverity: safeCell(r.riskSeverity),
      infrastructureLinks: safeCell(r.infrastructureLinks.join('; ')),
      evidenceRefs: safeCell(r.evidenceRefs.join('; ')),
      sha256Hashes: safeCell(r.sha256Hashes.join('; ')),
      humanVerification: safeCell(r.humanVerification),
      monitoringHistoryCount: r.monitoringHistoryCount,
      latestMonitoringStatus: safeCell(r.latestMonitoringStatus),
    });
  }

  const out = await workbook.xlsx.writeBuffer();
  return Buffer.from(out);
}
