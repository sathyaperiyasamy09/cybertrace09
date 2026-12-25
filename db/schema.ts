import { doublePrecision, index, integer, pgTable, primaryKey, text } from "drizzle-orm/pg-core";

export const complaints = pgTable("complaints", {
  id: text("id").notNull(),
  dataMode: text("data_mode").notNull().default("production"),
  ncrpAckNo: text("ncrp_ack_no"),
  title: text("title").notNull(),
  category: text("category").notNull(),
  complainant: text("complainant").notNull(),
  station: text("station").notNull(),
  amountInr: doublePrecision("amount_inr").notNull().default(0),
  status: text("status").notNull(),
  severity: text("severity").notNull(),
  riskScore: doublePrecision("risk_score").notNull().default(0),
  reportedAt: text("reported_at").notNull(),
  sourceFileName: text("source_file_name"),
  updatedAt: text("updated_at").notNull(),
  rawJson: text("raw_json").notNull(),
}, (table) => [
  primaryKey({ columns: [table.id, table.dataMode] }),
]);

export const indicators = pgTable("indicators", {
  id: text("id").notNull(),
  dataMode: text("data_mode").notNull().default("production"),
  caseId: text("case_id").notNull(),
  type: text("type").notNull(),
  value: text("value").notNull(),
  source: text("source").notNull(),
  firstSeen: text("first_seen").notNull(),
  rawJson: text("raw_json").notNull(),
}, (table) => [
  primaryKey({ columns: [table.id, table.dataMode] }),
  index("idx_indicators_mode_case").on(table.dataMode, table.caseId),
]);

export const domains = pgTable("domains", {
  id: text("id").notNull(),
  dataMode: text("data_mode").notNull().default("production"),
  domain: text("domain").notNull(),
  ipAddress: text("ip_address"),
  lastQueried: text("last_queried").notNull(),
  rawJson: text("raw_json").notNull(),
}, (table) => [
  primaryKey({ columns: [table.id, table.dataMode] }),
]);

export const inspections = pgTable("inspections", {
  id: text("id").notNull(),
  dataMode: text("data_mode").notNull().default("production"),
  caseId: text("case_id").notNull(),
  url: text("url").notNull(),
  inspectedAt: text("inspected_at").notNull(),
  rawJson: text("raw_json").notNull(),
}, (table) => [
  primaryKey({ columns: [table.id, table.dataMode] }),
]);

export const riskAssessments = pgTable("risk_assessments", {
  caseId: text("case_id").notNull(),
  dataMode: text("data_mode").notNull().default("production"),
  updatedAt: text("updated_at").notNull(),
  rawJson: text("raw_json").notNull(),
}, (table) => [
  primaryKey({ columns: [table.caseId, table.dataMode] }),
]);

export const evidence = pgTable("evidence", {
  id: text("id").notNull(),
  dataMode: text("data_mode").notNull().default("production"),
  caseId: text("case_id").notNull(),
  investigationId: text("investigation_id"),
  sha256: text("sha256").notNull(),
  storedFileName: text("stored_file_name"),
  collectedAt: text("collected_at").notNull(),
  rawJson: text("raw_json").notNull(),
}, (table) => [
  primaryKey({ columns: [table.id, table.dataMode] }),
]);

export const notices = pgTable("notices", {
  id: text("id").notNull(),
  dataMode: text("data_mode").notNull().default("production"),
  caseId: text("case_id").notNull(),
  updatedAt: text("updated_at").notNull(),
  rawJson: text("raw_json").notNull(),
}, (table) => [
  primaryKey({ columns: [table.id, table.dataMode] }),
]);

export const monitoringSites = pgTable("monitoring_sites", {
  id: text("id").notNull(),
  dataMode: text("data_mode").notNull().default("production"),
  caseId: text("case_id").notNull(),
  domain: text("domain").notNull(),
  rawJson: text("raw_json").notNull(),
}, (table) => [
  primaryKey({ columns: [table.id, table.dataMode] }),
]);

export const blacklist = pgTable("blacklist", {
  id: text("id").notNull(),
  dataMode: text("data_mode").notNull().default("production"),
  indicator: text("indicator").notNull(),
  rawJson: text("raw_json").notNull(),
}, (table) => [
  primaryKey({ columns: [table.id, table.dataMode] }),
]);

export const jobs = pgTable("jobs", {
  jobId: text("job_id").notNull(),
  dataMode: text("data_mode").notNull().default("production"),
  caseId: text("case_id").notNull(),
  status: text("status").notNull(),
  updatedAt: text("updated_at").notNull(),
  rawJson: text("raw_json").notNull(),
}, (table) => [
  primaryKey({ columns: [table.jobId, table.dataMode] }),
]);

export const domainCache = pgTable("domain_cache", {
  domain: text("domain").primaryKey(),
  cachedAt: text("cached_at").notNull(),
  rawJson: text("raw_json").notNull(),
});

export const auditLogs = pgTable("audit_logs", {
  id: text("id").notNull(),
  dataMode: text("data_mode").notNull().default("production"),
  timestamp: text("timestamp").notNull(),
  caseId: text("case_id"),
  action: text("action").notNull(),
  rawJson: text("raw_json").notNull(),
}, (table) => [
  primaryKey({ columns: [table.id, table.dataMode] }),
]);

export const investigatorProfiles = pgTable("investigator_profiles", {
  id: text("id").primaryKey(),
  isActive: integer("is_active").notNull().default(1),
  updatedAt: text("updated_at").notNull(),
  rawJson: text("raw_json").notNull(),
});

export const meta = pgTable("meta", {
  key: text("key").primaryKey(),
  value: text("value").notNull(),
});
