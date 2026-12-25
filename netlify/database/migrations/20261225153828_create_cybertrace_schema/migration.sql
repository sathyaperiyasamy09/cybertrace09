CREATE TABLE "audit_logs" (
	"id" text,
	"data_mode" text DEFAULT 'production',
	"timestamp" text NOT NULL,
	"case_id" text,
	"action" text NOT NULL,
	"raw_json" text NOT NULL,
	CONSTRAINT "audit_logs_pkey" PRIMARY KEY("id","data_mode")
);
--> statement-breakpoint
CREATE TABLE "blacklist" (
	"id" text,
	"data_mode" text DEFAULT 'production',
	"indicator" text NOT NULL,
	"raw_json" text NOT NULL,
	CONSTRAINT "blacklist_pkey" PRIMARY KEY("id","data_mode")
);
--> statement-breakpoint
CREATE TABLE "complaints" (
	"id" text,
	"data_mode" text DEFAULT 'production',
	"ncrp_ack_no" text,
	"title" text NOT NULL,
	"category" text NOT NULL,
	"complainant" text NOT NULL,
	"station" text NOT NULL,
	"amount_inr" double precision DEFAULT 0 NOT NULL,
	"status" text NOT NULL,
	"severity" text NOT NULL,
	"risk_score" double precision DEFAULT 0 NOT NULL,
	"reported_at" text NOT NULL,
	"source_file_name" text,
	"updated_at" text NOT NULL,
	"raw_json" text NOT NULL,
	CONSTRAINT "complaints_pkey" PRIMARY KEY("id","data_mode")
);
--> statement-breakpoint
CREATE TABLE "domain_cache" (
	"domain" text PRIMARY KEY,
	"cached_at" text NOT NULL,
	"raw_json" text NOT NULL
);
--> statement-breakpoint
CREATE TABLE "domains" (
	"id" text,
	"data_mode" text DEFAULT 'production',
	"domain" text NOT NULL,
	"ip_address" text,
	"last_queried" text NOT NULL,
	"raw_json" text NOT NULL,
	CONSTRAINT "domains_pkey" PRIMARY KEY("id","data_mode")
);
--> statement-breakpoint
CREATE TABLE "evidence" (
	"id" text,
	"data_mode" text DEFAULT 'production',
	"case_id" text NOT NULL,
	"investigation_id" text,
	"sha256" text NOT NULL,
	"stored_file_name" text,
	"collected_at" text NOT NULL,
	"raw_json" text NOT NULL,
	CONSTRAINT "evidence_pkey" PRIMARY KEY("id","data_mode")
);
--> statement-breakpoint
CREATE TABLE "indicators" (
	"id" text,
	"data_mode" text DEFAULT 'production',
	"case_id" text NOT NULL,
	"type" text NOT NULL,
	"value" text NOT NULL,
	"source" text NOT NULL,
	"first_seen" text NOT NULL,
	"raw_json" text NOT NULL,
	CONSTRAINT "indicators_pkey" PRIMARY KEY("id","data_mode")
);
--> statement-breakpoint
CREATE TABLE "inspections" (
	"id" text,
	"data_mode" text DEFAULT 'production',
	"case_id" text NOT NULL,
	"url" text NOT NULL,
	"inspected_at" text NOT NULL,
	"raw_json" text NOT NULL,
	CONSTRAINT "inspections_pkey" PRIMARY KEY("id","data_mode")
);
--> statement-breakpoint
CREATE TABLE "investigator_profiles" (
	"id" text PRIMARY KEY,
	"is_active" integer DEFAULT 1 NOT NULL,
	"updated_at" text NOT NULL,
	"raw_json" text NOT NULL
);
--> statement-breakpoint
CREATE TABLE "jobs" (
	"job_id" text,
	"data_mode" text DEFAULT 'production',
	"case_id" text NOT NULL,
	"status" text NOT NULL,
	"updated_at" text NOT NULL,
	"raw_json" text NOT NULL,
	CONSTRAINT "jobs_pkey" PRIMARY KEY("job_id","data_mode")
);
--> statement-breakpoint
CREATE TABLE "meta" (
	"key" text PRIMARY KEY,
	"value" text NOT NULL
);
--> statement-breakpoint
CREATE TABLE "monitoring_sites" (
	"id" text,
	"data_mode" text DEFAULT 'production',
	"case_id" text NOT NULL,
	"domain" text NOT NULL,
	"raw_json" text NOT NULL,
	CONSTRAINT "monitoring_sites_pkey" PRIMARY KEY("id","data_mode")
);
--> statement-breakpoint
CREATE TABLE "notices" (
	"id" text,
	"data_mode" text DEFAULT 'production',
	"case_id" text NOT NULL,
	"updated_at" text NOT NULL,
	"raw_json" text NOT NULL,
	CONSTRAINT "notices_pkey" PRIMARY KEY("id","data_mode")
);
--> statement-breakpoint
CREATE TABLE "risk_assessments" (
	"case_id" text,
	"data_mode" text DEFAULT 'production',
	"updated_at" text NOT NULL,
	"raw_json" text NOT NULL,
	CONSTRAINT "risk_assessments_pkey" PRIMARY KEY("case_id","data_mode")
);
--> statement-breakpoint
CREATE INDEX "idx_indicators_mode_case" ON "indicators" ("data_mode","case_id");