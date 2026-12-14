SELECT pg_advisory_xact_lock(721017120);

-- NULL in historical snapshots means the impact was not bounded.
ALTER TABLE catalog_snapshots ADD COLUMN IF NOT EXISTS restricted_tools text[];

CREATE TABLE IF NOT EXISTS runtime_image_scans (
  id bigserial PRIMARY KEY,
  runtime_id uuid NOT NULL REFERENCES mcp_runtimes(id),
  image_id text NOT NULL,
  checked_at timestamptz NOT NULL DEFAULT now(),
  result jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS runtime_image_scans_image ON runtime_image_scans(image_id, id DESC);

CREATE TABLE IF NOT EXISTS ops_suspensions (
  id bigserial PRIMARY KEY,
  server_id text NOT NULL REFERENCES mcp_servers(id),
  source text NOT NULL,
  reason text NOT NULL,
  evidence jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  resumed_at timestamptz,
  resumed_by text,
  resume_note text
);
CREATE UNIQUE INDEX IF NOT EXISTS ops_suspensions_active ON ops_suspensions(server_id) WHERE resumed_at IS NULL;

-- An administrator stops one employee's use of one MCP server; the console account stays. The row is
-- state (resuming fills the resume columns); who did it and when is the approval_events record
-- written in the same transaction.
CREATE TABLE IF NOT EXISTS user_server_suspensions (
  id bigserial PRIMARY KEY,
  user_token text NOT NULL,
  server_id text NOT NULL REFERENCES mcp_servers(id),
  reason text NOT NULL,
  suspended_by text NOT NULL,
  suspended_at timestamptz NOT NULL DEFAULT now(),
  resumed_at timestamptz,
  resumed_by text,
  resume_note text
);
CREATE UNIQUE INDEX IF NOT EXISTS user_server_suspensions_active
  ON user_server_suspensions(user_token, server_id) WHERE resumed_at IS NULL;
ALTER TABLE user_server_suspensions ADD COLUMN IF NOT EXISTS expires_at timestamptz;

CREATE TABLE IF NOT EXISTS alert_self_tests (
  id bigserial PRIMARY KEY,
  policy_hash text NOT NULL,
  synthetic boolean NOT NULL DEFAULT true CHECK (synthetic),
  passed boolean NOT NULL,
  results jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ops_alerts (
  id bigserial PRIMARY KEY,
  kind text NOT NULL,
  origin text NOT NULL,
  origin_id text NOT NULL,
  synthetic boolean NOT NULL,
  evidence jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (kind,origin,origin_id,synthetic)
);

CREATE TABLE IF NOT EXISTS disposal_blocks (
  kind text NOT NULL,
  subject text NOT NULL,
  server_id text NOT NULL DEFAULT '',
  detail jsonb NOT NULL,
  PRIMARY KEY (kind, subject, server_id)
);

-- POL-O-18: who is told about an alert, and whether the tell reached them. An alert stays
-- "not acknowledged" until an administrator confirms it in the console.
ALTER TABLE ops_alerts ADD COLUMN IF NOT EXISTS acked_at timestamptz;
ALTER TABLE ops_alerts ADD COLUMN IF NOT EXISTS acked_by text;
-- Set only for alerts that describe a condition that can end (a PC stopped reporting, then resumed or was retired).
ALTER TABLE ops_alerts ADD COLUMN IF NOT EXISTS resolved_at timestamptz;
ALTER TABLE ops_alerts ADD COLUMN IF NOT EXISTS resolved_reason text;

CREATE TABLE IF NOT EXISTS alert_recipients (
  tier text PRIMARY KEY CHECK (tier IN ('primary','secondary')),
  display_name text NOT NULL,
  webhook_url text NOT NULL,
  updated_by text,
  updated_at timestamptz NOT NULL DEFAULT now(),
  last_test_at timestamptz,
  last_test_ok boolean
);

CREATE TABLE IF NOT EXISTS alert_deliveries (
  id bigserial PRIMARY KEY,
  alert_id bigint NOT NULL REFERENCES ops_alerts(id) ON DELETE CASCADE,
  tier text NOT NULL CHECK (tier IN ('primary','secondary')),
  reason text NOT NULL CHECK (reason IN ('new','delivery-failed','unacknowledged')),
  attempts integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz,
  failed_at timestamptz,
  last_error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (alert_id, tier)
);
CREATE INDEX IF NOT EXISTS alert_deliveries_due ON alert_deliveries(next_attempt_at, id)
  WHERE delivered_at IS NULL AND failed_at IS NULL;

-- POL-O-07: one row per periodic check run, per server checked, and per vulnerability found.
CREATE TABLE IF NOT EXISTS vuln_scan_runs (
  id bigserial PRIMARY KEY,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  targets integer NOT NULL DEFAULT 0,
  failed integer NOT NULL DEFAULT 0,
  unconfirmed integer NOT NULL DEFAULT 0,
  complete boolean NOT NULL DEFAULT false,
  kev_ok boolean
);

CREATE TABLE IF NOT EXISTS vuln_server_checks (
  run_id bigint NOT NULL REFERENCES vuln_scan_runs(id) ON DELETE CASCADE,
  server_id text NOT NULL REFERENCES mcp_servers(id),
  status text NOT NULL CHECK (status IN ('checked','unconfirmed')),
  reason text,
  components integer NOT NULL DEFAULT 0,
  exposed boolean,
  checked_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (run_id, server_id)
);

CREATE TABLE IF NOT EXISTS vuln_findings (
  id bigserial PRIMARY KEY,
  run_id bigint NOT NULL REFERENCES vuln_scan_runs(id) ON DELETE CASCADE,
  server_id text NOT NULL REFERENCES mcp_servers(id),
  package text NOT NULL,
  version text NOT NULL,
  vuln_id text NOT NULL,
  aliases text[] NOT NULL DEFAULT '{}',
  severity text CHECK (severity IN ('critical','high','medium','low')),
  exploited boolean,
  exposed boolean,
  affected_versions text,
  checked_at timestamptz NOT NULL DEFAULT now(),
  confirmed boolean NOT NULL,
  missing text[] NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS vuln_findings_run ON vuln_findings(run_id, server_id);

-- MCP policy scorecard, one row per server per day, so the console can show how the score moved.
CREATE TABLE IF NOT EXISTS mcp_scorecard_daily (
  server_id text NOT NULL,
  day date NOT NULL,
  score integer NOT NULL,
  passed integer NOT NULL,
  watch integer NOT NULL,
  failed integer NOT NULL,
  level text NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (server_id, day)
);

-- Organisation units (flat, one per account). Permission is decided by the unit's id; the name is for display,
-- and each record keeps the id and name it had when it was written.
CREATE TABLE IF NOT EXISTS org_units (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL CHECK (char_length(name) BETWEEN 2 AND 80),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired')),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS org_units_active_name ON org_units(lower(name)) WHERE status = 'active';
ALTER TABLE principals ADD COLUMN IF NOT EXISTS org_unit_id uuid REFERENCES org_units(id);
CREATE INDEX IF NOT EXISTS principals_org_unit_idx ON principals(org_unit_id);
-- The organisations an approval is for. The final dispatch check and local runs read this, not the registry
-- file, so moving a person out of a unit stops their next call at once.
CREATE TABLE IF NOT EXISTS server_org_audiences (
  server_id text NOT NULL,
  org_unit_id uuid NOT NULL REFERENCES org_units(id),
  PRIMARY KEY (server_id, org_unit_id)
);
-- An administrator stops one organisation's use of one server; new members are covered as they join.
CREATE TABLE IF NOT EXISTS org_server_suspensions (
  id bigserial PRIMARY KEY,
  org_unit_id uuid NOT NULL REFERENCES org_units(id),
  server_id text NOT NULL REFERENCES mcp_servers(id),
  reason text NOT NULL,
  suspended_by text NOT NULL,
  suspended_at timestamptz NOT NULL DEFAULT now(),
  resumed_at timestamptz,
  resumed_by text,
  resume_note text
);
CREATE UNIQUE INDEX IF NOT EXISTS org_server_suspensions_active
  ON org_server_suspensions(org_unit_id, server_id) WHERE resumed_at IS NULL;
DO $$ BEGIN
  IF to_regclass('account_invitations') IS NOT NULL THEN
    ALTER TABLE account_invitations ADD COLUMN IF NOT EXISTS org_unit_id uuid REFERENCES org_units(id);
    ALTER TABLE account_invitations ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'employee';
  END IF;
END $$;

-- Taking back what a unit move ended (MCP sessions, call approvals not yet used). Written in the move's own
-- transaction; the gateway works through it right after the move and on every refresh, deciding from the person's
-- permissions at that moment, so a failed request is retried and a move back is not undone.
CREATE TABLE IF NOT EXISTS org_revocations (
  id bigserial PRIMARY KEY,
  token text NOT NULL,
  from_org uuid,
  to_org uuid,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  done_at timestamptz,
  result jsonb
);
CREATE INDEX IF NOT EXISTS org_revocations_open_idx ON org_revocations(id) WHERE done_at IS NULL;
