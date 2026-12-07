/*
# Create Sentinel security layer tables

1. New Tables
- `scan_logs`: every security scan run through the gateway.
  - `id` (uuid, primary key)
  - `input` (text) the text that was scanned (truncated for storage)
  - `verdict` (text) 'allow' | 'block' | 'sanitize' — the gateway's decision
  - `risk_score` (numeric) 0-100 overall risk score from the engine
  - `findings` (jsonb) array of detection findings (category, severity, confidence, matched patterns, position)
  - `redacted_output` (text) sanitized version of the input after masking
  - `latency_ms` (integer) detection engine latency in milliseconds
  - `source` (text) 'console' (manual scan) or 'benchmark' (red-team run)
  - `created_at` (timestamp)
- `benchmark_runs`: one row per red-team benchmark execution.
  - `id` (uuid, primary key)
  - `label` (text) human-given name for the run
  - `config` (jsonb) engine configuration used (thresholds, toggles)
  - `summary` (jsonb) aggregate results: counts per category, per-verdict metrics, precision, recall, f1
  - `results` (jsonb) per-case detail: expected vs actual verdict per test case
  - `created_at` (timestamp)
2. Security
- Enable RLS on both tables.
- Grant SELECT, INSERT, DELETE to anon + authenticated (single-tenant, no sign-in).
- Policies allow anon + authenticated full CRUD since data is shared workspace data.
*/

CREATE TABLE IF NOT EXISTS scan_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  input text NOT NULL,
  verdict text NOT NULL,
  risk_score numeric NOT NULL,
  findings jsonb NOT NULL DEFAULT '[]'::jsonb,
  redacted_output text,
  latency_ms integer NOT NULL DEFAULT 0,
  source text NOT NULL DEFAULT 'console',
  created_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS benchmark_runs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  label text NOT NULL,
  config jsonb NOT NULL DEFAULT '{}'::jsonb,
  summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  results jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz DEFAULT now()
);

ALTER TABLE scan_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE benchmark_runs ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, DELETE ON scan_logs TO anon, authenticated;
GRANT SELECT, INSERT, DELETE ON benchmark_runs TO anon, authenticated;

DROP POLICY IF EXISTS "anon_select_scan_logs" ON scan_logs;
CREATE POLICY "anon_select_scan_logs" ON scan_logs
  FOR SELECT TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_scan_logs" ON scan_logs;
CREATE POLICY "anon_insert_scan_logs" ON scan_logs
  FOR INSERT TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_scan_logs" ON scan_logs;
CREATE POLICY "anon_delete_scan_logs" ON scan_logs
  FOR DELETE TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_select_benchmark_runs" ON benchmark_runs;
CREATE POLICY "anon_select_benchmark_runs" ON benchmark_runs
  FOR SELECT TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_benchmark_runs" ON benchmark_runs;
CREATE POLICY "anon_insert_benchmark_runs" ON benchmark_runs
  FOR INSERT TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_benchmark_runs" ON benchmark_runs;
CREATE POLICY "anon_delete_benchmark_runs" ON benchmark_runs
  FOR DELETE TO anon, authenticated USING (true);
