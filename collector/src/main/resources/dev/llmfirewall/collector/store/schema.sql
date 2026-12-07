-- llm-firewall SQLite schema, version 1. Statements end with ';' at the end of a line.
-- The file is 0600. The database never holds raw request/response content, and
-- findings hold only masked previews and PII-masked excerpts.
-- Times are unix epoch milliseconds (UTC).

CREATE TABLE IF NOT EXISTS schema_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  id                  TEXT    PRIMARY KEY,               -- UUID
  occurred_at         INTEGER NOT NULL,
  type                TEXT    NOT NULL CHECK (type IN ('MESSAGE_SENT','REPLY_RECEIVED','FILE_UPLOADED','OTHER')),
  client_path         TEXT    NOT NULL CHECK (client_path IN ('UI','CLAUDE_CODE','VM','UNKNOWN')),
  host                TEXT    NOT NULL,
  method              TEXT    NOT NULL,
  path_template       TEXT    NOT NULL,                  -- never the raw path or query
  org_id              TEXT,
  conversation_id     TEXT,
  model               TEXT,
  status              INTEGER NOT NULL DEFAULT 0,
  request_bytes       INTEGER NOT NULL DEFAULT 0,
  response_bytes      INTEGER NOT NULL DEFAULT 0,
  request_truncated   INTEGER NOT NULL DEFAULT 0 CHECK (request_truncated IN (0,1)),
  response_truncated  INTEGER NOT NULL DEFAULT 0 CHECK (response_truncated IN (0,1)),
  file_types          TEXT,                              -- comma-separated types, never file names
  file_bytes          INTEGER NOT NULL DEFAULT 0,
  adapter_id          TEXT    NOT NULL,                  -- id@version
  proxy_instance_id   TEXT    NOT NULL,
  capture_id          INTEGER NOT NULL,
  connection_id       INTEGER NOT NULL,
  exchange_index      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS events_occurred_at   ON events (occurred_at);
CREATE INDEX IF NOT EXISTS events_conversation  ON events (conversation_id, occurred_at);
CREATE INDEX IF NOT EXISTS events_capture       ON events (proxy_instance_id, capture_id);

CREATE TABLE IF NOT EXISTS findings (
  id                TEXT    PRIMARY KEY,                 -- UUID
  event_id          TEXT    NOT NULL REFERENCES events (id) ON DELETE CASCADE,
  created_at        INTEGER NOT NULL,
  category          TEXT    NOT NULL CHECK (category IN ('PII','INJECTION','EXFIL')),
  detector          TEXT    NOT NULL,
  detector_version  INTEGER NOT NULL,
  subtype           TEXT    NOT NULL,
  source            TEXT    NOT NULL CHECK (source IN ('USER_TYPED','ATTACHMENT','TOOL_RESULT',
                                                       'SERVER_TOOL_RESULT','MODEL_OUTPUT','UNKNOWN',
                                                       'TELEMETRY')),
  location          TEXT    NOT NULL,
  score             REAL    NOT NULL CHECK (score >= 0.0 AND score <= 1.0),
  masked_preview    TEXT,
  excerpt           TEXT    CHECK (excerpt IS NULL OR length(excerpt) <= 200),
  content_sha256    TEXT    CHECK (content_sha256 IS NULL OR length(content_sha256) = 64),
  -- Category invariants (see Finding.java).
  CHECK (category <> 'PII'       OR (masked_preview IS NOT NULL AND excerpt IS NULL AND content_sha256 IS NULL)),
  CHECK (category <> 'INJECTION' OR (masked_preview IS NULL AND excerpt IS NOT NULL AND content_sha256 IS NOT NULL)),
  CHECK (category <> 'EXFIL'     OR (masked_preview IS NOT NULL AND excerpt IS NULL AND content_sha256 IS NULL)),
  -- Injection is never reported on text the user typed.
  CHECK (category <> 'INJECTION' OR source <> 'USER_TYPED')
);
CREATE INDEX IF NOT EXISTS findings_event    ON findings (event_id);
CREATE INDEX IF NOT EXISTS findings_category ON findings (category, created_at);
CREATE INDEX IF NOT EXISTS findings_hash     ON findings (content_sha256) WHERE content_sha256 IS NOT NULL;

-- Daily coverage counters. `dimension` is content-free (a host, path template, adapter
-- and JSON key path, detector name, or proxy instance), or '' if there is none.
CREATE TABLE IF NOT EXISTS coverage_counters (
  day        TEXT    NOT NULL,                           -- YYYY-MM-DD, local time
  metric     TEXT    NOT NULL,
  dimension  TEXT    NOT NULL DEFAULT '',
  value      INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, metric, dimension)
);
