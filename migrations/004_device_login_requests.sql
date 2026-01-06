CREATE TABLE IF NOT EXISTS device_login_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired','consumed')),
  user_id UUID NULL,
  device_id TEXT NULL,
  ip TEXT NULL,
  user_agent TEXT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  approved_at TIMESTAMPTZ NULL,
  consumed_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_dlr_pending_expires ON device_login_requests(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_dlr_code_hash ON device_login_requests(code_hash);
