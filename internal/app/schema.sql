CREATE TABLE IF NOT EXISTS accounts (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csu_username  TEXT NOT NULL,
  password_enc  TEXT NOT NULL,
  enabled       INTEGER NOT NULL DEFAULT 1,
  jd            REAL,
  wd            REAL,
  dkdz          TEXT NOT NULL DEFAULT '',
  casual        TEXT,
  token         TEXT,
  cookies       TEXT,
  token_at      TEXT,
  last_run_at   TEXT,
  last_status   TEXT,
  last_message  TEXT,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  auth_error    TEXT NOT NULL DEFAULT '',
  lx            TEXT NOT NULL DEFAULT '',
  checkin_start      TEXT,
  checkin_end        TEXT,
  not_before        TEXT,
  UNIQUE(user_id, csu_username)
);
CREATE TABLE IF NOT EXISTS login_codes (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  email       TEXT NOT NULL,
  code_hash   TEXT NOT NULL,
  expires_at  TEXT NOT NULL,
  used        INTEGER NOT NULL DEFAULT 0,
  attempts    INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  run_at     TEXT NOT NULL,
  trigger    TEXT NOT NULL,
  status     TEXT NOT NULL,
  message    TEXT,
  dksj       TEXT
);
CREATE TABLE IF NOT EXISTS verifications (
  account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  run_at     TEXT NOT NULL,
  trigger    TEXT NOT NULL,
  next_at    TEXT NOT NULL,
  rounds     INTEGER NOT NULL DEFAULT 0,
  dklb       TEXT NOT NULL DEFAULT 'PA',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scheduler_lease (
  id           INTEGER PRIMARY KEY CHECK (id = 1),
  owner        TEXT NOT NULL,
  heartbeat_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS credential_notices (
  account_id INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  attempts   INTEGER NOT NULL DEFAULT 0,
  next_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS schedule_notices (
  account_id    INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  not_before    TEXT NOT NULL,
  checkin_start TEXT NOT NULL,
  checkin_end   TEXT NOT NULL,
  attempts      INTEGER NOT NULL DEFAULT 0,
  next_at       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash  TEXT PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at  TEXT NOT NULL,
  expires_at  TEXT NOT NULL,
  user_agent  TEXT
);
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  email         TEXT NOT NULL UNIQUE, -- Go 版：登录用户名（沿用 email 列名以兼容旧库）
  created_at    TEXT NOT NULL,
  last_login_at TEXT,
  password_hash TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_accounts_auth_error ON accounts(auth_error);
CREATE INDEX IF NOT EXISTS idx_accounts_username ON accounts(csu_username);
CREATE INDEX IF NOT EXISTS idx_codes_email ON login_codes(email, id DESC);
CREATE INDEX IF NOT EXISTS idx_records_account ON records(account_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_records_account_run ON records(account_id, run_at);
CREATE INDEX IF NOT EXISTS idx_verifications_next ON verifications(next_at);
CREATE TRIGGER IF NOT EXISTS trg_accounts_unique_username
BEFORE INSERT ON accounts
WHEN EXISTS (SELECT 1 FROM accounts WHERE csu_username = NEW.csu_username)
BEGIN
  SELECT RAISE(ABORT, 'accounts.csu_username already bound');
END;

CREATE TRIGGER IF NOT EXISTS trg_accounts_unique_username_update
BEFORE UPDATE OF csu_username ON accounts
WHEN NEW.csu_username != OLD.csu_username
 AND EXISTS (SELECT 1 FROM accounts WHERE csu_username = NEW.csu_username)
BEGIN
  SELECT RAISE(ABORT, 'accounts.csu_username already bound');
END;

-- Go 移植新增：注册码、注册码使用记录、管理后台事件日志（旧库缺这些表时自动补建）
CREATE TABLE IF NOT EXISTS register_codes (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  code        TEXT NOT NULL UNIQUE,
  note        TEXT NOT NULL DEFAULT '',
  max_uses    INTEGER NOT NULL DEFAULT 1,
  used_count  INTEGER NOT NULL DEFAULT 0,
  expires_at  TEXT,
  revoked     INTEGER NOT NULL DEFAULT 0,
  created_by  TEXT NOT NULL DEFAULT '',
  created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS register_code_uses (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  code_id   INTEGER NOT NULL REFERENCES register_codes(id) ON DELETE CASCADE,
  user_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
  email     TEXT NOT NULL,
  ip        TEXT NOT NULL DEFAULT '',
  used_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS event_logs (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  t         TEXT NOT NULL,
  local_at  TEXT NOT NULL DEFAULT '',
  level     TEXT NOT NULL,
  event     TEXT NOT NULL,
  fields    TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_register_code_uses_user ON register_code_uses(user_id);
CREATE INDEX IF NOT EXISTS idx_event_logs_event ON event_logs(event, id DESC);
CREATE INDEX IF NOT EXISTS idx_event_logs_local ON event_logs(local_at);