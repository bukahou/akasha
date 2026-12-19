-- 协议状态的表 (sqlstore.Records): 授权码、refresh、pairwise 反查映射、同意记录。
-- SQLite 3.35 起 (语句用到 RETURNING 与 ON CONFLICT DO NOTHING)。
--
-- 由应用放进自己的迁移执行一次; 库不建表、不迁移。以后库的版本改了表结构, 会在发版说明里给出
-- 要追加的迁移语句。
--
-- 时刻一律存 UTC 的 Unix 秒 (INTEGER), 比较按整数。用户编号是应用给的不透明字符串, 原样存取。
-- 长度上限按字节 (CAST(... AS BLOB) 取 UTF-8 字节数): client_id 512 (按网址认的客户端, client_id 是网址)、
-- scope 255、用户编号 128 (account.MaxUserIDBytes)。

CREATE TABLE idp_auth_codes (
  id             INTEGER PRIMARY KEY,
  code_hash      TEXT    NOT NULL UNIQUE,                   -- 授权码明文的 SHA-256 (op.HashOpaque); 不存明文
  client_id      TEXT    NOT NULL CHECK (length(CAST(client_id AS BLOB)) <= 512),
  user_id        TEXT    NOT NULL CHECK (length(CAST(user_id AS BLOB)) BETWEEN 1 AND 128),
  redirect_uri   TEXT    NOT NULL CHECK (length(CAST(redirect_uri AS BLOB)) <= 2048),
  scope          TEXT    NOT NULL CHECK (length(CAST(scope AS BLOB)) <= 255),
  nonce          TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(nonce AS BLOB)) <= 255),
  pkce_challenge TEXT    NOT NULL CHECK (length(CAST(pkce_challenge AS BLOB)) <= 128),
  expires_at     INTEGER NOT NULL,                          -- Unix 秒
  consumed       INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
  auth_time      INTEGER,                                   -- Unix 秒; NULL = 未知
  resource       TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(resource AS BLOB)) <= 512) -- 空 = 普通登录
);
CREATE INDEX idp_auth_codes_grant ON idp_auth_codes (user_id, client_id);
CREATE INDEX idp_auth_codes_expires ON idp_auth_codes (expires_at);

CREATE TABLE idp_refresh_tokens (
  id                INTEGER PRIMARY KEY,
  token_hash        TEXT    NOT NULL UNIQUE,                -- refresh 明文的 SHA-256; 不存明文
  family_id         TEXT    NOT NULL DEFAULT '',            -- 令牌家族 = 原始授权码的 code_hash; 空 = 没有组
  user_id           TEXT    NOT NULL CHECK (length(CAST(user_id AS BLOB)) BETWEEN 1 AND 128),
  client_id         TEXT    NOT NULL CHECK (length(CAST(client_id AS BLOB)) <= 512),
  scope             TEXT    NOT NULL CHECK (length(CAST(scope AS BLOB)) <= 255),
  expires_at        INTEGER NOT NULL,
  revoked           INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
  auth_time         INTEGER,
  family_started_at INTEGER,                                -- 这条链第一次签发的时刻; 总寿命从它算
  resource          TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(resource AS BLOB)) <= 512)
);
CREATE INDEX idp_refresh_tokens_family ON idp_refresh_tokens (family_id);
CREATE INDEX idp_refresh_tokens_grant ON idp_refresh_tokens (user_id, client_id);
CREATE INDEX idp_refresh_tokens_expires ON idp_refresh_tokens (expires_at);

-- (client_id, pairwise sub) → 用户: /userinfo 靠它找回用户 (sub 是单向 HMAC, 算不回去)。不在清理之列。
CREATE TABLE idp_pairwise_subs (
  client_id  TEXT    NOT NULL CHECK (length(CAST(client_id AS BLOB)) <= 512),
  sub        TEXT    NOT NULL,
  user_id    TEXT    NOT NULL CHECK (length(CAST(user_id AS BLOB)) BETWEEN 1 AND 128),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (client_id, sub)
);

-- 同意记录: 不删行, 撤销只写 revoked_at; 再次同意新开一行。
CREATE TABLE idp_consents (
  id         INTEGER PRIMARY KEY,
  user_id    TEXT    NOT NULL CHECK (length(CAST(user_id AS BLOB)) BETWEEN 1 AND 128),
  client_id  TEXT    NOT NULL CHECK (length(CAST(client_id AS BLOB)) <= 512),
  resource   TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(resource AS BLOB)) <= 512), -- 空 = 只是登录
  scope      TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(scope AS BLOB)) <= 255),
  created_at INTEGER NOT NULL,
  revoked_at INTEGER                                        -- NULL = 仍有效
);
CREATE INDEX idp_consents_grant ON idp_consents (user_id, client_id, resource);
