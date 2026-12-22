package sqlstore

// MySQL 8.0 / TiDB 的表, 与 SQLite 执行完全部步骤之后的表一一对应 (SQLite 第 2 步补的列与索引, 这里直接在建表语句里)。
// 每项一条语句 (驱动默认不收一次多条)。
//
// 编号、client_id、scope 等按字节限长 (VARBINARY, 逐字节比较, 与 SQLite 的 TEXT 相同); 账号的资料按字符限长
// (VARCHAR utf8mb4, 排序规则 utf8mb4_bin: 用户名的唯一约束按二进制比较, 但尾部空格不计 —— PAD SPACE, 'bob' 与 'bob '
// 算重复; SQLite 的 TEXT 计尾部空格。库生成的用户名只含字母、数字、下划线与连字符, 碰不到这个差别)。
// 时刻存 UTC 的 Unix 秒 (BIGINT)。
// 「编号不得为空」等 CHECK 约束 MySQL 8.0.16 起执行; TiDB 默认不执行 (tidb_enable_check_constraint), 列宽靠严格模式。

const mysqlTableOptions = ` DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_bin`

var mysqlRecordsTables = []string{
	`CREATE TABLE idp_auth_codes (
  id             BIGINT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
  code_hash      VARBINARY(255)  NOT NULL,
  client_id      VARBINARY(512)  NOT NULL,
  user_id        VARBINARY(128)  NOT NULL,
  redirect_uri   VARBINARY(2048) NOT NULL,
  scope          VARBINARY(255)  NOT NULL,
  nonce          VARBINARY(255)  NOT NULL DEFAULT '',
  pkce_challenge VARBINARY(128)  NOT NULL,
  expires_at     BIGINT          NOT NULL,
  consumed       TINYINT         NOT NULL DEFAULT 0,
  auth_time      BIGINT          NULL,
  resource       VARBINARY(512)  NOT NULL DEFAULT '',
  UNIQUE KEY idp_auth_codes_hash (code_hash),
  KEY idp_auth_codes_grant (user_id, client_id),
  KEY idp_auth_codes_expires (expires_at),
  CHECK (LENGTH(user_id) >= 1),
  CHECK (consumed IN (0, 1))
)` + mysqlTableOptions,
	`CREATE TABLE idp_refresh_tokens (
  id                BIGINT         NOT NULL AUTO_INCREMENT PRIMARY KEY,
  token_hash        VARBINARY(255) NOT NULL,
  family_id         VARBINARY(255) NOT NULL DEFAULT '',
  user_id           VARBINARY(128) NOT NULL,
  client_id         VARBINARY(512) NOT NULL,
  scope             VARBINARY(255) NOT NULL,
  expires_at        BIGINT         NOT NULL,
  revoked           TINYINT        NOT NULL DEFAULT 0,
  replaced_at       BIGINT         NULL,
  auth_time         BIGINT         NULL,
  family_started_at BIGINT         NULL,
  resource          VARBINARY(512) NOT NULL DEFAULT '',
  UNIQUE KEY idp_refresh_tokens_hash (token_hash),
  KEY idp_refresh_tokens_family (family_id),
  KEY idp_refresh_tokens_grant (user_id, client_id),
  KEY idp_refresh_tokens_purge (family_started_at, expires_at),
  CHECK (LENGTH(user_id) >= 1),
  CHECK (revoked IN (0, 1))
)` + mysqlTableOptions,
	`CREATE TABLE idp_pairwise_subs (
  client_id  VARBINARY(512) NOT NULL,
  sub        VARBINARY(255) NOT NULL,
  user_id    VARBINARY(128) NOT NULL,
  created_at BIGINT         NOT NULL,
  PRIMARY KEY (client_id, sub),
  KEY idp_pairwise_subs_user (user_id),
  CHECK (LENGTH(user_id) >= 1)
)` + mysqlTableOptions,
	`CREATE TABLE idp_consents (
  id         BIGINT         NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id    VARBINARY(128) NOT NULL,
  client_id  VARBINARY(512) NOT NULL,
  resource   VARBINARY(512) NOT NULL DEFAULT '',
  scope      VARBINARY(255) NOT NULL DEFAULT '',
  created_at BIGINT         NOT NULL,
  revoked_at BIGINT         NULL,
  KEY idp_consents_grant (user_id, client_id, resource),
  CHECK (LENGTH(user_id) >= 1)
)` + mysqlTableOptions,
}

var mysqlAccountsTables = []string{
	`CREATE TABLE idp_users (
  id             VARBINARY(128) NOT NULL PRIMARY KEY,
  internal_id    VARBINARY(255) NOT NULL,
  username       VARCHAR(64)    NULL,
  email          VARCHAR(255)   NULL,
  email_verified TINYINT        NOT NULL DEFAULT 0,
  name           VARCHAR(128)   NOT NULL DEFAULT '',
  avatar_url     VARCHAR(500)   NOT NULL DEFAULT '',
  enabled        TINYINT        NOT NULL DEFAULT 1,
  created_at     BIGINT         NOT NULL,
  updated_at     BIGINT         NOT NULL,
  UNIQUE KEY idp_users_internal (internal_id),
  UNIQUE KEY idp_users_username (username),
  CHECK (LENGTH(id) >= 1),
  CHECK (CHAR_LENGTH(username) >= 1),
  CHECK (email_verified IN (0, 1)),
  CHECK (enabled IN (0, 1))
)` + mysqlTableOptions,
	`CREATE TABLE idp_identities (
  id         BIGINT         NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id    VARBINARY(128) NOT NULL,
  provider   VARBINARY(255) NOT NULL,
  subject    VARBINARY(255) NOT NULL,
  email      VARCHAR(255)   NULL,
  created_at BIGINT         NOT NULL,
  UNIQUE KEY idp_identities_upstream (provider, subject),
  KEY idp_identities_user (user_id),
  CONSTRAINT idp_identities_user_fk FOREIGN KEY (user_id) REFERENCES idp_users (id) ON DELETE CASCADE
)` + mysqlTableOptions,
}
