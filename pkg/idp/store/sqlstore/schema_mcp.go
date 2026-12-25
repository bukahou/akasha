package sqlstore

import (
	"slices"

	"github.com/bukahou/akasha/pkg/idp/sqlschema"
)

// MCP 入口的表 (MCPRecords)。前三张与 Records 的同名表列相同 (语句共用), 另有:
//   - refresh 的行里登记着一起签出的访问令牌 (access_ 开头的四列): 都是 NULL = 没有; access_expires_at = 0 是作废了
//   - 允许的记录另存程序当时自称的名字
//   - 按 client_id 作废用的索引
//
// 索引 (user_id, client_id, resource, access_issued_at): 按用户与程序作废、按用户清除, 取「最近使用」时只读索引。

var sqliteMCPSteps = []sqlschema.Step{{
	Component: string(ComponentMCPAccess), Version: 1, Name: mcpStep1Name,
	Statements: slices.Concat([]string{sqlschema.CreateVersionTable(sqlschema.FlavorSQLite)}, sqliteMCPTables,
		[]string{sqlschema.RecordVersion(string(ComponentMCPAccess), 1)}),
}}

var mysqlMCPSteps = []sqlschema.Step{{
	Component: string(ComponentMCPAccess), Version: 1, Name: mcpStep1Name,
	Statements: slices.Concat([]string{sqlschema.CreateVersionTable(sqlschema.FlavorMySQL)}, mysqlMCPTables,
		[]string{sqlschema.RecordVersion(string(ComponentMCPAccess), 1)}),
}}

const mcpStep1Name = "MCP 入口: 停车的请求、授权码、refresh 与访问令牌、允许的记录"

var sqliteMCPTables = []string{
	`CREATE TABLE idp_mcp_requests (
  id          INTEGER PRIMARY KEY,
  handle_hash TEXT    NOT NULL UNIQUE,                   -- 句柄的 SHA-256; 不存明文
  request     TEXT    NOT NULL CHECK (length(CAST(request AS BLOB)) <= 4096),
  expires_at  INTEGER NOT NULL                           -- Unix 秒 (下同)
)`,
	`CREATE INDEX idp_mcp_requests_expires ON idp_mcp_requests (expires_at)`,
	`CREATE TABLE idp_mcp_auth_codes (
  id             INTEGER PRIMARY KEY,
  code_hash      TEXT    NOT NULL UNIQUE,
  client_id      TEXT    NOT NULL CHECK (length(CAST(client_id AS BLOB)) <= 512),
  user_id        TEXT    NOT NULL CHECK (length(CAST(user_id AS BLOB)) BETWEEN 1 AND 128),
  redirect_uri   TEXT    NOT NULL CHECK (length(CAST(redirect_uri AS BLOB)) <= 2048),
  scope          TEXT    NOT NULL CHECK (length(CAST(scope AS BLOB)) <= 255),
  nonce          TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(nonce AS BLOB)) <= 255),
  pkce_challenge TEXT    NOT NULL CHECK (length(CAST(pkce_challenge AS BLOB)) <= 128),
  expires_at     INTEGER NOT NULL,
  consumed       INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
  auth_time      INTEGER,
  resource       TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(resource AS BLOB)) <= 512)
)`,
	`CREATE INDEX idp_mcp_auth_codes_grant ON idp_mcp_auth_codes (user_id, client_id)`,
	`CREATE INDEX idp_mcp_auth_codes_client ON idp_mcp_auth_codes (client_id)`,
	`CREATE INDEX idp_mcp_auth_codes_expires ON idp_mcp_auth_codes (expires_at)`,
	`CREATE TABLE idp_mcp_refresh_tokens (
  id                INTEGER PRIMARY KEY,
  token_hash        TEXT    NOT NULL UNIQUE,
  family_id         TEXT    NOT NULL DEFAULT '',         -- 这一次连接 = 原始授权码的 code_hash
  user_id           TEXT    NOT NULL CHECK (length(CAST(user_id AS BLOB)) BETWEEN 1 AND 128),
  client_id         TEXT    NOT NULL CHECK (length(CAST(client_id AS BLOB)) <= 512),
  scope             TEXT    NOT NULL CHECK (length(CAST(scope AS BLOB)) <= 255),
  expires_at        INTEGER NOT NULL,
  revoked           INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
  replaced_at       INTEGER,                             -- 续期把它换掉的时刻
  auth_time         INTEGER,
  family_started_at INTEGER,
  resource          TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(resource AS BLOB)) <= 512),
  access_hash       TEXT    UNIQUE,                      -- 一起签出的访问令牌的 SHA-256
  access_scope      TEXT    CHECK (length(CAST(access_scope AS BLOB)) <= 255),
  access_issued_at  INTEGER,
  access_expires_at INTEGER                              -- 0 = 作废了
)`,
	`CREATE INDEX idp_mcp_refresh_tokens_family ON idp_mcp_refresh_tokens (family_id)`,
	`CREATE INDEX idp_mcp_refresh_tokens_grant ON idp_mcp_refresh_tokens (user_id, client_id, resource, access_issued_at)`,
	`CREATE INDEX idp_mcp_refresh_tokens_client ON idp_mcp_refresh_tokens (client_id)`,
	`CREATE INDEX idp_mcp_refresh_tokens_purge ON idp_mcp_refresh_tokens (family_started_at, expires_at)`,
	`CREATE TABLE idp_mcp_consents (
  id           INTEGER PRIMARY KEY,
  user_id      TEXT    NOT NULL CHECK (length(CAST(user_id AS BLOB)) BETWEEN 1 AND 128),
  client_id    TEXT    NOT NULL CHECK (length(CAST(client_id AS BLOB)) <= 512),
  resource     TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(resource AS BLOB)) <= 512),
  scope        TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(scope AS BLOB)) <= 255),
  created_at   INTEGER NOT NULL,
  revoked_at   INTEGER,
  claimed_name TEXT    NOT NULL DEFAULT '' CHECK (length(claimed_name) <= 100) -- 程序自称的, 没人核实过
)`,
	`CREATE INDEX idp_mcp_consents_grant ON idp_mcp_consents (user_id, client_id, resource)`,
}

var mysqlMCPTables = []string{
	`CREATE TABLE idp_mcp_requests (
  id          BIGINT          NOT NULL AUTO_INCREMENT PRIMARY KEY,
  handle_hash VARBINARY(64)   NOT NULL,
  request     VARBINARY(4096) NOT NULL,
  expires_at  BIGINT          NOT NULL,
  UNIQUE KEY idp_mcp_requests_handle (handle_hash),
  KEY idp_mcp_requests_expires (expires_at)
)` + mysqlTableOptions,
	`CREATE TABLE idp_mcp_auth_codes (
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
  UNIQUE KEY idp_mcp_auth_codes_hash (code_hash),
  KEY idp_mcp_auth_codes_grant (user_id, client_id),
  KEY idp_mcp_auth_codes_client (client_id),
  KEY idp_mcp_auth_codes_expires (expires_at),
  CHECK (LENGTH(user_id) >= 1),
  CHECK (consumed IN (0, 1))
)` + mysqlTableOptions,
	`CREATE TABLE idp_mcp_refresh_tokens (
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
  access_hash       VARBINARY(64)  NULL,
  access_scope      VARBINARY(255) NULL,
  access_issued_at  BIGINT         NULL,
  access_expires_at BIGINT         NULL,
  UNIQUE KEY idp_mcp_refresh_tokens_hash (token_hash),
  UNIQUE KEY idp_mcp_refresh_tokens_access (access_hash),
  KEY idp_mcp_refresh_tokens_family (family_id),
  KEY idp_mcp_refresh_tokens_grant (user_id, client_id, resource, access_issued_at),
  KEY idp_mcp_refresh_tokens_client (client_id),
  KEY idp_mcp_refresh_tokens_purge (family_started_at, expires_at),
  CHECK (LENGTH(user_id) >= 1),
  CHECK (revoked IN (0, 1))
)` + mysqlTableOptions,
	`CREATE TABLE idp_mcp_consents (
  id           BIGINT         NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id      VARBINARY(128) NOT NULL,
  client_id    VARBINARY(512) NOT NULL,
  resource     VARBINARY(512) NOT NULL DEFAULT '',
  scope        VARBINARY(255) NOT NULL DEFAULT '',
  created_at   BIGINT         NOT NULL,
  revoked_at   BIGINT         NULL,
  claimed_name VARCHAR(100)   NOT NULL DEFAULT '',
  KEY idp_mcp_consents_grant (user_id, client_id, resource),
  CHECK (LENGTH(user_id) >= 1)
)` + mysqlTableOptions,
}
