package sqlstore

import "github.com/bukahou/akasha/pkg/idp/sqlschema"

// Component 本包的表在版本表里的组名。
const Component = "localaccount"

// 建表步骤。⛔ 已发布的步骤逐字节不变 (schema_test.go 冻结了每一步的 Checksum): 改表结构只追加新的一步。
//
// 两种方言的表与列一一对应。键与编号逐字节比较 (MySQL / TiDB 用 VARBINARY, SQLite 的 TEXT 本来就按字节),
// 长度上限按字节; 时刻存 UTC 的 Unix 秒。

var sqliteSteps = []sqlschema.Step{{
	Component: Component, Version: 1, Name: "口令、流程状态、计数、码、会话、吊销纪元",
	Statements: []string{
		sqlschema.CreateVersionTable(sqlschema.FlavorSQLite),
		`CREATE TABLE idp_local_passwords (
  user_id       TEXT    PRIMARY KEY CHECK (length(CAST(user_id AS BLOB)) BETWEEN 1 AND 128),
  password_hash TEXT    NOT NULL CHECK (length(CAST(password_hash AS BLOB)) <= 255),
  must_change   INTEGER NOT NULL DEFAULT 0 CHECK (must_change IN (0, 1)),
  changed_at    INTEGER
)`,
		`CREATE TABLE idp_local_flows (
  flow_key   TEXT    PRIMARY KEY CHECK (length(CAST(flow_key AS BLOB)) BETWEEN 1 AND 128),
  value      BLOB    NOT NULL,
  nonce      TEXT    NOT NULL,
  expires_at INTEGER NOT NULL
)`,
		`CREATE INDEX idp_local_flows_expires ON idp_local_flows (expires_at)`,
		`CREATE TABLE idp_local_counters (
  dimension     TEXT    NOT NULL CHECK (length(CAST(dimension AS BLOB)) BETWEEN 1 AND 32),
  counter_key   TEXT    NOT NULL CHECK (length(CAST(counter_key AS BLOB)) <= 255),
  fail_count    INTEGER NOT NULL,
  first_fail_at INTEGER NOT NULL,
  decay_from    INTEGER NOT NULL,
  PRIMARY KEY (dimension, counter_key)
)`,
		`CREATE INDEX idp_local_counters_decay ON idp_local_counters (decay_from)`,
		`CREATE TABLE idp_local_codes (
  purpose     TEXT    NOT NULL CHECK (length(CAST(purpose AS BLOB)) BETWEEN 1 AND 64),
  subject     TEXT    NOT NULL CHECK (length(CAST(subject AS BLOB)) <= 255),
  id          TEXT    NOT NULL UNIQUE,
  code_hash   BLOB    NOT NULL,
  payload     TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(payload AS BLOB)) <= 1024),
  attempts    INTEGER NOT NULL DEFAULT 0,
  expires_at  INTEGER NOT NULL,
  consumed_at INTEGER,
  PRIMARY KEY (purpose, subject)
)`,
		`CREATE INDEX idp_local_codes_subject ON idp_local_codes (subject)`,
		`CREATE INDEX idp_local_codes_expires ON idp_local_codes (expires_at)`,
		`CREATE TABLE idp_local_sessions (
  id                 TEXT    PRIMARY KEY,
  user_id            TEXT    NOT NULL CHECK (length(CAST(user_id AS BLOB)) BETWEEN 1 AND 128),
  refresh_hash       BLOB    NOT NULL UNIQUE,
  prev_hash          BLOB,
  family_hash        BLOB    UNIQUE,
  created_at         INTEGER NOT NULL,
  last_active_at     INTEGER NOT NULL,
  expires_at         INTEGER NOT NULL,
  rotated_at         INTEGER,
  device_description TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(device_description AS BLOB)) <= 1024),
  device_source      TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(device_source AS BLOB)) <= 255),
  methods            TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(methods AS BLOB)) <= 255),
  assurance_level    INTEGER NOT NULL DEFAULT 0,
  authenticated_at   INTEGER,
  revoked            INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
)`,
		`CREATE INDEX idp_local_sessions_user ON idp_local_sessions (user_id)`,
		`CREATE INDEX idp_local_sessions_prev ON idp_local_sessions (prev_hash)`,
		`CREATE INDEX idp_local_sessions_expires ON idp_local_sessions (expires_at)`,
		`CREATE TABLE idp_local_epochs (
  epoch_key TEXT    PRIMARY KEY CHECK (length(CAST(epoch_key AS BLOB)) <= 128),
  epoch     INTEGER NOT NULL
)`,
		`CREATE INDEX idp_local_epochs_epoch ON idp_local_epochs (epoch)`,
		sqlschema.RecordVersion(Component, 1),
	},
}}

// mysqlTable 表的选项: 字符集 utf8mb4, 按字节比较 (与 SQLite 相同)。
const mysqlTable = ` DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_bin`

var mysqlSteps = []sqlschema.Step{{
	Component: Component, Version: 1, Name: "口令、流程状态、计数、码、会话、吊销纪元",
	Statements: []string{
		sqlschema.CreateVersionTable(sqlschema.FlavorMySQL),
		`CREATE TABLE idp_local_passwords (
  user_id       VARBINARY(128) NOT NULL PRIMARY KEY,
  password_hash VARBINARY(255) NOT NULL,
  must_change   TINYINT        NOT NULL DEFAULT 0,
  changed_at    BIGINT         NULL,
  CHECK (LENGTH(user_id) >= 1),
  CHECK (must_change IN (0, 1))
)` + mysqlTable,
		`CREATE TABLE idp_local_flows (
  flow_key   VARBINARY(128) NOT NULL PRIMARY KEY,
  value      BLOB           NOT NULL,
  nonce      VARBINARY(64)  NOT NULL,
  expires_at BIGINT         NOT NULL,
  KEY idp_local_flows_expires (expires_at),
  CHECK (LENGTH(flow_key) >= 1)
)` + mysqlTable,
		`CREATE TABLE idp_local_counters (
  dimension     VARBINARY(32)  NOT NULL,
  counter_key   VARBINARY(255) NOT NULL,
  fail_count    BIGINT         NOT NULL,
  first_fail_at BIGINT         NOT NULL,
  decay_from    BIGINT         NOT NULL,
  PRIMARY KEY (dimension, counter_key),
  KEY idp_local_counters_decay (decay_from),
  CHECK (LENGTH(dimension) >= 1)
)` + mysqlTable,
		`CREATE TABLE idp_local_codes (
  purpose     VARBINARY(64)   NOT NULL,
  subject     VARBINARY(255)  NOT NULL,
  id          VARBINARY(64)   NOT NULL,
  code_hash   VARBINARY(64)   NOT NULL,
  payload     VARBINARY(1024) NOT NULL DEFAULT '',
  attempts    BIGINT          NOT NULL DEFAULT 0,
  expires_at  BIGINT          NOT NULL,
  consumed_at BIGINT          NULL,
  PRIMARY KEY (purpose, subject),
  UNIQUE KEY idp_local_codes_id (id),
  KEY idp_local_codes_subject (subject),
  KEY idp_local_codes_expires (expires_at),
  CHECK (LENGTH(purpose) >= 1)
)` + mysqlTable,
		`CREATE TABLE idp_local_sessions (
  id                 VARBINARY(64)  NOT NULL PRIMARY KEY,
  user_id            VARBINARY(128) NOT NULL,
  refresh_hash       VARBINARY(64)  NOT NULL,
  prev_hash          VARBINARY(64)  NULL,
  family_hash        VARBINARY(64)  NULL,
  created_at         BIGINT         NOT NULL,
  last_active_at     BIGINT         NOT NULL,
  expires_at         BIGINT         NOT NULL,
  rotated_at         BIGINT         NULL,
  device_description VARBINARY(1024) NOT NULL DEFAULT '',
  device_source      VARBINARY(255) NOT NULL DEFAULT '',
  methods            VARBINARY(255) NOT NULL DEFAULT '',
  assurance_level    INT            NOT NULL DEFAULT 0,
  authenticated_at   BIGINT         NULL,
  revoked            TINYINT        NOT NULL DEFAULT 0,
  UNIQUE KEY idp_local_sessions_hash (refresh_hash),
  UNIQUE KEY idp_local_sessions_family (family_hash),
  KEY idp_local_sessions_user (user_id),
  KEY idp_local_sessions_prev (prev_hash),
  KEY idp_local_sessions_expires (expires_at),
  CHECK (LENGTH(user_id) >= 1),
  CHECK (revoked IN (0, 1))
)` + mysqlTable,
		`CREATE TABLE idp_local_epochs (
  epoch_key VARBINARY(128) NOT NULL PRIMARY KEY,
  epoch     BIGINT         NOT NULL,
  KEY idp_local_epochs_epoch (epoch)
)` + mysqlTable,
		sqlschema.RecordVersion(Component, 1),
	},
}}
