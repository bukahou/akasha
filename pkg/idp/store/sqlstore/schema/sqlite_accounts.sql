-- 账号的表 (sqlstore.Accounts): 用户与上游身份关联。SQLite 3.35 起。
--
-- 只给没有自己的用户表、想直接用现成实现的应用。已有用户表的应用自己实现 account.Store
-- (把自己的用户行映射成 account.User), 不用这两张表。
--
-- 由应用放进自己的迁移执行一次; 库不建表、不迁移。时刻存 UTC 的 Unix 秒。

CREATE TABLE idp_users (
  id             TEXT    PRIMARY KEY CHECK (length(CAST(id AS BLOB)) BETWEEN 1 AND 128), -- 随机 UUID (v4)
  internal_id    TEXT    NOT NULL UNIQUE,                   -- 内部稳定键, 算 pairwise sub 用; 永不外泄
  username       TEXT    UNIQUE CHECK (length(CAST(username AS BLOB)) BETWEEN 1 AND 64), -- NULL = 没有用户名 (多个 NULL 不冲突)
  email          TEXT    CHECK (length(CAST(email AS BLOB)) <= 255),                     -- NULL = 没有; 不唯一, 不是身份键
  email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
  name           TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(name AS BLOB)) <= 128),
  avatar_url     TEXT    NOT NULL DEFAULT '' CHECK (length(CAST(avatar_url AS BLOB)) <= 500),
  enabled        INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)), -- 能不能经本库登录与授权
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL
);

CREATE TABLE idp_identities (
  id         INTEGER PRIMARY KEY,
  user_id    TEXT    NOT NULL REFERENCES idp_users (id) ON DELETE CASCADE,
  provider   TEXT    NOT NULL CHECK (length(CAST(provider AS BLOB)) <= 255), -- 上游的身份键 (默认是上游名)
  subject    TEXT    NOT NULL CHECK (length(CAST(subject AS BLOB)) <= 255),  -- 上游给的用户编号
  email      TEXT    CHECK (length(CAST(email AS BLOB)) <= 255),             -- 关联时上游给的邮箱 (审计)
  created_at INTEGER NOT NULL,
  UNIQUE (provider, subject)                                -- 一个上游身份只对一个账号
);
CREATE INDEX idp_identities_user ON idp_identities (user_id);
