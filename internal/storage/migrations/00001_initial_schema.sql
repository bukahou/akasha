-- 基线: 有版本号之前就已存在的全部表。
--
-- 每条都是 CREATE TABLE IF NOT EXISTS: 在已经有这些表的库上执行什么都不改, 只登记版本;
-- 在空库上执行建出同样的结构。之后的结构变更各占一个迁移文件, 每个文件只放一条语句
-- (MySQL / TiDB 的 DDL 会隐式提交, 不随事务回滚; 一条一个文件, 失败时停在哪一步是清楚的)。
--
-- clients 表已不被程序读写 (RP 注册表改为随部署挂载的文件), 这里照原样保留, 删表另作一个迁移。

-- +goose Up

-- 用户库 = 身份权威。id 只作表内主键, 对下游的身份标识是由 internal_id 现算的 pairwise sub。
-- 没有 password 列: 认证入口只有上游联邦。email 不设唯一索引: 不同上游的两个账号可以邮箱相同。
CREATE TABLE IF NOT EXISTS users (
  id             BIGINT AUTO_INCREMENT PRIMARY KEY COMMENT '仅表内主键, 永不对外暴露',
  internal_id    CHAR(64)     NOT NULL COMMENT 'SHA256(provider \\0 upstream_subject); pairwise sub 的输入, 永不外泄',
  username       VARCHAR(64)  NOT NULL COMMENT '展示用登录名, 联邦建号时自动生成',
  email          VARCHAR(255) NULL     COMMENT '参考信息, 非身份键; 空时 repository Omit 落 NULL',
  email_verified TINYINT(1)   NOT NULL DEFAULT 0,
  name           VARCHAR(128) NOT NULL DEFAULT '' COMMENT '展示名, 不唯一',
  avatar_url     VARCHAR(500) NOT NULL DEFAULT '',
  status         ENUM('active','banned') NOT NULL DEFAULT 'active',
  created_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uk_username (username),
  UNIQUE KEY uk_internal_id (internal_id),
  KEY idx_email (email)
) COMMENT '身份权威; 下游各自的 users 是业务档案, 以本表派生的 pairwise sub 关联';

-- 上游联邦身份 → users, 多对一
CREATE TABLE IF NOT EXISTS federated_identities (
  id         BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id    BIGINT       NOT NULL,
  provider   VARCHAR(32)  NOT NULL COMMENT 'google / 未来 github',
  subject    VARCHAR(255) NOT NULL COMMENT '上游 IdP 侧用户唯一 ID',
  email      VARCHAR(255) NULL     COMMENT '关联时上游给的邮箱(审计)',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uk_provider_subject (provider, subject),
  KEY idx_user (user_id)
) COMMENT '上游身份 → users 多对一';

-- 已停用的 RP 注册表 (见文件头)
CREATE TABLE IF NOT EXISTS clients (
  id            BIGINT AUTO_INCREMENT PRIMARY KEY,
  client_id     VARCHAR(64)  NOT NULL COMMENT '如 geass-v3',
  client_type   ENUM('confidential','public') NOT NULL DEFAULT 'confidential',
  secret_hash   VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'bcrypt(client_secret); public 客户端为空串',
  name          VARCHAR(128) NOT NULL COMMENT '展示名(登录页"继续前往 xx")',
  redirect_uris JSON         NOT NULL COMMENT '回调白名单, 精确匹配(loopback 豁免端口)',
  post_logout_redirect_uris JSON NOT NULL COMMENT '登出回跳白名单, 精确匹配',
  created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uk_client_id (client_id)
) COMMENT '下游应用注册表';

-- 授权码: 一次性, 只存哈希, 原子消费
CREATE TABLE IF NOT EXISTS auth_codes (
  id             BIGINT AUTO_INCREMENT PRIMARY KEY,
  code_hash      CHAR(64)     NOT NULL COMMENT 'SHA-256(code)',
  client_id      VARCHAR(64)  NOT NULL,
  user_id        BIGINT       NOT NULL,
  redirect_uri   VARCHAR(500) NOT NULL COMMENT '兑换时必须与签发时一致',
  scope          VARCHAR(255) NOT NULL DEFAULT 'openid email profile',
  nonce          VARCHAR(255) NOT NULL DEFAULT '' COMMENT '透传进 id_token 防重放',
  pkce_challenge VARCHAR(128) NOT NULL COMMENT 'S256 challenge, 兑换时验 verifier',
  expires_at     DATETIME     NOT NULL,
  consumed       TINYINT(1)   NOT NULL DEFAULT 0 COMMENT '原子消费, 一次性',
  created_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uk_code_hash (code_hash)
) COMMENT '事务①的断点快照 (停车场)';

-- refresh 令牌: 不透明随机串, 只存哈希。family_id = 签发这条链的原始授权码的 code_hash,
-- 检测到重放时整个家族一起撤销 (RFC 6819 §5.2.1.1)
CREATE TABLE IF NOT EXISTS refresh_tokens (
  id         BIGINT AUTO_INCREMENT PRIMARY KEY,
  token_hash CHAR(64)    NOT NULL,
  family_id  CHAR(64)    NOT NULL COMMENT '令牌家族 = 原始 auth_code 的 code_hash',
  user_id    BIGINT      NOT NULL,
  client_id  VARCHAR(64) NOT NULL,
  scope      VARCHAR(255) NOT NULL DEFAULT 'openid email profile' COMMENT '原始授权范围, 滚动刷新时继承 (RFC 6749 §6: 不得超过原始授权)',
  expires_at DATETIME    NOT NULL,
  revoked    TINYINT(1)  NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uk_token_hash (token_hash),
  KEY idx_family (family_id),
  KEY idx_user_client (user_id, client_id)
) COMMENT '30d 滚动刷新; 按 family 连坐撤销';

-- pairwise sub → 用户 的反查映射 (/userinfo 用): sub 是单向 HMAC, 没有这张表找不回用户
CREATE TABLE IF NOT EXISTS pairwise_subs (
  id         BIGINT AUTO_INCREMENT PRIMARY KEY,
  client_id  VARCHAR(64) NOT NULL,
  sub        CHAR(64)    NOT NULL COMMENT 'HMAC(salt, client_id \\0 internal_id)',
  user_id    BIGINT      NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uk_client_sub (client_id, sub),
  KEY idx_user (user_id)
) COMMENT 'pairwise sub 反查表 (userinfo 用)';

-- 签名公钥历史 (私钥永不入库)
CREATE TABLE IF NOT EXISTS signing_keys (
  id         BIGINT AUTO_INCREMENT PRIMARY KEY,
  kid        VARCHAR(64)  NOT NULL COMMENT '公钥指纹',
  public_pem TEXT         NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  retired_at DATETIME NULL,
  UNIQUE KEY uk_kid (kid)
) COMMENT 'JWKS 数据源';
