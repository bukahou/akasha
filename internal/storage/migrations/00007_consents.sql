-- 同意记录: 用户在同意页点「允许」一次记一行。不删行: 撤销只写 revoked_at,
-- 再次同意新开一行, 这张表本身就是谁、何时、对哪个客户端、哪个资源同意或撤销的完整记录。

-- +goose Up
CREATE TABLE consents (
  id         BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id    BIGINT       NOT NULL,
  client_id  VARCHAR(64)  NOT NULL,
  resource   VARCHAR(512) NOT NULL DEFAULT '' COMMENT '允许访问的资源 (RFC 8707); 空 = 只是登录',
  scope      VARCHAR(255) NOT NULL DEFAULT '' COMMENT '允许的范围, 空格分隔',
  created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT '同意的时刻',
  revoked_at DATETIME     NULL COMMENT '撤销的时刻; NULL = 仍有效',
  KEY idx_user_client (user_id, client_id)
) COMMENT '同意记录; 不删行, 撤销只写 revoked_at';
