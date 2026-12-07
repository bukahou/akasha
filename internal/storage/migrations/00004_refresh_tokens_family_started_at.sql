-- refresh 令牌链第一次签发的时刻: 从它算起超过总寿命 (AKASHA_REFRESH_MAX_LIFETIME)
-- 就不能再刷新, 要重新登录。允许为空: 加列之前签发的 refresh 没有这个值, 按已到期处理。

-- +goose Up
ALTER TABLE refresh_tokens ADD COLUMN family_started_at DATETIME NULL COMMENT '令牌链第一次签发的时刻, 总寿命从它算起';
