-- 清理 refresh 用: 按令牌链的起点 (family_started_at) 删整条寿命已结束的链, 没有起点的旧行按过期时刻删,
-- 两条都走这个索引。没有它, 每小时的清理要扫整张表。

-- +goose Up
ALTER TABLE refresh_tokens ADD INDEX idx_family_started (family_started_at, expires_at);
