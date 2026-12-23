-- 清理授权码用: 按过期时刻删, 不扫整张表。

-- +goose Up
ALTER TABLE auth_codes ADD INDEX idx_expires (expires_at);
