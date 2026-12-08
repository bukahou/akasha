-- refresh 记下这条链最初那次认证的时刻: 刷新签出的 id_token 沿用它 (OIDC Core §12.2),
-- 而不是写成刷新的时刻。允许为空: 加列之前签发的 refresh 没有这个值。

-- +goose Up
ALTER TABLE refresh_tokens ADD COLUMN auth_time DATETIME NULL COMMENT '这条链最初那次认证的时刻, 刷新时沿用';
