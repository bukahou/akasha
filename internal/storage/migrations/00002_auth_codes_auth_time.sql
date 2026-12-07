-- 授权码记下用户完成认证的时刻 (OIDC Core §2 auth_time), 兑换签出的 id_token 用它。
-- 允许为空: 加列之前签发的授权码没有这个值, 由它签出的 id_token 不带 auth_time。

-- +goose Up
ALTER TABLE auth_codes ADD COLUMN auth_time DATETIME NULL COMMENT '用户完成认证的时刻 (auth_time)';
