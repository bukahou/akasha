-- 授权码记下这次授权给的是哪个资源 (RFC 8707 的 resource): 兑换时请求里的资源必须与它一致,
-- 签出的访问令牌 aud 就是它。允许为空: 加列之前签发的、以及普通登录的授权码都没有资源
-- (程序写空串, 旧版本程序不写这一列)。

-- +goose Up
ALTER TABLE auth_codes ADD COLUMN resource VARCHAR(512) NULL COMMENT '给哪个资源的授权 (RFC 8707); 空 = 普通登录';
