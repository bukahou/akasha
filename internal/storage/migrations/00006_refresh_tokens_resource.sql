-- refresh 记下这条链给的是哪个资源: 刷新时请求里的资源必须与它一致, 撤销同意时按
-- (用户, client, 资源) 找到要作废的链。允许为空: 加列之前签发的、以及普通登录的 refresh
-- 都没有资源 (程序写空串, 旧版本程序不写这一列)。

-- +goose Up
ALTER TABLE refresh_tokens ADD COLUMN resource VARCHAR(512) NULL COMMENT '这条链给哪个资源 (RFC 8707); 空 = 普通登录';
