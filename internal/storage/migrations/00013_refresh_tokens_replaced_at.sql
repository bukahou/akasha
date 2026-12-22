-- refresh 记下续期把它换掉的时刻: 重用宽限 (AKASHA_REFRESH_REUSE_GRACE) 从它算起。
-- 允许为空: 还在用的、被整组吊销的、加列之前换掉的都没有这个值, 没有宽限。旧版本程序不写这一列。

-- +goose Up
ALTER TABLE refresh_tokens ADD COLUMN replaced_at DATETIME NULL COMMENT '续期把它换掉的时刻; NULL = 不是续期换掉的';
