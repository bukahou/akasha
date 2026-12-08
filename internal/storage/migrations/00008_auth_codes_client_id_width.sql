-- client_id 可以是一个网址 (按网址认的客户端, 编号就是它说明文档的地址), 64 个字符放不下。
-- 加宽到 512: 网址只有 ASCII, 512 个字符足够; 按 utf8mb4 每字符 4 字节算, 这一列进索引时
-- 占 2048 字节, 与同一索引的其余列合计仍在 3072 字节的索引键上限以内。
-- 只加长度, NOT NULL 与原样一致 (MODIFY 要把列定义写全, 否则会丢属性)。

-- +goose Up
ALTER TABLE auth_codes MODIFY COLUMN client_id VARCHAR(512) NOT NULL;
