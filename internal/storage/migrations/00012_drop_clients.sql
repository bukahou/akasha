-- 删掉停用的 clients 表。客户端名单是随部署挂载的文件, 程序不读写这张表。
-- IF EXISTS: 表已经不在的库 (例如先手动删过) 上也能执行。
-- 没有 Down: 删掉的表与里面的行要从备份恢复, 不由迁移重建。

-- +goose Up
DROP TABLE IF EXISTS clients;
