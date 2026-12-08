-- client_id 加宽到 512, 理由见 00008。这一列在唯一索引 uk_client_sub (client_id, sub) 里:
-- 512 × 4 + 64 × 4 = 2304 字节, 在 3072 字节的索引键上限以内。

-- +goose Up
ALTER TABLE pairwise_subs MODIFY COLUMN client_id VARCHAR(512) NOT NULL;
