-- client_id 加宽到 512, 理由见 00008。这一列在索引 idx_user_client (user_id, client_id) 里:
-- 8 + 512 × 4 = 2056 字节, 在 3072 字节的索引键上限以内。

-- +goose Up
ALTER TABLE refresh_tokens MODIFY COLUMN client_id VARCHAR(512) NOT NULL;
