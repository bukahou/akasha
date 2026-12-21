package embedapp

import (
	"context"
	"crypto/rsa"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bukahou/akasha/pkg/idp/keys"
	localsql "github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"
	"github.com/bukahou/akasha/pkg/idp/store/sqlstore"
)

// appSchema 应用自己的表: 成员、成员的登录方式、签名私钥。
const appSchema = `
CREATE TABLE members (
  id             TEXT    PRIMARY KEY,                 -- UUID
  stable_key     TEXT    NOT NULL UNIQUE,             -- 身份内核算 pairwise sub 的稳定键 (account.User.InternalID); 不外泄
  display_name   TEXT    NOT NULL DEFAULT '',
  email          TEXT,
  email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
  avatar_url     TEXT    NOT NULL DEFAULT '',
  state          TEXT    NOT NULL CHECK (state IN ('active', 'suspended', 'invited')),
  joined_at      INTEGER NOT NULL
);

CREATE TABLE member_logins (
  id        INTEGER PRIMARY KEY,
  member_id TEXT    NOT NULL REFERENCES members (id) ON DELETE CASCADE,
  issuer    TEXT    NOT NULL,                         -- 上游的 issuer 网址 (这个应用用它当上游的身份键)
  subject   TEXT    NOT NULL,
  email     TEXT,
  linked_at INTEGER NOT NULL,
  UNIQUE (issuer, subject)
);

-- 签名私钥 (PKCS#8 PEM)。⚠️ 示例里明文存放; 生产要加密后再存 (例如用应用的主密钥加密),
-- 或放进密钥管理服务, 库里只存引用。
CREATE TABLE app_signing_key (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  private_pem TEXT    NOT NULL,
  created_at  INTEGER NOT NULL
);
`

// appSchemaDeleting 应用的第 2 步: 成员加「正在注销」的标记 (注销编排的第一步写它, 之后成员不能再用)。
const appSchemaDeleting = `ALTER TABLE members ADD COLUMN deleting INTEGER NOT NULL DEFAULT 0 CHECK (deleting IN (0, 1));`

// Migrations 应用的迁移, 按顺序 (只在后面追加, 已有的步骤不改): 应用自己的表、身份内核协议状态表与本地账号表的编号建表
// 步骤 (库给的, 每一步原样放进来; 库升级时把新的一步追加在最后)。启动时 New 核对版本 (checkSchema)。
func Migrations() []string {
	records := sqlstore.SQLite.Migrations(sqlstore.ComponentRecords)
	local := localsql.SQLite.Migrations()
	return []string{
		appSchema,
		records[0].Script(),
		records[1].Script(), // 稳定键的墓碑 (注销用)
		appSchemaDeleting,
		local[0].Script(), // 本地账号: 口令、计数、吊销纪元等
	}
}

// checkSchema 协议状态表与本地账号表的结构版本不够就拒绝启动 (迁移没跑)。早先按 RecordsSchema 的整段语句建好表的库:
// 先执行 sqlstore.SQLite.AdoptExistingSchema(sqlstore.ComponentRecords) 给的语句补登版本。
func checkSchema(ctx context.Context, db *sql.DB) error {
	if err := sqlstore.CheckSchema(ctx, db, sqlstore.SQLite, sqlstore.ComponentRecords); err != nil {
		return fmt.Errorf("embedapp: 协议状态表的结构版本不够 (先执行 Migrations): %w", err)
	}
	if err := localsql.CheckSchema(ctx, db, localsql.SQLite); err != nil {
		return fmt.Errorf("embedapp: 本地账号表的结构版本不够 (先执行 Migrations): %w", err)
	}
	return nil
}

// loadOrCreateSigningKey 读回签名私钥; 第一次启动时生成一把存进库。
// 两个进程同时第一次启动时, 只有先写入的那一把被留下, 两边都读回它。
func loadOrCreateSigningKey(ctx context.Context, db *sql.DB) (*rsa.PrivateKey, error) {
	if key, err := readSigningKey(ctx, db); err != nil || key != nil {
		return key, err
	}
	key, err := keys.GenerateSigningKey()
	if err != nil {
		return nil, err
	}
	pemBytes, err := keys.MarshalPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO app_signing_key (id, private_pem, created_at) VALUES (1, ?, ?)
		ON CONFLICT DO NOTHING`, string(pemBytes), time.Now().Unix()); err != nil {
		return nil, fmt.Errorf("embedapp: 保存签名私钥: %w", err)
	}
	key, err = readSigningKey(ctx, db)
	if err == nil && key == nil {
		err = errors.New("embedapp: 保存签名私钥之后读不回来")
	}
	return key, err
}

func readSigningKey(ctx context.Context, db *sql.DB) (*rsa.PrivateKey, error) {
	var pemText string
	err := db.QueryRowContext(ctx, `SELECT private_pem FROM app_signing_key WHERE id = 1`).Scan(&pemText)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("embedapp: 读签名私钥: %w", err)
	}
	key, err := keys.ParsePrivateKey([]byte(pemText))
	if err != nil {
		return nil, fmt.Errorf("embedapp: 解析签名私钥: %w", err)
	}
	return key, nil
}
