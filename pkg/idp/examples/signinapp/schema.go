package signinapp

import (
	"context"
	"fmt"

	"github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"
)

// appSchema 应用自己的表: 一张用户表放两种账号 (kind 一列分开), 第三方账号的上游身份, 应用自己的登录记录。
// 口令、流程状态、计数、码放进本地账号模块的表 (sqlstore 给的步骤)。
//
//   - kind: local = 经本地注册入口建的 (有口令), social = 经第三方登录入口建的 (没有口令)。建号时定下, 之后不变。
//     两种账号互不相通: 同一个邮箱可以在两边各有一个账号, 不合并、不互相找
//   - 用户名只有本地账号有, 在本地账号之间唯一; 第三方账号没有 (表约束管着, 页面显示名字或邮箱)。原因: 库默认按上游邮箱的
//     前缀起用户名, 谁都能弄一个前缀与某个本地用户名相同的邮箱, 两个账号的用户名就分不清。
//     显示的名字同样是本人随便起的, 可以重名: 要认准人的地方 (批准、授权、删人) 用账号编号, 并标出是哪一种账号
//   - 邮箱: 本地账号验证过的邮箱在本地账号之间唯一 (找回、邮箱登录只认它); 第三方账号的邮箱只是上游的说法, 不加约束
//   - approval: 只有第三方账号有 (先建、再审), 必填, 没有默认值: 建号的语句漏写它就建不出来
//   - internal_id: 只有第三方账号有 (account.Store 的约定: 库按上游身份派生, 要唯一)。这个应用不签发令牌, 存了不用
//   - app_sign_in_log: 应用自己的业务数据 (这里是登录记录), 注销时由应用删 (DeleteHooks.After)
const appSchema = `
CREATE TABLE app_users (
  id             TEXT    PRIMARY KEY,
  kind           TEXT    NOT NULL CHECK (kind IN ('local', 'social')),
  username       TEXT,
  email          TEXT,
  email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
  display_name   TEXT    NOT NULL DEFAULT '',
  avatar_url     TEXT    NOT NULL DEFAULT '',
  internal_id    TEXT    UNIQUE,
  approval       TEXT    CHECK (approval IN ('approved', 'pending')),
  state          TEXT    NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended', 'deleting')),
  created_at     INTEGER NOT NULL,
  CHECK (kind = 'social' OR (username IS NOT NULL AND internal_id IS NULL AND approval IS NULL)),
  CHECK (kind = 'local' OR (username IS NULL AND internal_id IS NOT NULL AND approval IS NOT NULL))
);

CREATE UNIQUE INDEX app_users_local_username ON app_users (username) WHERE kind = 'local';
CREATE UNIQUE INDEX app_users_local_verified_email ON app_users (email) WHERE kind = 'local' AND email_verified = 1;

CREATE TABLE app_social_identities (
  id         INTEGER PRIMARY KEY,
  user_id    TEXT    NOT NULL REFERENCES app_users (id) ON DELETE CASCADE,
  provider   TEXT    NOT NULL,
  subject    TEXT    NOT NULL,
  email      TEXT,
  created_at INTEGER NOT NULL,
  UNIQUE (provider, subject)
);

CREATE TABLE app_sign_in_log (
  id      INTEGER PRIMARY KEY,
  user_id TEXT    NOT NULL,
  kind    TEXT    NOT NULL,
  at      INTEGER NOT NULL
);

CREATE INDEX app_sign_in_log_user ON app_sign_in_log (user_id);
`

// Migrations 应用的迁移 (按顺序, 交给 sqlitedb.Migrate): 第 1 步应用自己的表, 之后是本地账号模块编号的建表步骤
// (每一步原样放进来; 库升级时在后面追加, 已有的步骤不改)。第三方登录入口没有自己的表。
func Migrations() []string {
	steps := []string{appSchema}
	for _, s := range sqlstore.SQLite.Migrations() {
		steps = append(steps, s.Script())
	}
	return steps
}

// checkSchema 启动时核对本地账号模块的表结构版本: 不够就拒绝启动 (程序比库新、迁移没跑)。
func checkSchema(ctx context.Context, cfg Config) error {
	if err := sqlstore.CheckSchema(ctx, cfg.DB, sqlstore.SQLite); err != nil {
		return fmt.Errorf("signinapp: 本地账号模块的表结构版本不够 (先执行 Migrations): %w", err)
	}
	return nil
}
