package localapp

import (
	"context"
	"fmt"

	"github.com/bukahou/akasha/pkg/idp/localaccount/sqlstore"
)

// appSchema 应用自己的表: 用户。口令、流程状态、计数、码、会话、吊销纪元都放在本地账号模块的表里 (sqlstore 给的步骤)。
//
//   - 编号是应用自己的 (这里是随机串), 库当不透明字符串
//   - 用户名逐字节比较: 注册时库已按 PRECIS 规范化 (小写、全半角统一); 登录名原样交给库, 换个大小写找不到人
//     (也就不会出现「找得到人、计数却按另一个桶算」)
//   - 邮箱只对验证过的唯一 (部分唯一索引): 没验证的地址可以重复 (填错的、两个人填了同一个), 验证过的只属于一个人;
//     找回、邮箱登录只认验证过的
//   - 用法 ① 不存 InternalID (库建号时给的稳定键): 以后要内置 Engine (用法 ③) 时加一列、给已有的行补随机值、加唯一约束
const appSchema = `
CREATE TABLE app_users (
  id             TEXT    PRIMARY KEY,
  username       TEXT    NOT NULL UNIQUE,
  email          TEXT,
  email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
  display_name   TEXT    NOT NULL DEFAULT '',
  role           TEXT    NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin')),
  state          TEXT    NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended', 'deleting')),
  created_at     INTEGER NOT NULL
);

CREATE UNIQUE INDEX app_users_verified_email ON app_users (email) WHERE email_verified = 1;
`

// Migrations 应用的迁移 (按顺序, 交给 sqlitedb.Migrate): 第 1 步应用自己的表, 之后是本地账号模块编号的建表步骤
// (每一步原样放进来; 库升级时在后面追加, 已有的步骤不改)。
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
		return fmt.Errorf("localapp: 本地账号模块的表结构版本不够 (先执行 Migrations): %w", err)
	}
	return nil
}
