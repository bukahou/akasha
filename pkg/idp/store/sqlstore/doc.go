// Package sqlstore 协议状态存储 (store.Records) 与账号存储 (account.Store) 的现成实现,
// 只用标准库的 database/sql。
//
// 本包不引入任何 SQL 驱动: 驱动由应用选、由应用注册, 连接 (*sql.DB) 由应用打开后交进来。方言有 SQLite 与
// MySQL (MySQL 8.0、TiDB)。库也不建表、不迁移: 编号的建表步骤由 Dialect.Migrations 给出 (每组表一份:
// ComponentRecords、ComponentAccounts、ComponentMCPAccess), 应用把它们放进自己的迁移工具按顺序执行; 启动时用 CheckSchema 核对版本,
// 不够就拒绝启动。库升级要改表时追加新的一步, 已发布的步骤不变 (见 sqlschema)。
//
//	db, _ := sql.Open(驱动名, dsn)                 // 应用自己的连接
//	steps := sqlstore.MySQL.Migrations(sqlstore.ComponentRecords)
//	if err := sqlstore.CheckSchema(ctx, db, sqlstore.MySQL, sqlstore.ComponentRecords); err != nil { … 拒绝启动 }
//	records, _ := sqlstore.NewRecords(db, sqlstore.MySQL)   // → idp.Config.Records
//	accounts, _ := sqlstore.NewAccounts(db, sqlstore.MySQL) // → sociallogin.Config.Accounts 与它的 Deletion.Eraser
//	mcp, _ := sqlstore.NewMCPRecords(db, sqlstore.MySQL)    // → mcpaccess.Config.Records
//
// 早先按 SQLite.RecordsSchema / AccountsSchema (一段完整的建表语句) 建好表的库: 那一段就是第 1 步的建表部分,
// 执行 Dialect.AdoptExistingSchema 给的语句补登版本, 之后照常迁移。
//
// Records 跑通 store/storetest 与 op/optest, MCPRecords 跑通 storetest.RunMCP, Accounts 跑通 account/accounttest (对 SQLite、MySQL 8、TiDB
// 的这几组测试在不发布的子模块 pkg/idp/examples 里跑, 驱动只出现在那里)。
//
// # MySQL / TiDB 的连接
//
// sql_mode 含 STRICT_TRANS_TABLES (两者的默认): 否则超长的值被截断而不是报错。TiDB 用悲观事务 (默认)。
// 不要求 multiStatements (建表步骤每项一条语句) 与 parseTime (时刻是整数)。表上的 CHECK 约束 TiDB 默认不执行。
// UPDATE 的受影响行数按默认的「实际改变的行数」或 clientFoundRows 的「匹配到的行数」都对: 按行数判定的写在匹配到时
// 总会改变至少一列, 做不到的 (SetEnabled) 在 0 行时另查一次这一行在不在。
//
// 宜在连接上设读时限 (github.com/go-sql-driver/mysql 的 readTimeout, 例如 8s): 别的语句随 ctx 取消, 提交事务那一步
// database/sql 与驱动都不看 ctx, 连接卡住 (不断开、也不回话) 时会一直占着它。比续期的重用宽限 (MCP 入口默认 10 秒) 短:
// 换令牌卡在提交上时, 程序收到错误再来一次还在宽限内, 不用重新连接。执行建表步骤的连接不要设: 建索引可以跑很久。
//
// # SQLite 的连接设置
//
//   - busy_timeout 必须设 (例如 5000 毫秒): SQLite 同一时刻只允许一个写者, 不设时并发的写
//     (同一张授权码被同时兑换、并发首登) 会立即得到 "database is locked", 而不是排队。
//   - 建议 journal_mode=WAL: 读不挡写。
//   - 建议 foreign_keys=ON: 上游身份关联指向用户的外键才生效。
//   - 只给一个进程用 (单副本)。多个进程写同一个文件不在本实现的考虑之内。
//
// 以 modernc.org/sqlite 为例, 三项都可以写在连接串里:
// "file:app.db?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"。
//
// # 存法
//
//   - 时刻一律存 UTC 的 Unix 秒 (整数), 比较按整数。写入时舍去不足一秒的部分 (过期时刻只会提前、
//     不会推后); "过期没有" 的比较与舍去前的时刻结果相同。
//   - 用户编号是应用给的不透明字符串, 原样存取 (逐字节), 最长 account.MaxUserIDBytes。
//   - client_id 最长 512 字节、scope 255 字节, 由表上的 CHECK 守着。账号的资料 (用户名 64、邮箱 255、
//     名字 128、头像 500) 按字符计, 与 akasha 的表相同 (上游给的名字可能全是汉字)。
//   - 一次性消费 (授权码、refresh) 是一条带条件的 UPDATE: "未用过且未过期" 才标上, 看影响行数;
//     与登记换出来的那一张 refresh 在同一个事务里。并发时恰好一个调用者得到 true
//     (SQLite 的写本来就串行; busy_timeout 让其余的排队而不是报错)。
//   - 同意记录不删行: 撤销只写 revoked_at。
//   - 用户名为空的账号存 NULL: 唯一约束只管非空的用户名 (不用用户名的应用不会撞约束)。
package sqlstore
