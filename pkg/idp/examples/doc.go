// Package examples 不发布的子模块: 身份内核库 (pkg/idp) 的示例与只能在这里跑的测试。
//
// 它自带 go.mod, 不打 tag, 库不引用它; 用 replace 指向同一个仓里的库。SQL 驱动 (modernc.org/sqlite、
// github.com/go-sql-driver/mysql) 只出现在这个模块的依赖里 —— 库自己 (store/sqlstore、localaccount/sqlstore) 只用 database/sql。
//
//   - sqlitedb: 打开 SQLite 的唯一一处 (注册驱动、按 sqlstore 的要求设置连接)、按顺序执行迁移、按结果码认出撞唯一约束
//   - sqlitestore: sqlstore 在 SQLite 上的契约测试 (storetest、optest、accounttest, 含并发) 与列宽等实现自己的边界
//   - dbtest: 测试里开库的唯一一处 (SQLite 临时文件; MySQL 8 与 TiDB 上的临时库, 连接串取自 IDP_TEST_MYSQL_DSN、
//     IDP_TEST_TIDB_DSN, 没配就失败, 只有 -short 跳过) 与执行编号建表步骤的小工具
//   - localaccountsql: localaccount/sqlstore 在 SQLite、MySQL 8 (含会话时区 +09:00、按匹配行计数两遍)、TiDB 上的契约测试
//   - recordssql: store/sqlstore 按编号的建表步骤建表后, 在 SQLite、MySQL 8、TiDB 上的契约测试; 版本核对与补登版本
//   - signinapp: 第三方登录入口 (sociallogin) 与本地注册入口 (localaccount) 并排的示例应用 (页面): 一张用户表放两种账号,
//     交给两个入口的适配层各看各的那一种; 两种账号不互通 (同邮箱各有一个账号、第三方账号设不上口令)、各自注销;
//     黑盒测试经 HTTP 走一遍 (假上游、SQLite、内存里的发信替身)
//   - mcpsignin: MCP 入口 (mcpaccess) 与第三方登录入口接在一起的测试: 最长的授权请求绕上游一圈还接得上, 三种数据库各走一遍
//   - mcpapp: 让外部程序 (Claude 这类 MCP 客户端) 连上来的示例应用: 登录是 signinapp 的, 另加允许页、「已连接的程序」页与
//     MCP 服务 (官方 Go 开发包 github.com/modelcontextprotocol/go-sdk, 同样只出现在这个模块的依赖里);
//     黑盒测试里程序那一侧是开发包的客户端
//   - embedapp: 内置签发形 (Engine 嵌进应用、应用自己签令牌; 已弃用) 的测试宿主, 不是给应用照抄的示例;
//     黑盒套件 (conformance) 对它跑一遍
//   - localapp: 只用本地注册入口 (localaccount) 的示例应用 (JSON 接口): 注册、登录与登录后的待办、找回、改邮箱与近期认证、
//     库管的会话、管理员建号与发设定码、封禁、注销; 黑盒测试经 HTTP 走一遍 (SQLite + 内存里的发信替身)
//   - cmd/mcpapp: 把 mcpapp 在本机跑起来的程序, 拿真的程序连一次用
//   - cmd/embedapp: 把 embedapp 跑起来的程序 (同样只为内置签发形保留)
package examples
