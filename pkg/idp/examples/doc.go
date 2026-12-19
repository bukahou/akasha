// Package examples 不发布的子模块: 身份内核库 (pkg/idp) 的示例与只能在这里跑的测试。
//
// 它自带 go.mod, 不打 tag, 库不引用它; 用 replace 指向同一个仓里的库。SQLite 驱动
// (modernc.org/sqlite) 只出现在这个模块的依赖里 —— 库自己 (pkg/idp/store/sqlstore) 只用 database/sql。
//
//   - sqlitedb: 打开 SQLite 的唯一一处 (注册驱动、按 sqlstore 的要求设置连接) 与按顺序执行迁移
//   - sqlitestore: sqlstore 在 SQLite 上的契约测试 (storetest、optest、accounttest, 含并发) 与列宽等实现自己的边界
//   - embedapp: 示例内置应用 —— 一个把库嵌进自己服务的应用, 用户模型与 akasha 故意不同;
//     黑盒套件 (conformance) 对它跑一遍
//   - cmd/embedapp: 把 embedapp 跑起来的程序
package examples
