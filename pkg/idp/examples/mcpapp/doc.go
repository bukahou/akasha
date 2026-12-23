// Package mcpapp 示例应用: 用户可以让外部程序 (Claude 这类 MCP 客户端) 用自己的账号读写便签。
//
// 登录、注册、找回、注销是 examples/signinapp 的 (两种账号都有, 直接拿来用); 这个包只加与外部程序有关的:
//   - app.go: 装配 MCP 入口 (pkg/idp/mcpaccess), 挂路由, 按来源限流
//   - pages.go: 「允许 / 拒绝」页与「已连接的程序」页
//   - mcpserver.go: MCP 服务 (官方 Go 开发包), 两个工具: list_notes 只读, add_note 会修改
//   - notes.go: 便签, 应用自己的业务数据
//
// 三个入口互不引用, 由应用接起来的地方有三处, 漏了哪一处库都查不出来:
//   - 用户改口令、找回口令之后断开全部程序 (signinapp.Config.PasswordReplaced → DisconnectAll): 借着旧口令连上来的程序,
//     光改口令赶不走
//   - 注销时删掉连接的记录 (signinapp.Config.EraseMore → EraseUser)
//   - 账号现在能不能用 (UserTable.AccountUsable → mcpaccess.Config.Accounts)
//
// 权限查两次: Protect 在外面按正文挡一次, 好让程序知道该来补要哪一种; 工具动手之前按同一张表 (toolScopes) 自己再查一次。
//
// 跑起来: cmd/mcpapp。黑盒测试经 HTTP 走一遍, 程序那一侧是官方开发包的客户端。
package mcpapp
