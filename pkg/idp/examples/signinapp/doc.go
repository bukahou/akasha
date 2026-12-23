// Package signinapp 示例应用: 第三方登录入口 (pkg/idp/sociallogin) 与本地注册入口 (pkg/idp/localaccount) 并排。
// 应用不给别的应用签令牌 (不用 idp.Engine)。
//
// 登录页上 (pages.go): 每个上游一个「用 Google 登录」按钮 (链到 SocialLogin.StartURL), 下面是「用户名或邮箱 + 口令」的表单,
// 旁边是「注册」「忘记口令」。这是两条互不相干的路, 登进的是两种不同的账号:
//   - 第三方账号: 第一次用某个上游身份登录时自动建号 (准不准由 Config.AdmitSocial 定, 不准时什么都不建; 要管理员
//     批准才给会话的打开 Config.SocialNeedsApproval, 见 handlers_social.go); 只有登录与注销,
//     没有口令 —— 谁都不能给它设 (管理员也不能); 没有用户名, 页面显示名字, 上游没给名字时显示邮箱 (原因见 schema.go); 每次登录按上游这次给的刷新邮箱、名字、头像
//   - 本地账号: 注册、口令登录、改口令、找回口令、注销 (库还有改邮箱、会话、管理面, 见 examples/localapp)
//   - 同一个邮箱可以在两边各有一个账号: 不合并、不互相找。用口令登录的人找不到第三方账号, 用第三方登录的人进不了本地账号
//
// 存储 (users.go): 一张用户表放两种账号, kind 一列分开 (local / social)。交给两个入口的是两个不同的适配层, 每条语句都按
// kind 过滤:
//   - LocalUsers → localaccount (UserReader、IdentifierStore、LocalUserCreator、account.Eraser): 只看本地账号。
//     第三方账号读不到、按邮箱与用户名找不到, 所以找回不给它发信、设定码回 user_not_found —— 这就是「第三方账号设不上口令」
//     的保证, 契约测试 localaccounttest.RunLocalView 核对它
//   - SocialAccounts → sociallogin (account.Store、account.Eraser): 只看第三方账号 (契约测试 account/accounttest)
//   - 两边的注销只动自己那一种: 把一种账号的编号交给另一个入口的注销, 停用那一步就拒绝 (ErrWrongAccountKind), 什么都不动,
//     应用的业务数据也不删
//
// 会话归应用 (sessions.go, 进程内存): 记着账号的种类与登录时刻。注销按种类走各自的入口 (handlers_delete.go):
// 本地账号交会话里那次登录的认证结果 (够新才行); 第三方账号要「刚登录过」, 太久了让用户再点一次那个按钮。
// 注销的最后一步由应用删业务数据 (这里是登录记录) 并结束这个账号的全部会话。
//
// 口令登录过的设备有一段凭据存在 cookie 里 (device_cookie.go): 别人连续输错锁不住它; 找回信里另有一个长链接
// (handlers_recovery_link.go), 没有凭据的新设备凭它走得通。
//
// 要在它上面加功能的 (加页面、认出现在登录的是谁) 见 extend.go; examples/mcpapp 就是这样加的。
//
// 登录失败与发码按请求来源计数 (source.go: 对端地址; 在反向代理后面要改成从可信代理头取)。
//
// 跨站请求伪造: 非安全方法的跨站请求一律拒绝 (http.CrossOriginProtection), 口令登录与注册也在内。
//
// 黑盒测试经 HTTP 走一遍: 假上游 (conformance/fakeupstream) 上的第三方登录, 临时 SQLite, 内存里的发信替身。
package signinapp
