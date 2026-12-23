// Package mcpaccess MCP 入口: 让外部程序 (Claude 这类 MCP 客户端) 代表用户调应用自己的 MCP 地址。应用自己签访问令牌、自己核对,
// 不依赖任何外部的授权服务器。用户在应用自己的登录页登录, 在应用自己画的页面上点允许。
//
// 它不做: 给别的应用登录 (没有 id_token)、调别的应用的令牌、程序自助登记、不经过用户的机器账号、MCP 协议本身。
//
// # 装配
//
//	trusted, err := clientmeta.ParseTrustedPrefixes([]string{"https://client.example.com/oauth/"}) // 信任哪些程序
//	access, err := mcpaccess.NewMCPAccess(mcpaccess.Config{
//		Issuer: "https://app.example.com",
//		Mount:  "/connect",
//		Server: mcpaccess.Server{
//			URL:           "https://app.example.com/mcp", // 用户在程序里填的地址, 逐字
//			Name:          "示例应用",
//			Scopes:        []resource.Scope{{Name: "read", Description: …}, {Name: "write", Description: …}},
//			InitialScopes: []string{"read"},              // 第一次连接给哪几种; 用到更多时再问一次
//		},
//		Secret:          secret,   // 至少 32 字节的随机值, 只给它用
//		TrustedPrograms: trusted,  // 零值 = 一个都不信
//		Accounts:        accounts, // 一个方法: 这个编号的账号现在能不能用
//		Records:         records,  // sqlstore.NewMCPRecords(db, 方言); 建表步骤是 sqlstore.ComponentMCPAccess
//		RequestPage:     func(handle string) string { return "/connect/confirm?request=" + url.QueryEscape(handle) },
//	})
//	access.Register(mux) // <Mount>/authorize、/token、/revoke 与两份说明文件 (/.well-known/ 下)
//	mux.Handle("/mcp", access.Protect(mcpHandler, mcpaccess.ProtectOptions{ScopesFor: scopesFor}))
//	go access.Run(ctx)   // 清理过期的记录
//
// NewMCPAccess 不访问网络、不读写存储。/.well-known/ 要能路由到应用; 前端与后端分开部署的要单独加一条规则。签发方与 MCP 地址
// 不在同一个主机名时, 用 RegisterIssuer 与 RegisterResourceMetadata 分开挂。
//
// 网页里的程序要跨源调这几处与 MCP 地址: 需要的响应头由库加, 能调 MCP 地址的来源要列在 Server.AllowedOrigins 里。
// 应用给整个网站包了跨站防护 (http.CrossOriginProtection 一类) 的, 上面挂的这几处与 MCP 地址要放在它【外面】: 它们不靠 cookie, 而它把
// 别的网站来的 POST 一律拒掉 —— 浏览器先问的那一次 (OPTIONS) 却通过, 看着像令牌不对。应用自己的两个页面与三个表单留在里面。
// 应用自己在外层回的 (例如限流的 429) 不带跨源的响应头, 网页里的程序读不到是什么原因。
//
// # MCP 服务 (应用自己写, 用现成的开发包)
//
// Protect 包在 MCP 服务外面: 每次调用先核对令牌、账号与权限, 通过了才交进去。这次调用要什么权限由应用给的 ScopesFor 说:
//
//	func scopesFor(call mcpaccess.Call) []string {
//		if call.Method == "tools/call" && call.Name == "add_note" {
//			return []string{"read", "write"}
//		}
//		return []string{"read"} // 其余的方法, 包括连接时的那几个
//	}
//
// 权限不够时程序会收到一份「该来补要哪几种」, 带着用户再点一次允许。工具动手之前还要自己再查一次:
//
//	caller := mcpaccess.CallerFrom(ctx) // 哪个账号 (UserID)、哪个程序、有哪几种权限
//	if !caller.HasScope("write") { return 没有权限 }
//
// ⚠️ MCP 服务要用【无会话】的方式 (官方 Go 开发包: StreamableHTTPOptions.Stateless)。有会话时, 工具拿到的 ctx 是建会话的
// 那一次请求的: CallerFrom 得到的是当时的权限, 换了人拿着会话编号来, 也会被当成原来那个人。
//
// 核对只在请求进来的时候做: 已经开着的长连接 (订阅一类的), 断开与停用管不到它, 要由应用限定最长开多久。
//
// # 两个页面 (应用自己画)
//
// 允许页 (RequestPage 指的那一页): 没登录就先去登录, 登录完带着原来的地址回来 —— 句柄很短, 放得进第三方登录的往返状态。
// 然后后端调 ContinueRequest(句柄, 当前账号): 给了 RedirectURL 就把浏览器送过去; 给了 Prompt 就显示 ——
//
//   - 哪个程序: Program.Name (网址的主机名) 放在最显眼处; ClaimedName 是它自称的, 要标明「未核实」
//   - 用的是哪个账号 (应用自己知道), 让用户看清楚没有点错账号
//   - 要哪几种权限: Scopes 与说明
//   - LocalRedirect 为 true 时多一句提醒: 只有刚刚是自己在电脑上发起的才点允许
//
// 用户点了之后, 表单把 Ticket 与 Handle 原样交回, 后端调 Allow 或 Deny, 再把浏览器送去 Decision.RedirectURL。句柄过期
// (ErrInvalidHandle) 时请用户回到程序里重新连接; ErrPromptChanged (内容变了, 或停了超过 5 分钟) 时用 Handle 再调一次
// ContinueRequest 重新问。
//
// 「已连接的程序」页: Connections 列出、Disconnect 断开。列的是用户允许过、还管用的, 不等于程序现在连着: 程序自己断开 (调了撤销
// 端点) 之后令牌全部失效, 但用户给过的允许还在, 它还列着, 再来连接时不再问 (回调到本机的除外)。LastUsedAt 精确到访问令牌的
// 时长 (默认 1 小时) 左右。
//
// # 应用自己要做好的
//
//   - 认出当前账号: ContinueRequest、Allow、Deny、Connections、Disconnect 相信交来的用户编号就是现在登录的那个人。先把表单
//     读完, 再认人: 反过来的话, 正文传得很慢的一次提交可以在用户改完口令、退出其他登录之后才点下允许
//   - 挡住跨站请求 (允许、拒绝、断开三个表单都要防), 三个都只收 POST
//   - 允许页不许被嵌进别的网站 (Content-Security-Policy: frame-ancestors 'none')。这一页的 CSP 不要带 form-action:
//     提交之后跳去程序的回调地址, 会被它拦下
//   - 用户改口令、找回口令成功之后, 先退出其他登录, 再调 DisconnectAll。借着旧口令连上来的程序, 光改口令赶不走; 库查不出应用
//     漏没漏这一步
//   - 注销时先停用账号, 再调 EraseUser; 停用账号不用另外通知, 每次核对都会问 Accounts
//   - 按来源限流: 授权端点每次写一行库 (用户的浏览器来的, 每个来源每分钟几十次够用); 令牌端点与 MCP 地址每次查库,
//     网页版的程序从它们自己的服务器来, 很多用户共用几个地址, 这两处的限额要放宽
//   - 账号编号不能重复: 两种账号分开放两张表的, 先变成不重复的编号 (见 Accounts)
//   - 停下来时等正在处理的请求做完 (http.Server.Shutdown 返回之后才关库、退出): 用户刚点的断开, 库会做完, 但进程先没了就做不完
//
// # 令牌
//
// 访问令牌是一串随机数, 库里只存它的哈希, 每次调用都查库 (Protect; 不走 HTTP 中间件的用 Authenticate)。所以断开、停用、撤销
// 下一次调用就生效。核对要放在连得到这个库的进程里。续期默认有 10 秒的重用宽限 (Lifetimes.RefreshReuse); 宽限之外, 用过的那一张又出现就整组作废。
//
// 点一次允许默认最长管 90 天, 30 天没用就失效 (Lifetimes); 失效之后程序再来连接, 用户要重新点允许。到期前最后签出的那一张访问令牌
// 用到它自己到期为止 (默认多 1 小时)。
//
// # 哪些程序能来
//
// 程序的 client_id 是一个网址, 上面放着它的说明文件 (名字、回调地址)。只认落在 TrustedPrograms 下的; 从里面删掉一个前缀,
// 它下面的程序立即不能用。取说明文件只在有人来连接时, 已经连着的续期不去取: 对方的网站打不开, 不影响它们。
// 取到的文件写的是别的网址时, 签给它的令牌全部作废。
//
// # 与另外两个入口的关系
//
// 与第三方登录 (sociallogin)、本地注册 (localaccount) 互相独立、互不引用: 用哪一种登录、两种都用都行, 它只问 Accounts
// 「这个编号的账号现在能不能用」。
package mcpaccess
