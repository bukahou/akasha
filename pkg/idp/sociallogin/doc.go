// Package sociallogin 第三方登录入口: 应用自己画的「用 Google 登录」(或任意标准 OIDC 上游) 按钮背后的那一段 ——
// 把人送去上游、接住回调并核对 (state 绑定这个浏览器、PKCE、nonce、验 id_token)、第一次登录自动建号 (批不批准由应用定)、
// 把结果交给应用建自己的会话; 以及这类账号的注销。它不签发任何令牌, 不保存登录状态, 不给账号设口令。
//
// # 装配
//
//	social, err := sociallogin.NewSocialLogin(sociallogin.Config{
//		PublicURL: "https://app.example.com",
//		Mount:     "/auth",
//		Secret:    cookieSecret, // 至少 32 字节的随机值, 只给它用
//		Upstreams: []federation.OIDCUpstream{federation.Google(clientID, clientSecret)},
//		Accounts:  socialAccounts, // account.Store: 用户 + 上游身份
//		AfterSignIn: func(w http.ResponseWriter, r *http.Request, s federation.UpstreamSignIn) {
//			// 建自己的会话, 记下 s.User.ID 与 s.At; s.Created = 这次刚建的号
//			http.Redirect(w, r, homeOr(s.Next), http.StatusFound)
//		},
//		Failed: func(w http.ResponseWriter, r *http.Request, f federation.UpstreamFailure) {
//			// 按 f.Reason (federation.Reason*) 画提示
//		},
//		Deletion: sociallogin.DeletionConfig{Eraser: socialAccounts},
//	})
//	social.Register(mux) // <Mount>/federation/{upstream}/start 与 …/callback
//	go social.Run(ctx)   // 后台取各上游的发现文档; 取到之前那个上游暂不可用, 其余照常
//
// NewSocialLogin 不访问网络。启动时可以有时限地调一次 DiscoverUpstream, 取不到照常启动。
//
// # 按钮与回调
//
// 按钮链到 StartURL(上游名, next): 上游名取自 UpstreamNames (按名字排序); next 是登录之后要回到的本站路径,
// 过不了 Config.SafeNext (默认只认本站路径) 的被丢掉。在上游处 (例如 Google 的控制台) 登记的回调地址是
// <PublicURL><Mount>/federation/<上游名>/callback —— federation.CallbackURLAt(PublicURL, Mount, 上游名) 算出的就是它,
// 必须逐字一致。往返状态放在一个 cookie 里 (默认前缀 akasha_fed_、Path <Mount>/federation/; PublicURL 是 https 时只走 https)。
//
// 回调核对完、账号裁决完之后调 AfterSignIn (成功) 或 Failed (没成功: 取消、往返状态不对、上游出错或暂不可用、账号停用、
// 准入不放行、服务器出错)。不认识的上游名回 404 (Config.Pages 可换成应用的页面)。
//
// # 批不批准
//
// 两种做法都行: 建号之前拦 —— Config.Policy.Admit 返回 false 时这次登录以 not_admitted 交给 Failed, 什么都不建;
// 先建、再审 —— 审批状态由应用的账号存储在建号的同一条插入里写好 (「待审批」; 用现成的 store/sqlstore 时
// 另放一张应用自己的表, 没有批准记录就当没批准), AfterSignIn 每次都看它决定给不给会话。
// 不要拿 s.Created 当审批的依据 (它只适合提示、通知): 它为 true 的那一次, 应用还没记下「待审批」就出错或退出了, 下一次登录它是
// false, 这个账号就像批准过的一样; 同一个新身份并发登录时, 也只有一次为 true。示例: examples/signinapp 的 SocialNeedsApproval。
// 停用一个账号: 让账号存储给出的 User.Enabled 为 false, 之后它的登录以 banned 交给 Failed。
//
// 身份键是 (上游身份键, 上游给的编号), 一个上游身份一个账号, 不按邮箱认亲。每次登录按上游这次给的刷新邮箱、名字、头像
// (用户名不动)。邮箱只是上游的说法: 不拿它认人、找回口令或证明身份。
//
// # 注销
//
// DeleteAccount (本人) 要「刚登录过」: 会话里记着的 At 到现在不超过 DeletionConfig.ReauthWindow (默认 10 分钟), 太久了回
// ErrReauthenticate —— 让用户再点一次登录按钮, 回来之后在确认页上写明要删的是哪个账号, 再调。AdminDeleteAccount (管理员) 免这一条。
// 两者都跑同一个编排: 否决 (DeleteHooks.Before) → 停用 → 删用户与它的上游身份 → 应用删业务数据 (DeleteHooks.After)。
// 每一步幂等, 某一步失败就停, 再调一次从头走; 停用最先动数据, 中途失败的账号已经登录不了, 之后由应用在服务端重试 AdminDeleteAccount。
//
// 入口不核对交来的编号是不是第三方账号 (删用户之后重跑时账号已经读不到, 读不到就拒绝的话重跑永远走不完)。两种账号放一张
// 表时由交给它的 Eraser 守: MarkDeleting 遇到本地账号的编号返回错误 (注销停在停用那一步, 后面的删用户与 After 都不跑),
// 账号已不存在时照常返回 nil。
//
// # 与本地注册入口的关系
//
// 本地注册入口 (localaccount: 注册、口令登录、找回……) 与本入口互相独立、互不引用, 两种账号不互通: 第三方账号没有口令
// (谁都不能给它设), 本地账号不能绑上游; 同一个邮箱可以在两边各有一个账号, 不合并、不互相找。两种账号放一张用户表时,
// 交给本入口的 account.Store 只看第三方账号, 交给本地注册入口的读取只看本地账号 (localaccounttest.RunLocalView 核对后者);
// 注销各走各的入口 (本地账号还要清口令、会话与待用的码)。并排的完整样子见不发布的子模块 examples 的 signinapp。
//
// # 应用自己做的
//
// 登录页与失败提示、会话、限流与请求体上限 (全局中间件)、就绪端点 (Readiness 给的都是非必需项)、事件的存储 (Config.Events)。
package sociallogin
