// Package idp 是 akasha 的身份内核, 做成别的 Go 程序也能导入的库
// (独立模块 github.com/bukahou/akasha/pkg/idp)。
//
// 入口是本包的 NewEngine: 调用方给一个 Config (签名私钥与在用公钥集、密钥、账号与协议状态的存储、
// 账号策略、客户端名单、资源、上游的说明、确认身份的方式、时长、语言、logger、事件通知), 得到一个
// Engine —— Register 把全部端点挂到 mux 上, Endpoints 列出协议端点的种类 (宿主据此配全局限流与跨源),
// Run 跑后台任务 (清理过期记录、刷新在用公钥集、取上游的发现文档), Readiness 给出就绪检查项。
// 库不读环境变量: Config 是结构体, 值从哪来由调用方决定。
//
// # 两种形态
//
// 托管形 (Config.SignIn 零值; akasha 服务就是): 授权请求停车后去库的登录页, 每次经上游登录, 回来后
// 库自己续跑; 同意页、「已授权的应用」页、说明页都是库的。端点挂在根下。
//
// 内置形 (SignIn.ResumeURL 非 nil): 应用把库嵌进自己的服务, 用自己的账号与登录状态。端点可以挂在路径
// 前缀下 (Config.Mount)。停车的请求经 ResumeURL 交给应用的页面; 应用确认是谁之后调 ContinueAuthorize,
// 要问同意时自己画界面, 用户决定后调 ApproveConsent / DenyConsent; 「已授权的应用」用 AuthorizedApps /
// RevokeAuthorization。这些入口不写 HTTP 响应, 交回浏览器该去的地址。上游登录成功后交给
// SignIn.AfterUpstream, 由应用建自己的会话; 没成功交给 SignIn.UpstreamFailed (原因分开: 账号停用 banned、
// 账号策略不准建号 not_admitted; 这次登录是为了一次授权时带着请求的句柄, 应用可直接 DenyAuthorize)。
// 要问同意时交回的 ConsentPrompt 带着请求的句柄, 内容变了 (ErrPromptChanged) 用它重新续跑。不用用户名的应用
// 把 account.NoUsername 当 AccountPolicy.Username。RP 发起的登出合规时交给 SignIn.EndSession (可选), 应用
// 结束自己的会话 (只能加 Set-Cookie, 回跳由库决定)。
//
// 应用把本库用进自己的服务有三种用法 (各包注释里的 ①②③ 指这里): ① 只用本地账号模块 (localaccount)、不嵌 Engine;
// ② 只嵌 Engine (内置形)、不用本地账号模块 (账号只经上游登录建); ③ 两者都用 (本地账号与上游登录进同一个账号)。
// 托管形 (akasha 服务) 不在这三种里。
//
// 内置形里与账号有关的入口 (托管形一律回 ErrNotEmbedded: akasha 服务不开本地账号): 应用交来的 Authenticated 可以带
// AMR (认证方式, 写进 id_token 的 amr)。绑定上游与上游再认证的往返 (BeginLink、BeginReauth) 由应用已认证、防跨站的
// 后端请求发起, 在那个响应上种往返的状态; 回调用 SignIn.SessionUser 核对还是同一个人, 结果交给 SignIn.AfterLink /
// AfterReauth (这两条往返不建号、不建会话、不改资料)。解绑与列出用 UnlinkUpstream、LinkedUpstreams (最后一种登录方式
// 不能去掉)。注销用 DeleteAccount / AdminDeleteAccount (account.Deletion 的八步: 停用、本地数据、协议状态、上游撤销、
// 稳定键进墓碑再删用户)。与本地账号模块 (localaccount) 一起用时, 它的 Config 设 PairedWithEngine (注销只走 Engine 的入口),
// 装配时把 accounts.EngineHooks() 放进 AccountPolicy.Local; 上游登录用 SignIn.AfterUpstreamSignIn 拿到上游身份 (federation.UpstreamSignIn), 交给
// accounts.SignIn.WithUpstream。
//
// 信任边界: 库相信应用传来的身份。认出当前用户、挡跨站请求 (CSRF)、挡点击劫持是应用的事。建会话的提交 (口令登录、
// 注册后自动登录、设定码登录) 也要挡跨站 (登录 CSRF; 预会话令牌, 或核对 Sec-Fetch-Site / Origin, 如 net/http 的
// CrossOriginProtection): 否则别的站点能让受害者登进攻击者的账号, 受害者之后发起的绑定 (BeginLink) 把自己的上游身份
// 交给攻击者 —— 库这一侧的核对 (state、目标用户、意图、会话) 都对得上, 挡不住。续跑页与同意界面
// 不许被别的站点嵌进框架 (CSP frame-ancestors 'none' 或 X-Frame-Options DENY; 透明 iframe 诱导用户点「允许」,
// 同意凭证挡不住用户本人的点击); 同意界面的 CSP 若限制 form-action, 要放行这次回调的来源 (允许之后会 302 过去,
// securityheaders.ContentSecurityPolicy 可以直接用)。库保证句柄与同意凭证只能是它签出的、没过期、只对那个用户
// 与那一个请求有效; 交出的跳转地址一定是 http(s)。不经上游建的账号, InternalID 的要求见 account.User。
// 与托管形不同的几件事: prompt=none 照样回 login_required (库不知道应用有没有会话); /token 的
// WWW-Authenticate 是 Basic realm="akasha"; 上游往返 cookie 的默认前缀是 akasha_fed_ (OIDCUpstream.CookiePrefix 可换)。
//
// 上游 (Config.Upstreams) 由库按说明构造 (federation.OIDCUpstream; Google 用 federation.Google):
// 回调地址由 issuer 与前缀推出, 往返 cookie 的密钥由 Secret 派生。构造不访问网络, 发现文档由 Run 在后台取。
//
// 签名经 op.ClaimsSigner 这个小接口用 (keys.Signer 是它的实现): 以后要不重启换签名私钥, 在这个接口后面
// 换实现, 调用方式不变。自己保管密钥的应用用 keys 包生成、写出、读回私钥与公钥集
// (GenerateSigningKey、MarshalPrivateKey / ParsePrivateKey、MarshalPublicKeys / ParsePublicKeys、OpenStaticKeySet)。
//
// 子包各管一件事: 协议核心 (op)、同意页与同意记录 (consent)、上游 broker (federation)、
// 托管的登录页 (login)、按网址认客户端 (clientmeta)、签名、验签与在用公钥集 (keys)、客户端名单 (client)、
// 资源登记 (resource)、账号规则与策略 (account)、界面文案与语言协商 (i18n)、按键限流 (ratelimit)、
// RP 一侧的协议 (rp)、页面的安全响应头 (securityheaders)、协议状态的存储合在一起 (store)、
// 事件通知 (audit)、HTTP 黑盒测试 (conformance: 任何宿主都能对着自己跑)。
// 各包之间的依赖方向由本目录的 arch_test.go 比对。
//
// 库不连数据库、不带数据库驱动与迁移工具: 要持久化的东西经子包里的小接口
// (account.Store、keys.KeyRegistry、op.GrantRecords、op.PairwiseSubStore、consent.Store) 交给调用方实现;
// 协议状态的几个存储由 store 包合成一个 store.Records。每种存储都有内存实现与契约测试
// (account/accounttest、store/storetest 逐个方法、op/optest 判定与存储合起来), 调用方的实现跑同一组。
// 现成的实现在 store/sqlstore (只用 database/sql, 方言先只有 SQLite): 不带驱动、不建表, 建表语句
// 由它给出, 应用放进自己的迁移。对 SQLite 的契约测试与一个示例内置应用在不发布的子模块 examples
// (自带 go.mod, 不打 tag, 驱动只在那里)。
// 日志写进 Config.Logger (nil = slog.Default()), 请求内的日志都带请求的 ctx。
// akasha 服务自己就是「库 + 外壳」: 外壳负责配置、数据库、表结构与进程, 用的是同一套接口。
//
// 本模块不引用 akasha 主模块; 依赖方向单向, 主模块用本模块。
package idp
