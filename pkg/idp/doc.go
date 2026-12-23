// Package idp 是 akasha 的身份内核, 做成别的 Go 程序也能导入的库
// (独立模块 github.com/bukahou/akasha/pkg/idp)。
//
// # 应用用哪个入口
//
// 把登录编进自己服务的应用, 用两个互相独立的入口 (各自一个子包, 互不引用):
//
//   - 第三方登录 (sociallogin): 应用自己画「用 Google 登录」之类的按钮; 库走上游往返并核对回调, 第一次登录自动建号
//     (准不准由应用定), 把结果交给应用建自己的会话; 账号只有登录与注销。不签发令牌, 不保存登录状态
//   - 本地注册 (localaccount): 注册、口令登录、找回、改口令与邮箱、会话 (可选)、管理面、注销。只给门面与接口, 不给页面
//
// 两种账号不互通: 第三方账号没有口令 (谁都不能给它设), 本地账号不能绑上游; 同一个邮箱可以在两边各有一个账号,
// 不合并、不互相找。两种账号放一张用户表时, 交给本地注册入口的读取只看本地账号 (localaccounttest.RunLocalView 核对),
// 交给第三方登录入口的 account.Store 只看第三方账号。并排的完整样子见不发布的子模块 examples 的 signinapp。
//
// 给别的应用当登录服务 (OIDC 签发、同意页、「已授权的应用」) 只在 akasha 服务: 应用不自己发证。应用让外部程序 (MCP 客户端等) 代表用户
// 调自己的接口、自己给它们签令牌, 是另一种用法: 入口以后另给, 用同一套底层 (op、consent、keys)。
//
// # Engine: akasha 服务的签发方
//
// 本包的 NewEngine 装配签发方: 调用方给一个 Config (签名私钥与在用公钥集、密钥、账号与协议状态的存储、账号策略、
// 客户端名单、资源、上游的说明、时长、语言、logger、事件通知), 得到一个 Engine —— Register 把全部端点挂到 mux 上,
// Endpoints 列出协议端点的种类 (宿主据此配全局限流与跨源), Run 跑后台任务 (清理过期记录、刷新在用公钥集、取上游的
// 发现文档), Readiness 给出就绪检查项。库不读环境变量: Config 是结构体, 值从哪来由调用方决定。
//
// 托管形 (Config.SignIn 零值; akasha 服务就是): 授权请求停车后去库的登录页, 每次经上游登录, 回来后库自己续跑;
// 同意页、「已授权的应用」页、说明页都是库的。端点挂在根下。
//
// # 内置签发形 (已弃用)
//
// v0.7.0 起 Engine 还有一种装法: 应用把签发编进自己的服务 (SignIn.ResumeURL 非 nil; 端点可以挂在 Config.Mount 下),
// 用自己的登录状态认人, 经 ContinueAuthorize、ApproveConsent / DenyConsent、AuthorizedApps / RevokeAuthorization
// 续跑授权; 另有绑定与上游再认证的往返 (BeginLink、BeginReauth)、解绑与列出 (UnlinkUpstream、
// LinkedUpstreams)、注销 (DeleteAccount / AdminDeleteAccount)。这些入口都已弃用 (标了 Deprecated), 照常能用。
// 不再提供的是「给别的应用当登录服务」这种用法; 给外部程序签令牌不用它, 等另给的入口。代码先不删: 绑定、注销那几样留给
// akasha 服务以后的账号功能 (再绑一个上游、自己删账号), 续跑授权那几样是新入口的底子。新应用不要用它 ——
// 第三方登录用 sociallogin, 本地注册用 localaccount。
//
// 内置签发形的信任边界: 库相信应用传来的身份; 认出当前用户、挡跨站请求 (CSRF, 含应用自己建会话的提交)、挡点击劫持是
// 应用的事。库保证句柄与同意凭证只能是它签出的、没过期、只对那个用户与那一个请求有效; 交出的跳转地址一定是 http(s)。
// 与托管形不同的几件事: prompt=none 照样回 login_required (库不知道应用有没有会话); /token 的 WWW-Authenticate 是
// Basic realm="akasha"; 上游往返 cookie 的默认前缀是 akasha_fed_ (OIDCUpstream.CookiePrefix 可换)。
//
// 上游 (Config.Upstreams) 由库按说明构造 (federation.OIDCUpstream; Google 用 federation.Google):
// 回调地址由 issuer 与前缀推出, 往返 cookie 的密钥由 Secret 派生。构造不访问网络, 发现文档由 Run 在后台取。
//
// 签名经 op.ClaimsSigner 这个小接口用 (keys.Signer 是它的实现): 以后要不重启换签名私钥, 在这个接口后面
// 换实现, 调用方式不变。自己保管密钥的应用用 keys 包生成、写出、读回私钥与公钥集
// (GenerateSigningKey、MarshalPrivateKey / ParsePrivateKey、MarshalPublicKeys / ParsePublicKeys、OpenStaticKeySet)。
//
// op 与 keys 只经 Engine 用, 不要自己拆开装配: Engine 另外管着几件事 —— 启动时核对签名公钥已公布 (keys.ActiveKeySet 的
// RequirePublished)、定期刷新公钥集 (不跑 RunRefresh 也不报错, 只是一直不更新)、清理过期记录、就绪检查。请求体的大小由宿主限
// (akasha 服务是 64 KB; 不限的话, 标准库对表单的上限是 10 MB)。
//
// max_age 的实情: 托管形每次授权都重新走一遍上游, 所以总是满足它; 但上游 (例如 Google) 可能沿用自己的会话, 不让用户重新输入
// 凭据。应用要的是「刚刚输过口令」时, max_age 做不到。
//
// 子包各管一件事: 两个入口 (sociallogin 第三方登录、localaccount 本地注册)、协议核心 (op)、同意页与同意记录 (consent)、
// 上游 broker (federation)、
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
// 现成的实现在 store/sqlstore (只用 database/sql, 方言有 SQLite 与 MySQL / TiDB): 不带驱动、不建表, 建表语句
// 由它给出, 应用放进自己的迁移。对 SQLite 等的契约测试与示例应用在不发布的子模块 examples
// (自带 go.mod, 不打 tag, 驱动只在那里): signinapp (两个入口并排)、localapp (只用本地注册入口)、
// embedapp (内置签发形的测试宿主, 不是给应用照抄的示例)。
// 日志写进 Config.Logger (nil = slog.Default()), 请求内的日志都带请求的 ctx。
// akasha 服务自己就是「库 + 外壳」: 外壳负责配置、数据库、表结构与进程, 用的是同一套接口。
//
// 本模块不引用 akasha 主模块; 依赖方向单向, 主模块用本模块。
package idp
