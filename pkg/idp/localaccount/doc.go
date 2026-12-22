// Package localaccount 本地注册入口: 应用自己的账号 (用户名、邮箱、口令) 与它们的注册、认证、找回、会话与管理,
// 只给 Go 门面与接口, 不给页面与 HTTP 处理器。
//
// # 怎么用
//
// 与第三方登录入口 (pkg/idp/sociallogin) 互相独立、互不引用; 应用可以只用其中一个, 也可以并排用。本模块不认识上游身份:
// 两种账号不互通 —— 不绑定、不合并, 同一个邮箱可以各有一个账号; 第三方账号没有口令, 也设不上 (找回、设定码都碰不到它)。
// 这一条靠应用交来的读取 (UserReader、IdentifierStore) 只看本地账号: 两种账号放一张用户表时, 适配层按种类过滤,
// 跑 localaccounttest.RunLocalView 核对 (并排的样子见 examples 的 signinapp)。托管形 (akasha 服务) 不启用本模块。
//
// 构造: NewAccounts(Config)。Config 里按开的功能给应用实现的小接口 (UserReader、IdentifierStore、PasswordStore……)
// 与短期状态的后端 (每一样单独选: memstore、sqlstore、redisstore 或应用自己的)。构造不访问网络、不读写存储。
//
// 门面一个入口、按职责分组: SignIn (登录)、StepUp (近期认证)、Registration、Recovery、Password、Identifiers、
// Methods (登录方式)、Sessions (可选)、Deletion、Admin。登录与近期认证是流程: 每一步返回 Step, 说下一步可以做什么;
// 只开口令、没有待办时一次调用就是 StepDone。走完得到 Authentication (谁、何时、用了哪些方式、到了哪一级),
// 应用放进自己的会话, 敏感操作时原样交回来当凭证。
//
// 错误: *Error 带稳定的 Code (AllCodes) 与结构化字段; errors.Is(err, CodeThrottled) 之类判断。
// 事件: 经 audit.Observer 在请求的 ctx 里同步通知 (种类见 audit.AllKinds; 降级类的见 audit.Kind.Degraded)。
//
// 会话: 库管的会话是可选的一整块 (给了 Config.Sessions 与 IssueAccess 才有); 自己管会话的应用给 Config.Revoker,
// 把认证结果的方式、等级、时刻存进自己的会话。只验令牌的进程用 NewRevocationChecker (只要 EpochStore)。
// 登出所有人 (Admin.RevokeEveryone) 先推进全站纪元、再吊销全部会话 (库管的, 或经 Revoker)。
//
// 管理面 (Admin) 不要求近期认证, 「谁能调」是应用的权限检查 (宜对管理员的写操作先要近期认证); 操作者经 WithActor
// 放进 ctx。管理员不直接写别人的口令:
// 重置是发一个设定码 (发信, 或交回给管理员转交), 本人凭「登录名 + 码」在 Registration.AcceptSetup 自己设。
//
// 找回 (Recovery) 只给已经有口令的账号发信: 邀请来的、还没设过口令的, 与口令被管理员去掉的, 申请找回不发信 (对外照样
// 说已受理), 要管理员重发设定码 —— 管理页用 Admin.Methods 看得出账号有没有口令。
//
// 知道登录名的人不停输错, 能让账号维度一直处于退避中。要让本人仍有路走, 给两样 (都是可选的, 建议都给):
//   - Keys.Devices: 走完登录时 Step.Device 给出这台设备的凭据 (DeviceCredentials), 应用存进 cookie、之后原样带上。登录过的设备
//     输错的次数、找回的名额与码都单独一份, 别人在别处怎么试都碰不到。
//   - Config.RecoveryLink: 找回信里另放一个长链接, 猜不中, 不按次数作废, 后发的不顶掉先发的。没有凭据的新设备凭它走得通。
//
// 口令一换 (不论从哪条路) 或被去掉, 之前的凭证全部作废, 与凭证本身无效同一个回答, 各留一个事件
// (audit.PasswordStaleCredentialRejected): 还没用的找回码与设定码要重新申请、由管理员重发 (口令被去掉时设定码仍可用: 它正是
// 用来设新口令的); 停在待办上的、正在核对口令的、走完了还没建会话的登录都要重新登录。最后一种只在用库的会话
// (Accounts.Sessions)、并把 Step.Done 原样交给 Start 时才拦得住; 应用自己管会话的, 拿到结果就要马上建。
// 两方同时设口令时先写的一方赢 (PasswordStore.SavePassword 是带条件的写)。
//
// 注销: Deletion.Delete 与 Admin.DeleteAccount 走 account.Deletion 的同一个编排; 应用自己删用户的任何路径都要走它们,
// 或至少调 Deletion.EraseLocalData (库的表没有外键连应用的用户表)。自助注销在停用那一步之后失败时, 本人已登录不了
// (拿不到新的近期认证), 账号停在「停用但没删」: 由应用在服务端重试 Admin.DeleteAccount (每一步幂等, 从头走)。
// 过期数据: RunMaintenance (或自己定时调 PurgeExpired)。
//
// 口令泄露 (或怀疑被盗) 时: 用 Admin.IssueSetupCode{Reason: SetupReset, RevokeNow: true} (旧口令立即失效、踢掉全部会话,
// 只有收到码的本人能设新口令)。必须设 RevokeNow: 不设的话旧口令仍有效, 知道它的人自己改一次口令, 设定码就作废了。
// 「下次登录必须改口令」(PasswordRecord.MustChange) 只给 Admin.Bootstrap 的初始口令用: 它挡不住已经拿到旧口令的人 ——
// 谁先登录, 谁就设成了自己的口令。
//
// 发信: 要发信的对外流程 (注册、找回) 在任何账号查找之前先问发信能不能用 (没配、或 MessageAvailability 说不能用 →
// CodeDeliveryUnavailable); 码的签发与投递、各种通知都在请求之外做, 失败只发事件, 库不重试。信按 messages.Catalog
// 渲染 (三语, 可整份替换), 结构化字段 (用途、通知种类、码、有效期) 一并交给 MessageSender, 应用也可以完全用自己的模板。
//
// # 不可换的规则 (没有开关)
//
// 口令校验只有一个调用点, 用户不存在、认不出的哈希也做等量的工作; 凡与凭据相关的失败对外同一个码;
// 计数键含提交的原文 (另计它的规范写法, 与找到的账号的存值或大小写折叠之后的键; 登录过的设备只计它自己的键)、各维互相独立; 拒绝不变慢; 各种码只存 HMAC、一次性; refresh 只存哈希, 一条会话用过的任何一张再来都是重放, 会话已失效时只是已登出;
// 不按邮箱认亲; 邮箱验证码不算第二因素;
// 找回不绕过第二因素; 加登录方式与找回一定发通知 (账号有可通知的地址时)。
//
// # 从 gokit localauth 换过来
//
// 这里与各处注释里的 gokit 是 github.com/bukahou/gokit, 它的 localauth 模块 (github.com/bukahou/gokit/localauth) 是本模块的前身。
//
// 认得原来的持久格式 (换过来不让任何人重新登录): bcrypt 口令哈希照样校验并在登录成功时升级成 argon2id;
// refresh 令牌与它的哈希照样认 (搬会话行时家族那一列留空), 续一次换成带家族的新格式; 验证码的 HMAC 输入 (用途 \0 主体 \0 码) 与三个用途的字符串
// (原来的 pepper 放进 Config.Keys.Codes.Current; 在途的找回码里没有口令的指纹, 不随口令作废); 登录计数的键 (账号维度 = 登录名原文、来源维度 = 来源原文);
// 发码限量的键 (send:<用途>:<地址>、send:ip:<来源>; 新加 send:day:<地址>、send:recover_password_day:<地址> 与 send:global); 吊销纪元的语义。
// 计数存储现在按维度 (CounterDimension) 调用: 原来分开的两张计数表各对应一维; 原来的「最近一次失败」就是衰减的起点
// (CounterState.DecayFrom)。键要逐字节比较, 见 CounterStore。
//
// 事件沿用原名 (告警规则按名字匹配)。localauth 的 AuditEvent 字段在 audit.Event 里的位置:
//
//	localauth AuditEvent      audit.Event
//	Kind                      Kind (原来的 31 个名字里 29 个不变, 见 audit 包; 另 2 个不再发出:
//	                          session.password_changed 由「改口令直接吊销其它会话」取代 (session.revoked、
//	                          password.changed), password.reissue_failed 由 PasswordChanged.ReissueAt 取代 (应用自己重签))
//	Username (提交的登录名)     Attempted (截到 64 个字符)
//	UserID                    UserID
//	ClientIP                  Source
//	At                        Time
//	Detail                    Detail (另有结构化的 Count、Dimension、Reason)
//
// 新流程的事件新起名, 不与旧名冲突 (account.created_by_admin、password.rehashed、account.deleted……)。
// 没有口令的账号设了口令沿用 password.initialized。
package localaccount
