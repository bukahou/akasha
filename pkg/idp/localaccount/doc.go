// Package localaccount 身份内核的本地账号模块: 应用自己的账号 (用户名、邮箱、口令) 与它们的认证、找回、
// 会话与管理, 只给 Go 门面与接口, 不给页面与 HTTP 处理器。
//
// # 怎么用
//
// 用法 ① 只用本模块、不嵌 Engine (第三方登录由应用自己当 OIDC 客户端, 经 pkg/idp/rp 接外部的身份服务);
// 用法 ② 只嵌 Engine、不用本模块 (账号只经上游登录建, 见 pkg/idp 的包说明);
// 用法 ③ 与 Engine 一起内置 (Config.PairedWithEngine; 装配时把 EngineHooks 交给 Engine, 注销改走 Engine.DeleteAccount /
// AdminDeleteAccount)。从 ① 走到 ③ 不换本模块。托管形 (akasha 服务) 不启用本模块。
//
// 与 Engine 一起内置时, 本模块认的「邮箱已验证」与上游登录刷新的 email_verified 分两列存 (见 IdentifierStore): 本模块那一列
// 只由本模块的验证流程写。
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
//
// 管理面 (Admin) 不要求近期认证, 「谁能调」是应用的权限检查 (宜对管理员的写操作先要近期认证); 操作者经 WithActor
// 放进 ctx。管理员不直接写别人的口令:
// 重置是发一个设定码 (发信, 或交回给管理员转交), 本人凭「登录名 + 码」在 Registration.AcceptSetup 自己设。
//
// 注销 (用法 ①; 用法 ③ 走 Engine 的注销, 这两个入口回配置错误): Deletion.Delete 与 Admin.DeleteAccount 走 account.Deletion
// 的同一个编排; 应用自己删用户的任何路径都要走它们,
// 或至少调 Deletion.EraseLocalData (库的表没有外键连应用的用户表)。自助注销在停用那一步之后失败时, 本人已登录不了
// (拿不到新的近期认证), 账号停在「停用但没删」: 由应用在服务端重试 Admin.DeleteAccount (每一步幂等, 从头走)。
// 过期数据: RunMaintenance (或自己定时调 PurgeExpired)。
//
// 口令泄露时: 用 Admin.IssueSetupCode{Reason: SetupReset, RevokeNow: true} (旧口令立即失效、踢掉全部会话, 只有收到码的
// 本人能设新口令)。「下次登录必须改口令」(PasswordRecord.MustChange) 只给 Admin.Bootstrap 的初始口令用: 它挡不住已经
// 拿到旧口令的人 —— 谁先登录, 谁就设成了自己的口令。
//
// 发信: 要发信的对外流程 (注册、找回) 在任何账号查找之前先问发信能不能用 (没配、或 MessageAvailability 说不能用 →
// CodeDeliveryUnavailable); 码的签发与投递、各种通知都在请求之外做, 失败只发事件, 库不重试。信按 messages.Catalog
// 渲染 (三语, 可整份替换), 结构化字段 (用途、通知种类、码、有效期) 一并交给 MessageSender, 应用也可以完全用自己的模板。
//
// # 不可换的规则 (没有开关)
//
// 口令校验只有一个调用点, 用户不存在、认不出的哈希也做等量的工作; 凡与凭据相关的失败对外同一个码;
// 计数键含提交的原文 (另计找到的账号的存值或大小写折叠之后的键)、各维互相独立; 拒绝不变慢; 各种码只存 HMAC、一次性; refresh 只存哈希, 轮换区分重放与已登出;
// 不按邮箱认亲; 一个上游身份只属于一个账号; 最后一种登录方式不能去掉; 邮箱验证码不算第二因素;
// 找回不绕过第二因素; 加登录方式与找回一定发通知 (账号有可通知的地址时)。
//
// # 从 gokit localauth 换过来
//
// 持久格式不变 (换过来不让任何人重新登录): bcrypt 口令哈希照样校验并在登录成功时升级成 argon2id;
// refresh 令牌与哈希的格式、会话的「当前 / 上一个哈希」; 验证码的 HMAC 输入 (用途 \0 主体 \0 码) 与三个用途的字符串
// (原来的 pepper 放进 Config.Keys.Codes.Current); 登录计数的键 (账号维度 = 登录名原文、来源维度 = 来源原文);
// 发码限量的键 (send:<用途>:<地址>、send:ip:<来源>; 新加 send:day:<地址> 与 send:global); 吊销纪元的语义。
// 计数存储现在按维度 (CounterDimension) 调用: 原来分开的两张计数表各对应一维。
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
// 新流程的事件新起名, 不与旧名冲突 (account.created_by_admin、password.rehashed、identity.linked……)。
// 没有口令的账号设了口令沿用 password.initialized。
package localaccount
