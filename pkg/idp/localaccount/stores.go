package localaccount

import (
	"context"
	"errors"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/session"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/verification"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 短期状态的存储接口。每一样单独选后端 (memstore、sqlstore、redisstore 或应用自己的), 同一个应用里不同状态
// 可以放在不同的地方。多副本部署要的是共享 (SQL 的原子语句同样多副本安全), 不一定是 Redis。
// 每个接口都有 Purge: 删掉过期超过保留期的数据, 幂等, 多副本同时跑无害。
//
// 方法名都带着对象 (PeekCounter、IssueCode……), 一个类型可以同时实现几个接口而不撞名。

// 自己实现存储时各个键列要留的宽度 (字节)。库现在用到的都更短; 编号由应用定的 (用户编号) 不要超过它。
const (
	// MaxFlowKeyBytes FlowStore 的键
	MaxFlowKeyBytes = 128
	// MaxCodePurposeBytes、MaxCodeSubjectBytes CodeRecord 的用途与主体 (邮箱地址或用户编号)
	MaxCodePurposeBytes = 64
	MaxCodeSubjectBytes = 255
	// MaxEpochKeyBytes EpochStore 的键 (用户编号; 空串是全站纪元)
	MaxEpochKeyBytes = 128
	// MaxUserIDBytes 会话与口令行里的用户编号
	MaxUserIDBytes = 128
)

// FlowStore 流程状态 (登录、近期认证跨多次请求的中间状态; 有效期默认 10 分钟)。键最长 MaxFlowKeyBytes 字节,
// 值是不透明的字节 (不是文字: 列用二进制类型)。
type FlowStore interface {
	// PutFlow 写入 (同键覆盖); ttl 是这一条还能活多久。
	PutFlow(ctx context.Context, key string, value []byte, ttl time.Duration) error
	// TakeFlow 取出并删除, 原子: 并发拿同一个键只有一方拿到。没有 (或已过期) 时 found 为 false, 不是错误。
	TakeFlow(ctx context.Context, key string) (value []byte, found bool, err error)
	// PurgeFlows 删掉在 before 之前过期的。
	PurgeFlows(ctx context.Context, before time.Time) (int64, error)
}

// CounterState 一个计数键的原始事实 (判定结果不在存储里)。
type CounterState = attempts.State

// CounterDecay 自增时要顺带做的衰减: 每过完整的一段 Interval 次数减一, 次数到 Ceiling 封顶。零值 = 不衰减、不封顶
// (发码限量与码的累计失败)。登录的两维由门面按 Policy.Login 给出。规则的 Go 写法是它的 Bump 方法 (能在一把锁里读改写的
// 存储直接用它), Validate 核对取值 (存储拿到不合法的要报错)。
type CounterDecay = attempts.Decay

// CounterDimension 一个计数属于哪一维。各维互相独立: 同一个键字符串在两维里是两个计数
// (登录名完全可以填成一个地址)。实现按维度分表、分前缀, 或把维度并进主键。
type CounterDimension = attempts.Dimension

// 计数的维度 (字符串值稳定; 实现按 AllCounterDimensions 穷举)。
const (
	// CounterLoginAccount 登录失败, 键是提交的登录名原文、找到的账号的存值, 或折叠大小写之后的键 (门面选好的)
	CounterLoginAccount = attempts.DimAccount
	// CounterLoginSource 登录失败, 键是来源
	CounterLoginSource = attempts.DimSource
	// CounterSendAddress 发码, 键是 send:<用途>:<地址> 与 send:day:<地址>
	CounterSendAddress = attempts.DimSendAddress
	// CounterSendSource 发码, 键是 send:ip:<来源>
	CounterSendSource = attempts.DimSendSource
	// CounterSendGlobal 发码, 键是 send:global
	CounterSendGlobal = attempts.DimSendGlobal
	// CounterCodeFailures 码校验失败跨重发累计, 键是 code:<用途>:<主体>
	CounterCodeFailures = attempts.DimCodeFailures
)

// AllCounterDimensions 全部维度。
func AllCounterDimensions() []CounterDimension { return attempts.AllDimensions() }

// CounterStore 失败计数与限量计数。
//
// 键最长 MaxCounterKeyBytes (255) 字节 (更长的由门面换成摘要, 交到存储的不会更长), 维度的名字最长 32 字节。键要逐字节比较:
// 大小写、重音、结尾空格不同的都是不同的计数 (MySQL 用 VARBINARY 或 _bin 的排序规则)。换着大小写试同一个登录名由门面另计一个
// 折叠过的键来挡; 存储再不分大小写, 同一次失败就会计两回, 门槛减半, 键里的用户编号还会把不同的人并在一起。
// 键里含登录名 (常常是邮箱), 按个人信息对待; 对不存在的登录名同样计数, 键空间可被任意扩张, 必须有清理 (PurgeCounters),
// 且保留期要长于最长的退避窗口。
//
// 发码限量与码的累计失败是固定窗口、不清零: 窗口从一个键第一次计数起一段接一段地排, 第一段计在键本身,
// 之后各段另计在「键 + NUL + "w" + 段起点的 Unix 秒」上 (同样由 PurgeCounters 清)。
type CounterStore interface {
	// PeekCounter 只读 (存着的原值, 不做衰减); 没有这个键时返回零值。
	PeekCounter(ctx context.Context, dim CounterDimension, key string) (CounterState, error)
	// BumpCounter 计一次, 返回【本次】计完之后的状态。减掉该衰减的、加一、读回必须在同一个原子操作里: 读-改-写会在多副本下
	// 丢计数, 「计完之后再查一次」会读到别人的那一次。
	//
	// decay 不是零值时 (now 与起点都按整秒), k = 起点到 now 之间完整的间隔数 (now 早于起点时为 0):
	//
	//	次数 = min(封顶, max(0, min(封顶, 次数) − k) + 1)
	//	起点 = 起点 + k × 间隔        ← 减到 0 时也只前移 k 段, 不要设成 now
	//
	// decay 是零值时: 次数加一, 起点 = now。新建的键: 次数 1, 首次与起点都是 now。
	// 只在读的时候减、存储里只加不减的实现, 会让人多的出口几天之后谁都登录不了。
	BumpCounter(ctx context.Context, dim CounterDimension, key string, now time.Time, decay CounterDecay) (CounterState, error)
	// ResetCounter 清掉; 不存在时返回 nil。
	ResetCounter(ctx context.Context, dim CounterDimension, key string) error
	// PurgeCounters 删掉起点 (CounterState.DecayFrom) 早于 before 的。起点早于最近一次计数不到一个衰减间隔。
	PurgeCounters(ctx context.Context, before time.Time) (int64, error)
}

// CodeRecord 一条码的非机密视图 (不含码, 不含哈希)。
type CodeRecord = verification.Record

// MaxCodePayloadBytes 库放进 CodeRecord.Payload 的最长多少字节。自己实现 CodeStore 时列宽至少留 512。
const MaxCodePayloadBytes = verification.MaxPayloadBytes

// CodeStore 验证码与设定码。参数里只有哈希, 「存明文」在类型上写不出来; 哈希是 32 字节的 HMAC-SHA256。
// 用途最长 MaxCodePurposeBytes 字节, 主体最长 MaxCodeSubjectBytes 字节; 一个 (用途, 主体) 只有一行。
type CodeStore interface {
	// IssueCode 写入一条新记录 (次数从 0 起), 返回存储生成的新编号。同 (主体, 用途) 的旧行就此作废: 一人一码, 重发即覆盖,
	// 旧编号不能再计次、再消费, 也动不到新的这条。
	IssueCode(ctx context.Context, rec CodeRecord, hash []byte) (id string, err error)
	// FindPendingCode 该 (用途, 主体) 下未消费的行及其哈希; 没有时 found 为 false, 不是错误。
	FindPendingCode(ctx context.Context, purpose, subject string) (rec CodeRecord, hash []byte, found bool, err error)
	// BumpCodeAttempts 原子加一, 返回【本次】加之后的值 (不是读到的旧值加一: 并发的猜测会都以为自己没到上限)。
	// 没有这个编号 (含已被重发作废的) 时返回 0 与 nil。
	BumpCodeAttempts(ctx context.Context, id string) (int, error)
	// ConsumeCode 一次性消费: 单条原子语句、按受影响行数判定, 并发拿同一个码只能有一个成功。
	ConsumeCode(ctx context.Context, id string, at time.Time) (bool, error)
	// DeleteCodesBySubject 删掉一个主体的全部码 (注销时清找回码等)。
	DeleteCodesBySubject(ctx context.Context, subject string) (int64, error)
	// PurgeCodes 删掉在 before 之前过期的。
	PurgeCodes(ctx context.Context, before time.Time) (int64, error)
}

// RefreshHashes 一张 refresh 令牌交给存储的样子 (都是 SHA-256 的 32 字节原值, 不含明文):
//   - Token 整张令牌的哈希, 每次续期都换;
//   - Family 家族密钥的哈希, 一条会话从建立到结束不变。gokit localauth 的旧令牌没有家族, 为空。
type RefreshHashes = session.RefreshHashes

// RotateOutcome 一次轮换的结果 (「重放」与「已登出」的分水岭)。零值是 RotateUnknown: 实现漏了赋值时,
// 后果是拒绝这一次, 而不是放行, 也不是吊销该用户全部会话。
type RotateOutcome = session.RotateOutcome

const (
	// RotateUnknown 这张令牌查无来历
	RotateUnknown = session.RotateUnknown
	// RotateRotated 轮换成功
	RotateRotated = session.RotateRotated
	// RotateReplayed 家族对得上一条有效会话, 却既不是当前的也不是上一个: 更早用过的又拿来换; 返回的记录必须带 UserID
	RotateReplayed = session.RotateReplayed
	// RotateRevoked 会话已失效 (吊销、过期), 不论拿来的是当前的、上一个还是更早的 (正常事件, 不是重放); 返回的记录带 UserID
	RotateRevoked = session.RotateRevoked
	// RotateJustReplaced 会话有效, 命中上一个哈希: 刚换掉的那一张; 返回的记录必须带 UserID 与 RotatedAt。门面只对它给
	// 重用宽限期 (SessionPolicy.RefreshReuseGrace), 其余按重放处置
	RotateJustReplaced = session.RotateJustReplaced
)

// Device 设备信息: 给用户在会话列表里认出「这是不是我」。
type Device struct {
	// Description 设备描述 (应用给的, 如浏览器与系统)
	Description string
	// Source 解析过的可信来源地址; 不得是整条转发链 (那是客户端可以随便写的)
	Source string
}

// SessionRecord 一条会话的非机密视图 (不含 refresh 的明文与哈希)。
type SessionRecord struct {
	// ID 会话编号, 由存储生成 (进 access 令牌的 sid, 判定「当前会话是哪条」不需要 refresh 明文)
	ID     string
	UserID account.UserID
	// CreatedAt 会话建立的时刻 (轮换不改它: 改口令之前建立的会话按它失效)
	CreatedAt    time.Time
	LastActiveAt time.Time
	ExpiresAt    time.Time
	// RotatedAt 最近一次轮换的时刻 (重用宽限期用)
	RotatedAt time.Time
	Device    Device
	// Methods、Level、AuthenticatedAt 会话带着的认证信息 (近期认证之后由 ElevateSession 更新)
	Methods         []MethodKind
	Level           AssuranceLevel
	AuthenticatedAt time.Time
}

// SessionStore 库管的会话 (可选整块; 自己管会话的应用不给)。
//
// 轮换与吊销必须是单条原子语句并以受影响行数判定: 「先查再改」会让两个并发的续期各自通过,
// 一条会话分裂成两条, 重放检测从此失效。表里要有三列哈希: 当前的 (唯一)、上一个 (可空)、家族的 (唯一, 可空) ——
// 没有家族那一列, 偷到令牌的人自己先续两次, 本人再来就查无来历。
//
// 用户编号最长 MaxUserIDBytes 字节, 两种哈希都是 32 字节。时刻存成整秒时往早里截 (建立时刻进位成晚于真实的, 会逃过吊销)。
//
// 一个用户的会话没有条数上限: 登录一次多一条, 到期之后清理了才没有。列出、吊销一个用户的会话都要走一遍他的全部会话; 有的后端
// 建会话时也走一遍 (redisstore)。要限条数的应用在登录之后按 Sessions.List 吊销最旧的。
type SessionStore interface {
	// CreateSession 建一条会话, 返回落库后的记录 (带存储生成的 ID)。refresh.Family 为空的是从 gokit 搬过来的会话, 照样存
	// (家族那一列存空, 不与别的空值相撞)。
	CreateSession(ctx context.Context, rec SessionRecord, refresh RefreshHashes) (SessionRecord, error)
	// FindSessionByHash 按当前哈希 (RefreshHashes.Token) 查一条有效会话。
	FindSessionByHash(ctx context.Context, hash []byte) (SessionRecord, bool, error)
	// RotateSession 当前哈希是 old.Token 的有效会话: 换成 next.Token (旧的挪进「上一个」), 家族记成 next.Family (门面交来的与
	// 原来的相同; 旧令牌没有家族的, 从这一次起有), 同时更新过期时刻、最近活动、轮换时刻与设备信息, 返回 RotateRotated。
	// 只轮换有效的会话 (条件里带没吊销与 expires_at > 此刻): 漏了过期的条件, 过期的 refresh 就复活了。
	//
	// 没换到时说明是哪一种 (见 RotateOutcome), 并反查出 UserID 填进返回的记录。先按上一个哈希找、再按家族找、再按当前哈希找
	// (old.Family 为空时不按家族找):
	//   - 找到的会话已吊销或已过期 → RotateRevoked, 不论命中的是哪一个哈希;
	//   - 命中上一个哈希 → RotateJustReplaced (带 RotatedAt);
	//   - 命中家族 → RotateReplayed;
	//   - 都没有 → RotateUnknown。
	RotateSession(ctx context.Context, old, next RefreshHashes, newExpiry, at time.Time, device Device) (SessionRecord, RotateOutcome, error)
	// ReissueSession 重用宽限期内的再发: 只在这条会话有效、且上一个哈希仍是 prevHash 时, 把当前哈希换成 next.Token、家族记成
	// next.Family (上一个哈希不动, 宽限期内再来一次仍认得)。被换下来的那个当前哈希不留, 它再来就按家族认成 RotateReplayed。
	// 原子; 条件不满足时 ok 为 false。
	ReissueSession(ctx context.Context, sessionID string, prevHash []byte, next RefreshHashes, newExpiry, at time.Time) (SessionRecord, bool, error)
	// ElevateSession 近期认证之后更新会话带着的认证信息, 同时换新的 refresh (再认证后换新令牌): 与 RotateSession 一样, 旧哈希
	// 要挪进「上一个」、家族记成 next.Family、更新最近活动与轮换时刻 —— 漏了的话, 提升之前就被偷走的那张旧令牌再来时认不出
	// 是重放。只在这条会话属于 userID、有效、当前哈希是 oldHash 时生效; 否则 ok 为 false。
	ElevateSession(ctx context.Context, userID account.UserID, oldHash []byte, next RefreshHashes, methods []MethodKind, level AssuranceLevel, at time.Time) (SessionRecord, bool, error)
	// RevokeSessionByHash 吊销一条 (登出); 找不到不是错误。
	RevokeSessionByHash(ctx context.Context, hash []byte) error
	// RevokeSession 吊销一条: 必须同时匹配 userID, 只按会话编号删是越权 (任何人都能吊销别人的会话)。
	// revoked 为 true = 吊销了 (这条会话属于 userID 且原来有效); 编号不对、不是这个人的、已失效的都是 false 与 nil。
	RevokeSession(ctx context.Context, userID account.UserID, sessionID string) (revoked bool, err error)
	// RevokeUserSessions 吊销该用户全部会话, 返回条数。
	RevokeUserSessions(ctx context.Context, userID account.UserID) (int, error)
	// DeleteUserSessions 删掉该用户的全部会话行 (含已吊销、已过期的; 注销时用: 行里有设备描述与来源地址), 返回删了几行。
	// 没有时返回 0 与 nil (注销重跑会走到)。
	DeleteUserSessions(ctx context.Context, userID account.UserID) (int, error)
	// RevokeOtherSessions 吊销该用户除 keepSessionID 之外的全部会话 (没有这个编号时就是全部)。
	RevokeOtherSessions(ctx context.Context, userID account.UserID, keepSessionID string) (int, error)
	// RevokeSessionsCreatedBefore 吊销所有人的、建立得早于 before 的会话 (登出所有人), 返回条数。行可能很多: 分批做, 每批独立
	// 提交、不超过一两千行, 中途出错时返回已吊销的条数与错误; 重跑接着做。之后才建立的不动 (期间有人重新登录)。
	RevokeSessionsCreatedBefore(ctx context.Context, before time.Time) (int, error)
	// ListUserSessions 该用户的有效会话。
	ListUserSessions(ctx context.Context, userID account.UserID) ([]SessionRecord, error)
	// PurgeSessions 删掉在 before 之前过期的 (含已吊销的: 吊销的行留到过期之后一段时间, 期间拿它的旧令牌来的都认得出是谁的、
	// 已登出, 不与「查无来历」混在一起)。
	PurgeSessions(ctx context.Context, before time.Time) (int64, error)
}

// SessionRevoker 自己管会话的应用给: 改口令、找回之后踢掉会话, 登出所有人 (库的 SessionStore 也满足它)。
// 三个方法的约定与 SessionStore 的同名方法相同 (RevokeSessionsCreatedBefore 按应用自己的会话建立时刻判; 会话表很小的应用
// 不必分批)。
//
// 收到的 ctx 可能比请求活得久: 写口令、踢会话、推纪元这一串不随请求取消 (另带期限), 各个存储与它都一样。
// 不要在实现里用请求结束就没了的东西 (如挂在请求上的事务)。
type SessionRevoker interface {
	RevokeUserSessions(ctx context.Context, userID account.UserID) (int, error)
	RevokeOtherSessions(ctx context.Context, userID account.UserID, keepSessionID string) (int, error)
	RevokeSessionsCreatedBefore(ctx context.Context, before time.Time) (int, error)
}

// EpochStore 吊销纪元: 每个用户一个时刻 T —— 这个用户在 T 之前签发的 access 令牌一律失效; 键是用户编号 (最长
// MaxEpochKeyBytes 字节), 空串是「登出所有人」的全站纪元。只验令牌的进程 (网关) 只凭它判定。
//
// 要放在不会自己丢数据的地方: 丢一个纪元, 它挡着的令牌就复活到有效期结束 (Redis 要 noeviction 并开持久化)。
type EpochStore interface {
	// LoadEpoch (T, true, nil) = 纪元是 T; (零值, false, nil) = 没有纪元 (正常, 绝大多数请求); err = 查不了。
	LoadEpoch(ctx context.Context, key string) (time.Time, bool, error)
	// AdvanceEpoch 推进纪元, 只前进不后退 (已有更晚的时写入不起作用; 一条带条件的写, 不能先读再写)。秒精度即可, 不足一秒的
	// 向上取整 (往早里截, 同一秒里签的令牌会逃过吊销)。
	AdvanceEpoch(ctx context.Context, key string, epoch time.Time) error
	// PurgeEpochs 删掉早于 before 的纪元 (比最长的 access 有效期还早的纪元已经挡不住任何令牌)。
	PurgeEpochs(ctx context.Context, before time.Time) (int64, error)
}

// CounterRetentionLimit CounterStore 可选实现: 靠存储自己的过期删数据的后端 (Redis) 报出一个计数在最近一次计数之后
// 最多留多久。NewAccounts 核对它不短于策略要的保留期 (最长的退避或限量窗口 + 1 天), 短了报 misconfigured ——
// 否则锁会提前解开、限量提前清零。
type CounterRetentionLimit interface {
	CounterRetention() time.Duration
}

// EpochRetentionLimit EpochStore 可选实现: 同上, 一个纪元最多留多久。NewAccounts 核对它不短于会话总时长 + 1 天 ——
// 否则被吊销的令牌、建立得比「登出所有人」早的会话会复活。
type EpochRetentionLimit interface {
	EpochRetention() time.Duration
}

// MessageSender 投递一封信 (开发信时)。模板、通道都在应用; 库只给结构化内容与渲染好的文本。
// 对外不可区分的流程 (注册发码、找回、通知) 在请求之外的 goroutine 里调它 (ctx 与请求脱钩、带超时),
// 失败只发事件, 库不重试; 管理员发起的发信在请求里同步调, 失败原样返回。
type MessageSender interface {
	SendMessage(ctx context.Context, m messages.Message) error
}

// MessageAvailability MessageSender 可选实现: 发信此刻能不能用 (运行中可改、可清空的配置)。
// 对外的流程在任何账号查找之前先问它, 不可用就直接回 CodeDeliveryUnavailable (全站状态, 与账号无关)。
type MessageAvailability interface {
	MessageAvailable(ctx context.Context) bool
}

// ChallengeAction 人机验证用在哪个动作上 (字符串值稳定)。
type ChallengeAction string

const (
	ChallengeRegister ChallengeAction = "register"
	ChallengeSendCode ChallengeAction = "send_code"
	ChallengeRecover  ChallengeAction = "recover"
	ChallengeSignIn   ChallengeAction = "sign_in"
)

// ChallengeRequest 一次人机验证。
type ChallengeRequest struct {
	Action ChallengeAction
	// Token 页面交上来的人机验证结果
	Token string
	// Source 请求来源
	Source string
}

// ErrChallengeUnavailable 人机验证服务不可用。ChallengeVerifier 返回包着它的错误时按策略放行或拒绝
// (默认放行并发降级事件); 返回别的错误一律算没通过。
var ErrChallengeUnavailable = errors.New("人机验证服务不可用")

// ChallengeVerifier 人机验证 (可选)。返回 nil = 通过。
type ChallengeVerifier interface {
	VerifyChallenge(ctx context.Context, req ChallengeRequest) error
}
