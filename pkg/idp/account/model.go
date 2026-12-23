package account

import (
	"log/slog"
	"time"
)

// UserID 应用自己的用户编号。库把它当不透明的字符串: 整数、UUID 都行 —— 不解释它的内容、
// 不拿它算任何东西, 只原样交还给应用的存储。空串 = 没有。最长 MaxUserIDBytes 字节。
// 库只做逐字节比较, 不做任何规范化 (大小写、前导零、空白不同就是不同的编号): 存储实现对同一个用户
// 必须永远给出同一个串。
//
// ⚠️ 它永不出现在令牌、/userinfo、网址与日志里 (对下游的身份标识是 pairwise sub)。
type UserID string

// MaxUserIDBytes 用户编号的长度上限 (字节)。编号要放进同意页等加密 cookie, 而浏览器对单个
// cookie 有约 4KB 的上限; 超过这个长度的编号在那些页面上按服务器错误处理。
const MaxUserIDBytes = 128

// User 库看到的用户: 身份裁决与签发令牌要用的最小视图。
// 应用 (存储实现) 把自己的用户行映射成它; 别的字段 (角色、等级、业务资料、时间戳) 不进库。
//
// ⚠️ ID 是应用自己的用户编号, 【永不对外暴露】。对下游的身份标识是 pairwise sub,
// 由 op 包用 InternalID 现算 (见 op.PairwiseSub)。
// 不能拿 ID 当 sub —— 编号可能在重建后重新分配, 那会造成【串号】
// (A 用户登入 B 用户的账号), 且违反 OIDC Core §2 的 never-reassigned 要求。
type User struct {
	ID UserID
	// InternalID 内部稳定标识: 算每个客户端看到的 pairwise sub 用。经上游建的账号由库给出
	// = SHA256(provider \x00 upstream_subject): 由上游身份派生而非随机, 删库重建后同一个上游账号能算出
	// 同一个值, 于是各下游的 pairwise sub 也不变 —— 用户重新登录即自动认回原档案。
	//
	// 不经上游建的账号 (应用自己的本地账号) 由应用给, 必须: 非空; 各用户之间唯一; 永不改变; 不复用
	// (账号删了也不给别人)。推荐建号时生成 32 字节的随机值存一次, 不要由邮箱、用户名这类会变、会复用的值派生。
	// 两个用户给了同一个值, 对每个客户端都会算出同一个 sub: 资源服务器把两个人当成一个人, /userinfo 可能
	// 回别人的资料。库只挡得住空值; 账号存储要给它加唯一约束 (accounttest 核对建号时撞同一个值会失败)。
	//
	// 永不外泄 (泄漏 = 下游可比对出同一个人, pairwise 立即破功)。
	InternalID    string
	Username      string
	Email         string // 参考信息, 非身份键; 空串 = 没有
	EmailVerified bool
	Name          string
	AvatarURL     string
	// Enabled 这个账号现在能不能经本库登录与授权。它不等于账号状态: 账号有哪几种状态 (正常、封禁……)、
	// 哪些种类的账号不许交互登录 (例如服务账号), 都由应用算进这一个结果, 库只看它。
	// 零值是"不能用": 存储实现漏了映射时, 结果是拒绝而不是放行。
	// 库每次用到都重新从存储读 (上游登录回来、同意页、用授权码或 refresh 换令牌、/userinfo),
	// 停用之后已签出的 access_token 在它的有效期内仍可被下游离线验过。
	Enabled bool
}

// LogValue 写进日志时只露出「能不能用」: 编号、稳定键 (InternalID)、用户名与资料一律不出现 ——
// 应用在 AfterUpstreamSignIn、AccountPolicy.OnSignIn 里顺手把 *User 交给 slog 时, 不会把稳定键写进日志
// (稳定键泄漏了, 下游就能比对出同一个人)。要记哪些字段由调用方逐个写明。
func (u User) LogValue() slog.Value {
	return slog.GroupValue(slog.Bool("enabled", u.Enabled), slog.String("redacted", "account.User"))
}

// Usable 这个用户现在能不能用: 存在且可用。登录、签发令牌、/userinfo、同意页
// 都用这一个判据。u 为 nil (查不到) 时返回 false。
func (u *User) Usable() bool { return u != nil && u.Enabled }

// FederatedIdentity 上游身份 → 用户 的关联 (多对一)。
type FederatedIdentity struct {
	ID        int64
	UserID    UserID
	Provider  string
	Subject   string
	Email     string // 审计用; 空串 = 没有
	CreatedAt time.Time
}
