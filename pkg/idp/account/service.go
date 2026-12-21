// account 身份权威的业务规则: 上游身份裁决 / 建号 / username 生成。
//
// 本包没有口令校验: 本地账号 (口令、找回、会话等) 在 localaccount 包, 供内置身份内核的应用使用;
// 托管形 (akasha 服务) 不启用它, 认证入口只有上游联邦。
package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"regexp"
	"strings"
)

var ErrUserBanned = errors.New("账号已封禁")

// NoUsername 给不用用户名的应用: 当 Policy.Username 用, 新账号的用户名一律为空 (账号存储要让多个空用户名
// 不撞唯一约束)。
func NoUsername(context.Context, UpstreamIdentity, func(string) (bool, error)) (string, error) {
	return "", nil
}

// ErrNotAdmitted 账号策略不准这个新的上游身份建号 (Policy.Admit 返回 false)。
var ErrNotAdmitted = errors.New("账号策略不准这个上游身份建号")

// UpstreamIdentity 上游 IdP 验证后的身份断言 (federation 包产出, 本包消费)。
type UpstreamIdentity struct {
	Provider      string
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	AvatarURL     string
}

// Service 身份权威门面。
type Service struct {
	repo       Store
	policy     Policy
	tombstones StableKeyTombstones
	logger     *slog.Logger
}

// Policy 应用的账号策略: 每一项为 nil 时用默认做法。
//
// 规则留在本包、不可换: 身份键是 (上游, 上游编号); 不按邮箱认亲; 一个上游身份对一个账号;
// 并发首登复用先建好的账号; 每次登录刷新资料; 不可用的账号不放行。
type Policy struct {
	// Username 给新账号起用户名。taken 查一个用户名是否已被占用 (账号存储的 ExistsUsername)。
	// 返回空串 = 这个应用不用用户名。nil = 默认: 邮箱前缀或名字 → 清洗 → 冲突时加 4 位随机数字
	Username func(ctx context.Context, id UpstreamIdentity, taken func(username string) (bool, error)) (string, error)
	// Admit 新的上游身份准不准建号 (已关联的身份不再问)。返回 false 时这次登录以 ErrNotAdmitted 失败,
	// 什么都不写。nil = 都准
	Admit func(ctx context.Context, id UpstreamIdentity) bool
	// OnSignIn 经上游登录成功的通知 (created = 这次新建了账号)。在登录的请求里同步调用, 要尽快返回;
	// panic 会被拦下并记日志, 不影响这次登录。nil = 不通知
	OnSignIn func(ctx context.Context, u *User, id UpstreamIdentity, created bool)
	// Local 用法 ③: 本地账号模块交来的几样 (localaccount.Accounts.EngineHooks); 零值 = 没有本地账号模块
	Local LocalAccountHooks
}

// ServiceOption 构造 Service 时的可选项。
type ServiceOption func(*Service)

// WithLogger 日志写进 l。不给 (或给 nil) 时用写日志那一刻的 slog.Default()。
func WithLogger(l *slog.Logger) ServiceOption {
	return func(s *Service) { s.logger = l }
}

// WithPolicy 应用的账号策略 (见 Policy)。不给时用默认做法。
func WithPolicy(p Policy) ServiceOption {
	return func(s *Service) { s.policy = p }
}

func NewService(repo Store, opts ...ServiceOption) *Service {
	s := &Service{repo: repo}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// log nil 时取写日志那一刻的 slog.Default() (进程换了默认 logger 也跟得上)。
func (s *Service) log() *slog.Logger {
	if s.logger == nil {
		return slog.Default()
	}
	return s.logger
}

// ResolveUpstreamIdentity 上游身份 → akasha 账号 (所有 provider 无分支):
// ①查 (provider,subject) 命中即取用户 → ②未命中直接建号 → ③建 identity 行。
//
// # 为什么不做邮箱认亲
//
// 不做"未命中但邮箱已验证 → 认亲到已有账号"这一步, 因为它把安全责任
// 委托给了上游: 接 N 个 provider 时, 只要【其中一个】的邮箱验证有漏洞,
// 攻击者就能在那儿注册并填入受害者邮箱, 一登录即接管受害者账号
// (Sign-in-with-X 账号接管)。
//
// 现在的规则是硬的: **一个上游身份 = 一个 akasha 账号**, 永远一对一。
// 同一个人的 Google 账号与 GitHub 账号是两个互不相通的账号。
// 要合并只能靠用户主动绑定 (先证明自己是谁, 再关联), 不能靠系统猜。
//
// 副产品: 流程从四步缩到三步, 且再无"该认哪个账号"的判断分支。
func (s *Service) ResolveUpstreamIdentity(ctx context.Context, id UpstreamIdentity) (*User, error) {
	u, _, err := s.SignInWithUpstream(ctx, id)
	return u, err
}

// SignInWithUpstream 同 ResolveUpstreamIdentity, 另报告这次是否新建了账号。
func (s *Service) SignInWithUpstream(ctx context.Context, id UpstreamIdentity) (u *User, created bool, err error) {
	u, created, err = s.resolve(ctx, id)
	if err != nil {
		return nil, false, err
	}
	s.notifySignIn(ctx, u, id, created)
	return u, created, nil
}

// resolve ResolveUpstreamIdentity 的三步; created = 这次新建了账号。
func (s *Service) resolve(ctx context.Context, id UpstreamIdentity) (*User, bool, error) {
	// ① 老门客: 身份已关联。资料按这次上游给的刷新 (用户名除外)
	if fi, err := s.repo.GetIdentity(ctx, id.Provider, id.Subject); err != nil {
		return nil, false, err
	} else if fi != nil {
		u, err := s.loadActiveUserWithProfile(ctx, fi.UserID, id)
		return u, false, err
	}

	// ② 新面孔建号 (不查已有账号, 不认亲); 账号策略可以不准
	if s.policy.Admit != nil && !s.policy.Admit(ctx, id) {
		s.log().InfoContext(ctx, "账号策略不准这个上游身份建号", "event", eventNotAdmitted, "provider", id.Provider)
		return nil, false, ErrNotAdmitted
	}
	username, err := s.username(ctx, id)
	if err != nil {
		return nil, false, err
	}
	profile := profileFrom(id, username)
	internalID, random, err := s.stableKeyFor(ctx, id)
	if err != nil {
		return nil, false, err
	}
	user := &User{
		InternalID:    internalID,
		Username:      username,
		Email:         profile.Email,
		EmailVerified: profile.EmailVerified,
		Name:          profile.Name,
		AvatarURL:     profile.AvatarURL,
		Enabled:       true,
	}
	// ③ 建号与建关联在同一个事务里 —— 两步同生共死, 不留孤儿 user 行
	fi := &FederatedIdentity{
		Provider: id.Provider,
		Subject:  id.Subject,
		Email:    id.Email,
	}
	err = s.repo.CreateUserWithIdentity(ctx, user, fi)
	if errors.Is(err, ErrInternalIDTaken) && !random {
		// 派生的稳定键已属于别的用户: 并发首登 (同一个身份, 先来者已经建好) 先按下面的重查认出来;
		// 不是的话, 是这个身份从原账号解绑之后又来登录 —— 改用随机值再建一次 (见 stablekey.go)
		if existing, qerr := s.repo.GetIdentity(ctx, id.Provider, id.Subject); qerr == nil && existing == nil {
			s.log().InfoContext(ctx, "派生的稳定键已被占用, 改用随机值建号", "event", eventStableKeyRandomized,
				"provider", id.Provider, "reason", "taken")
			if user.InternalID, err = NewRandomInternalID(); err != nil {
				return nil, false, err
			}
			fi = &FederatedIdentity{Provider: id.Provider, Subject: id.Subject, Email: id.Email}
			err = s.repo.CreateUserWithIdentity(ctx, user, fi)
		}
	}
	if err != nil {
		// 并发首登: 另一个请求抢先建好了同一个上游身份, 我们这笔撞唯一索引整体回滚。
		// 此时正确的行为是【复用它建好的那个账号】, 而不是把 500 抛给用户 ——
		// 两个请求本来就在为同一个人建号, 谁先谁后无所谓。
		//
		// 不去匹配驱动特定的错误码 (那随 MySQL/TiDB 版本漂移), 而是直接重查:
		// 关联现在存在 = 有人赢了这场竞争, 事实比错误码可靠。
		//
		// 重查能查到的前提: 撞唯一索引的一方被数据库阻塞到先来者提交或回滚为止,
		// 所以拿到 1062 的那一刻, 赢家的事务 (含 identity 行) 已经提交完毕。
		// MySQL (InnoDB) 与 TiDB 的悲观事务模式 (TiDB 的默认) 都是这样 —— 在 TiDB
		// 上实测: 输家一直等到赢家提交才拿到 1062; 赢家回滚, 输家就插入成功。
		// TiDB 的乐观事务模式下唯一约束默认到提交时才检查, 这个前提不成立,
		// 重查可能查不到, 请求以错误结束。
		// 撞的多是 users.uk_username: 并发请求邮箱相同, 生成的用户名基名也相同,
		// 同一套补偿逻辑照样成立。
		if existing, qerr := s.repo.GetIdentity(ctx, id.Provider, id.Subject); qerr == nil && existing != nil {
			s.log().InfoContext(ctx, "并发首登, 复用另一请求建好的账号", "provider", id.Provider)
			u, err := s.loadActiveUserWithProfile(ctx, existing.UserID, id)
			return u, false, err
		}
		return nil, false, fmt.Errorf("联邦建号失败: %w", err)
	}
	// 存储没写回编号: 这个账号之后取不回来 (兑换授权码时查不到人), 在这里就拒绝, 不签任何东西
	if user.ID == "" {
		return nil, false, errNoUserIDWritten
	}
	s.log().InfoContext(ctx, "联邦建号", "provider", id.Provider)
	return user, true, nil
}

// username 新账号的用户名: 账号策略给了就用它的, 否则用默认算法。
func (s *Service) username(ctx context.Context, id UpstreamIdentity) (string, error) {
	if s.policy.Username == nil {
		return s.generateUsername(ctx, id)
	}
	return s.policy.Username(ctx, id, func(name string) (bool, error) { return s.repo.ExistsUsername(ctx, name) })
}

// notifySignIn 调账号策略的登录通知; 它 panic 时拦下并留痕, 不影响这次登录。
func (s *Service) notifySignIn(ctx context.Context, u *User, id UpstreamIdentity, created bool) {
	if s.policy.OnSignIn == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			s.log().ErrorContext(ctx, "账号策略的登录通知 panic, 已忽略", "event", eventOnSignInPanicked, "provider", id.Provider)
		}
	}()
	s.policy.OnSignIn(ctx, u, id, created)
}

// errNoUserIDWritten 账号存储建号成功却没有写回用户编号 (违反 Store.CreateUserWithIdentity 的约定)。
var errNoUserIDWritten = errors.New("联邦建号失败: 账号存储没有写回用户编号")

// Profile users 表里随上游变化的资料。用户名不在其中: 它只在建号时生成一次。
type Profile struct {
	Email         string // 空 = 没有 (库里存 NULL)
	EmailVerified bool
	Name          string
	AvatarURL     string
}

// profileFrom 上游断言 → 写进 users 的资料。建号与之后每次登录用这同一个规则:
// 资料等于这次上游给的; 上游没给名字时用用户名 (展示名不能是空的), 其余没给的就是空。
func profileFrom(id UpstreamIdentity, username string) Profile {
	name := id.Name
	if name == "" {
		name = username
	}
	return Profile{Email: id.Email, EmailVerified: id.EmailVerified, Name: name, AvatarURL: id.AvatarURL}
}

// changedProfileFields 与 u 现在的资料相比, p 里不同的列名 (留痕用, 不带值)。
func changedProfileFields(u *User, p Profile) []string {
	var changed []string
	if u.Email != p.Email {
		changed = append(changed, "email")
	}
	if u.EmailVerified != p.EmailVerified {
		changed = append(changed, "email_verified")
	}
	if u.Name != p.Name {
		changed = append(changed, "name")
	}
	if u.AvatarURL != p.AvatarURL {
		changed = append(changed, "avatar_url")
	}
	return changed
}

// loadActiveUserWithProfile 取用户、校验可用性, 再用这次上游给的资料刷新 (有变化才写)。
//
// 刷新失败不让这次登录失败: 身份已经确认, 资料晚一次更新的代价远小于登不进去。
// 失败留痕, 返回的是库里原来的资料, 下次登录再试。
func (s *Service) loadActiveUserWithProfile(ctx context.Context, userID UserID, id UpstreamIdentity) (*User, error) {
	u, err := s.loadActiveUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	p := profileFrom(id, u.Username)
	changed := changedProfileFields(u, p)
	if len(changed) == 0 {
		return u, nil
	}
	if err := s.repo.UpdateProfile(ctx, u.ID, p); err != nil {
		s.log().ErrorContext(ctx, "刷新上游资料失败, 沿用旧资料", "event", eventProfileUpdateFailed, "provider", id.Provider, "err", err)
		return u, nil
	}
	s.log().InfoContext(ctx, "上游资料已更新", "event", eventProfileUpdated, "provider", id.Provider, "fields", changed)
	u.Email, u.EmailVerified, u.Name, u.AvatarURL = p.Email, p.EmailVerified, p.Name, p.AvatarURL
	return u, nil
}

// 留痕日志的事件名 (固定, 便于检索)。字段里没有资料的值, 也没有任何用户标识。
const (
	eventProfileUpdated      = "account.profile_updated"
	eventProfileUpdateFailed = "account.profile_update_failed"
	eventNotAdmitted         = "account.not_admitted"
	eventOnSignInPanicked    = "account.on_sign_in_panicked"
	eventStableKeyRandomized = "account.stable_key_randomized"
)

// loadActiveUser 取用户并校验可用性 (查不到 / 已封禁都不该继续)。
func (s *Service) loadActiveUser(ctx context.Context, userID UserID) (*User, error) {
	u, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, errors.New("身份关联指向的用户不存在")
	}
	if !u.Usable() {
		return nil, ErrUserBanned
	}
	return u, nil
}

// DeriveInternalID 由上游身份派生内部稳定标识。
//
// 用派生而非随机 UUID, 是为了让 akasha 从零重建后仍能自动恢复:
// 同一个上游账号重新登录 → 算出同一个 internal_id → 各下游的 pairwise sub 不变
// → 用户无感地认回原有档案。随机 UUID 做不到这点 (重建即失联, 需逐个应用手动重绑)。
//
// \x00 作分隔符: provider 与 subject 都是可打印字符, 不可能含它,
// 因此 ("goog","le:1") 与 ("google",":1") 这类拼接歧义不会发生。
//
// ⚠️ 前提是上游 subject 稳定。Google / GitHub 是 public 类型 (同一账号对任何 client
// 都给同一个 subject) ✅; Apple 是 pairwise, 换 client_id 就变 —— 将来接 Apple 时
// 那条上游会丧失重建恢复能力 (其他上游不受影响)。
func DeriveInternalID(provider, upstreamSubject string) string {
	sum := sha256.Sum256([]byte(provider + "\x00" + upstreamSubject))
	return hex.EncodeToString(sum[:])
}

// generateUsername 基名(邮箱前缀/上游名) → 清洗 → 冲突加 4 位随机后缀, 重试 3 次。
// 随机而非递增: 防枚举猜账号 + 防并发抢同一后缀。
func (s *Service) generateUsername(ctx context.Context, id UpstreamIdentity) (string, error) {
	base := id.Name
	if id.Email != "" {
		base = strings.SplitN(id.Email, "@", 2)[0]
	}
	base = sanitizeUsername(base)
	if base == "" {
		base = id.Provider + "_user"
	}

	if taken, err := s.repo.ExistsUsername(ctx, base); err != nil {
		return "", err
	} else if !taken {
		return base, nil
	}
	for range 3 {
		n, err := rand.Int(rand.Reader, big.NewInt(10000))
		if err != nil {
			return "", err
		}
		candidate := fmt.Sprintf("%s_%04d", base, n.Int64())
		if taken, err := s.repo.ExistsUsername(ctx, candidate); err != nil {
			return "", err
		} else if !taken {
			return candidate, nil
		}
	}
	return "", errors.New("用户名生成冲突次数过多, 请重试登录")
}

var usernameCleaner = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

func sanitizeUsername(raw string) string {
	cleaned := usernameCleaner.ReplaceAllString(raw, "")
	if len(cleaned) > 32 {
		cleaned = cleaned[:32]
	}
	return cleaned
}
