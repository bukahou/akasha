package op

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/internal/account"
	"github.com/bukahou/akasha/internal/resource"
)

// TTLConfig token 生命周期配置 (config 注入)。
type TTLConfig struct {
	IDToken     time.Duration
	AccessToken time.Duration
	Refresh     time.Duration // 单张 refresh 的有效期, 每次滚动重新计
	AuthCode    time.Duration

	// RefreshMaxLifetime 一条 refresh 链的总寿命, 从第一次签发算起, 滚动不续。
	RefreshMaxLifetime time.Duration
}

// scopeOfflineAccess 申请 refresh 令牌的 scope (OIDC Core §11)。
const scopeOfflineAccess = "offline_access"

// TokenSet /token 响应体。
type TokenSet struct {
	// IDToken 只在登录 (不带资源) 时签发
	IDToken     string `json:"id_token,omitempty"`
	AccessToken string `json:"access_token"`
	// RefreshToken 登录时只在授权含 offline_access 时签发; 给资源的授权一律签。没有就不出现这个字段
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	// Scope 给资源的授权实际给了哪些范围 (RFC 6749 §5.1: 与请求的不同时必须回)。
	// 登录响应不带这个字段 (范围就是请求的)。
	Scope string `json:"scope,omitempty"`
}

// RFC 7636 §4.1: code_verifier 是 43-128 个字符的高熵随机串。
// 太短 = 熵不足, 截获 challenge 后可暴力反推; 太长 = 拒绝服务面。
// 字符集限定 [A-Za-z0-9-._~] 全 ASCII, 故字节数即字符数 (见 isValidVerifier)。
const (
	pkceVerifierMinLen = 43
	pkceVerifierMaxLen = 128
)

// 以下都是"请求方的错", 映射成 400 而非 500 —— 见 handler.grantErrors。
var (
	ErrPKCEMismatch        = errors.New("PKCE verifier 校验失败")
	ErrPKCEMalformed       = errors.New("code_verifier 不合 RFC 7636 的长度或字符集")
	ErrRedirectURIMismatch = errors.New("redirect_uri 与授权请求时的不一致")
	ErrUserUnavailable     = errors.New("用户不存在或已封禁")
	ErrRefreshExpired      = errors.New("refresh 令牌链已超过总寿命")
	ErrResourceMismatch    = errors.New("请求的资源与授权时的不一致")
)

// MissingParameterError 缺少必填参数。RFC 6749 §3.1 / §3.2: 空值等同未提供。
type MissingParameterError struct {
	Name string
}

func (e *MissingParameterError) Error() string { return "缺少必填参数 " + e.Name }

// InvalidRequestError 请求不合规 (RFC 6749 §5.2 invalid_request)。
// Desc 会进 error_description, 只用 ASCII 可打印字符。
type InvalidRequestError struct {
	Desc string
}

func (e *InvalidRequestError) Error() string { return e.Desc }

// isValidVerifier code_verifier 是否合 RFC 7636 §4.1: 43-128 个 unreserved 字符
// (ALPHA / DIGIT / "-" / "." / "_" / "~")。
func isValidVerifier(v string) bool {
	if len(v) < pkceVerifierMinLen || len(v) > pkceVerifierMaxLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		b := v[i]
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
			b == '-' || b == '.' || b == '_' || b == '~') {
			return false
		}
	}
	return true
}

// Service OIDC 协议核心业务: code 签发/兑换 + 三 token 组装。
//
// 依赖的四项能力都是接口 (见 ports.go), 由调用方注入。
type Service struct {
	grants       GrantStore
	subs         PairwiseSubStore
	signer       ClaimsSigner
	users        UserReader
	issuer       string
	pairwiseSalt string // 只进 PairwiseSub, 永不出现在任何 token/日志里
	ttl          TTLConfig
}

func NewService(grants GrantStore, subs PairwiseSubStore, signer ClaimsSigner, users UserReader, issuer, pairwiseSalt string, ttl TTLConfig) *Service {
	return &Service{
		grants: grants, subs: subs, signer: signer, users: users,
		issuer: issuer, pairwiseSalt: pairwiseSalt, ttl: ttl,
	}
}

// IssueCode 签发一次性授权码。由 CompleteAuthorize 在上游认证成功后立即调用,
// 所以"现在"就是用户完成认证的时刻 (auth_time)。
func (s *Service) IssueCode(ctx context.Context, req *AuthorizeRequest, userID int64) (string, error) {
	code, err := randomOpaque()
	if err != nil {
		return "", err
	}
	// 截到秒: auth_time 以秒计 (OIDC Core §2), 库里的列也只存到秒
	authTime := time.Now().Truncate(time.Second)
	ac := &AuthCode{
		AuthTime:      &authTime,
		CodeHash:      hashOpaque(code),
		ClientID:      req.ClientID,
		UserID:        userID,
		RedirectURI:   req.RedirectURI,
		Scope:         req.Scope,
		Nonce:         req.Nonce,
		PKCEChallenge: req.CodeChallenge,
		ExpiresAt:     time.Now().Add(s.ttl.AuthCode),
		Resource:      req.Resource,
	}
	if err := s.grants.InsertCode(ctx, ac); err != nil {
		return "", err
	}
	return code, nil
}

// ExchangeCode 后信道兑换: code + PKCE verifier + redirect_uri 三重校验 → 三 token。
// client 认证由 handler 先行完成 (clientID 已可信)。
//
// res 是这次请求带的资源 (handler 已确认登记过), 没带为 nil。它必须与授权时的一致:
// 授权时带了而兑换时没带、或反过来, 都是 ErrResourceMismatch (RFC 8707 §2.2)。
func (s *Service) ExchangeCode(ctx context.Context, clientID, code, verifier, redirectURI string, res *resource.Resource) (*TokenSet, error) {
	// 必填参数与 verifier 的形状先于一切: 不合规的请求不碰存储 (RFC 6749 §4.1.3, RFC 7636 §4.5)。
	// 授权请求一律带 redirect_uri 与 PKCE, 所以兑换时这两项都必填。
	for _, p := range []struct{ name, value string }{
		{"code", code}, {"redirect_uri", redirectURI}, {"code_verifier", verifier},
	} {
		if p.value == "" {
			return nil, &MissingParameterError{Name: p.name}
		}
	}
	if !isValidVerifier(verifier) {
		return nil, ErrPKCEMalformed
	}
	// 归属与 PKCE 在消费之前核对 (见 GrantStore): 核对没通过不消费授权码,
	// 合法客户端带对参数重试不会被当成重放。
	ac, err := s.grants.ConsumeCode(ctx, code, func(ac *AuthCode) error {
		// 必须是签发给这个 client 的 (不是的话不向它确认这张码存在)
		if ac.ClientID != clientID {
			return ErrCodeInvalid
		}
		if ac.RedirectURI != redirectURI {
			return ErrRedirectURIMismatch
		}
		// S256(verifier) == 签发时的 challenge (RFC 7636 §4.6)。
		//
		// 用常数时间比较而非 != : 联邦侧的 state 与 HMAC 比对已经用了
		// hmac.Equal 与 subtle.ConstantTimeCompare —— 同一个代码库里凭证比较
		// 两种写法并存, 迟早有人照抄那个不安全的。统一成一种更省心。
		if subtle.ConstantTimeCompare([]byte(computeS256(verifier)), []byte(ac.PKCEChallenge)) != 1 {
			return ErrPKCEMismatch
		}
		if ac.Resource != resourceURI(res) {
			return ErrResourceMismatch
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.issueTokens(ctx, grantFromCode(ac, time.Now().Truncate(time.Second)), res)
}

// resourceURI 资源的地址; 没有资源 (普通登录) 为空串, 与库里不带资源的记录一致。
func resourceURI(res *resource.Resource) string {
	if res == nil {
		return ""
	}
	return res.URI
}

// RefreshTokens 滚动刷新 (旧 refresh 作废, 全套新发)。
// res 与 ExchangeCode 同理: 必须与这条链授权时的资源一致。
func (s *Service) RefreshTokens(ctx context.Context, clientID, refreshToken string, res *resource.Resource) (*TokenSet, error) {
	if refreshToken == "" {
		return nil, &MissingParameterError{Name: "refresh_token"}
	}
	// 归属与总寿命在吊销之前核对: 别的 client 拿来刷新被拒, 不会顺带烧掉主人手里这张
	now := time.Now()
	rt, err := s.grants.ConsumeRefresh(ctx, refreshToken, func(rt *RefreshToken) error {
		if rt.ClientID != clientID {
			return ErrRefreshInvalid
		}
		// 总寿命从这条链第一次签发算起。起始时间未知的 (记录这项之前签发的)
		// 按已到期处理: 说不清它已经续了多久, 就不让它再续下去
		if rt.FamilyStartedAt == nil || !now.Before(rt.FamilyStartedAt.Add(s.ttl.RefreshMaxLifetime)) {
			return ErrRefreshExpired
		}
		if rt.Resource != resourceURI(res) {
			return ErrResourceMismatch
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.issueTokens(ctx, grantFromRefresh(rt), res)
}

// grantFromCode / grantFromRefresh 把持久化的授权记录翻译成一次签发的依据。
//
// 单独抽出来是因为【字段漏传不会报错】—— 少写一行 Scope, 编译通过、
// 运行正常, 只是刷新之后 claims 悄悄变样。这两个函数是纯的, 可以直接断言。
//
// grantFromCode 的 now 是这次兑换的时刻: 若签出 refresh, 它就是这条链的起点。
func grantFromCode(ac *AuthCode, now time.Time) tokenGrant {
	return tokenGrant{
		UserID:   ac.UserID,
		ClientID: ac.ClientID,
		Nonce:    ac.Nonce,
		// 家族起点: 这张 code 的 hash。之后每次滚动都继承它, 使整条链可被连坐撤销
		FamilyID:        ac.CodeHash,
		FamilyStartedAt: &now,
		Scope:           ac.Scope,
		AuthTime:        ac.AuthTime,
		Resource:        ac.Resource,
	}
}

func grantFromRefresh(rt *RefreshToken) tokenGrant {
	return tokenGrant{
		UserID:   rt.UserID,
		ClientID: rt.ClientID,
		// 继承家族: 滚动出的新 token 与被它取代的旧 token 同属一条链,
		// 总寿命也接着这条链的起点算, 滚动不续
		FamilyID:        rt.FamilyID,
		FamilyStartedAt: rt.FamilyStartedAt,
		// scope 同样继承 —— 否则刷新一次 claims 就变样了
		// (RFC 6749 §6: 刷新出的 token 其范围不得超过原始授权)
		Scope: rt.Scope,
		// Nonce 【刻意不继承】: 它绑定的是那一次登录交互的防重放,
		// 刷新不是新的认证事件, 带上旧 nonce 反而会让 RP 误判
		//
		// auth_time 继承: 刷新签出的 id_token 里, 它仍是最初那次认证的时刻
		// (OIDC Core §12.2), 不是刷新的时刻 —— 否则下游据它判断"多久前认证过"会被误导
		AuthTime: rt.AuthTime,
		// 资源继承: 一条链始终只给同一个资源
		Resource: rt.Resource,
	}
}

// tokenGrant 一次签发所依据的授权事实。
//
// 用结构体而非五个位置参数: 其中四个都是 string, 位置传参写错顺序编译器不会拦
// (把 nonce 传成 familyID 的后果是家族撤销静默失效 —— 不报错, 只是防线没了)。
type tokenGrant struct {
	UserID   int64
	ClientID string
	Nonce    string     // 仅 code 兑换时有值; 刷新不是新的认证事件
	FamilyID string     // refresh 链归属, 重放时按它连坐撤销
	Scope    string     // 决定发哪些身份 claims (OIDC Core §5.4); 含 offline_access 才签 refresh
	AuthTime *time.Time // 用户完成认证的时刻; nil = 未知, id_token 不带 auth_time
	// FamilyStartedAt refresh 链第一次签发的时刻, 总寿命从它算起
	FamilyStartedAt *time.Time
	// Resource 给哪个资源的授权 (RFC 8707); 空 = 普通登录
	Resource string
}

// issueTokens 逐级重签的落点: 用 akasha 私钥为该用户签发令牌。
//
// 普通登录签给 client 的三 token; 带资源的授权 (res 非 nil, 已核对与 g.Resource 一致)
// 只签给那个资源用的访问令牌与 refresh (见 issueResourceTokens)。
func (s *Service) issueTokens(ctx context.Context, g tokenGrant, res *resource.Resource) (*TokenSet, error) {
	userID, clientID, familyID := g.UserID, g.ClientID, g.FamilyID
	u, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	// 封禁用户拿旧 refresh 来刷新时会走到这里。必须是 400 invalid_grant:
	// 返 500 会让 RP 判定为"akasha 故障"而重试, 正确行为是把用户踢去重新登录。
	if u == nil || u.Status != account.StatusActive {
		return nil, ErrUserUnavailable
	}

	// internal_id 缺失说明这行是 pairwise 改造前的历史数据 —— 宁可拒绝签发,
	// 也不能退回用 u.ID 当 sub (那会让下游把不同的人认成同一个)。
	if u.InternalID == "" {
		return nil, fmt.Errorf("用户缺少 internal_id, 无法计算 pairwise sub: user_id=%d", u.ID)
	}
	if g.Resource != resourceURI(res) {
		// 调用方漏了核对; 签错 aud 比不签更糟
		return nil, errors.New("签发依据的资源与传入的资源不一致")
	}
	if res != nil {
		return s.issueResourceTokens(ctx, g, u, res)
	}

	now := time.Now()
	// 登录时 sector 就是这个 client
	sub := PairwiseSub(clientID, u.InternalID, s.pairwiseSalt)
	// 登记反查映射: sub 是单向哈希, /userinfo 拿到它无法反推用户。
	// 失败不阻断签发 —— 登录比 userinfo 重要, 下次签发会再补一次。
	if err := s.subs.RecordPairwiseSub(ctx, clientID, sub, u.ID); err != nil {
		slog.Error("登记 pairwise 映射失败, userinfo 将无法反查", "err", err, "client_id", clientID)
	}

	// ⚠️ 这里【绝不能】出现 u.ID 或 u.InternalID —— 下游一旦拿到跨 client 相同的标识,
	// pairwise 立刻破功 (两个应用一比对就知道是同一个人)。sub 是唯一的身份标识。
	//
	// aud 【不在】公共部分: 两张票的受众本来就不是同一个 (见各自的组装函数)。
	base := jwt.MapClaims{
		"iss": s.issuer,
		"sub": sub,
		"iat": now.Unix(),
	}

	// access_token 先签 —— id_token 的 at_hash 要拿它的字符串来算, 顺序不能反
	jti, err := randomOpaque()
	if err != nil {
		return nil, err
	}
	accessToken, err := s.signer.SignClaims(typAccessToken,
		accessTokenClaims(base, g, s.issuer, jti, now.Add(s.ttl.AccessToken)))
	if err != nil {
		return nil, err
	}

	idClaims := idTokenClaims(base, u, g, now.Add(s.ttl.IDToken))
	// at_hash 是唯一无法在纯函数里算出的 claim —— 它依赖已签好的 access_token 字符串,
	// 所以只能留在这里。其余 id_token claims 全在 idTokenClaims 内。
	// 作用: 让 RP 验证"这两张票是同一次签发的"; 缺它时 AppAuth-iOS / Nimbus
	// 等严格实现会直接判 id_token 非法。
	idClaims["at_hash"] = accessTokenHash(accessToken)

	idToken, err := s.signer.SignClaims(typIDToken, idClaims)
	if err != nil {
		return nil, err
	}

	ts := &TokenSet{
		IDToken:     idToken,
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int64(s.ttl.AccessToken.Seconds()),
	}
	// refresh 只发给申请了 offline_access 的授权 (OIDC Core §11)。刷新时 scope 原样继承,
	// 所以一条链一旦开始, 滚动时照样续发。
	if hasScope(g.Scope, scopeOfflineAccess) {
		if ts.RefreshToken, err = s.issueRefresh(ctx, g, u.ID, familyID, now); err != nil {
			return nil, err
		}
	}
	return ts, nil
}

// issueResourceTokens 给资源的授权: 访问令牌 + refresh, 不签 id_token。
//
//   - sub 按资源登记的 sector 算 (= 那个应用登录客户端的 client_id), 与这个人登录
//     该应用时拿到的 sub 相同; 不写 pairwise_subs —— /userinfo 不认这种令牌 (aud 不是 issuer)
//   - aud 是资源地址, 时长按资源登记; 令牌里没有任何用户资料
//   - 范围按资源现在的登记收窄一次 (登记里删掉的范围不再签进去), 响应里回实际给的范围
//   - refresh 一律签, 不要求 offline_access: 外部程序代用户长期调接口, 本来就要续期
func (s *Service) issueResourceTokens(ctx context.Context, g tokenGrant, u *account.User, res *resource.Resource) (*TokenSet, error) {
	now := time.Now()
	g.Scope = res.RetainScope(g.Scope)
	base := jwt.MapClaims{
		"iss": s.issuer,
		"sub": PairwiseSub(res.Sector, u.InternalID, s.pairwiseSalt),
		"iat": now.Unix(),
	}
	jti, err := randomOpaque()
	if err != nil {
		return nil, err
	}
	accessToken, err := s.signer.SignClaims(typAccessToken,
		accessTokenClaims(base, g, res.URI, jti, now.Add(res.AccessTokenTTL)))
	if err != nil {
		return nil, err
	}
	ts := &TokenSet{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int64(res.AccessTokenTTL.Seconds()),
		Scope:       g.Scope,
	}
	if ts.RefreshToken, err = s.issueRefresh(ctx, g, u.ID, g.FamilyID, now); err != nil {
		return nil, err
	}
	return ts, nil
}

// issueRefresh 签一张 refresh 并落库, 返回明文。
func (s *Service) issueRefresh(ctx context.Context, g tokenGrant, userID int64, familyID string, now time.Time) (string, error) {
	if g.FamilyStartedAt == nil {
		// 起始时间未知的链在刷新核对时已被拒, 走到这里说明调用方漏填了
		return "", errors.New("refresh 令牌链缺少起始时间")
	}
	refresh, err := randomOpaque()
	if err != nil {
		return "", err
	}
	// 单张的有效期不越过整条链的总寿命: 到点的链在存储层就已是"过期", 清理也按时进行
	expiresAt := now.Add(s.ttl.Refresh)
	if end := g.FamilyStartedAt.Add(s.ttl.RefreshMaxLifetime); end.Before(expiresAt) {
		expiresAt = end
	}
	if err := s.grants.InsertRefresh(ctx, &RefreshToken{
		TokenHash: hashOpaque(refresh),
		FamilyID:  familyID,
		UserID:    userID,
		ClientID:  g.ClientID,
		// scope 必须落库: refresh token 是不透明随机串, 本身携带不了任何信息。
		// 不存的话, 滚动刷新时就不知道原始授权范围了 —— 结果是首次登录按 scope
		// 分发、刷新一次退化成全发, 比不做分发更糟 (行为不一致且无人察觉)
		Scope:           g.Scope,
		AuthTime:        g.AuthTime,
		FamilyStartedAt: g.FamilyStartedAt,
		ExpiresAt:       expiresAt,
		Resource:        g.Resource,
	}); err != nil {
		return "", err
	}
	return refresh, nil
}

// LookupUserBySub 由 (client_id, pairwise sub) 反查用户 id; 查不到返回 0。
func (s *Service) LookupUserBySub(ctx context.Context, clientID, sub string) (int64, error) {
	return s.subs.LookupPairwiseSub(ctx, clientID, sub)
}

// UserClaims 取用户当前属性 (userinfo 用)。
// 与 id_token 不同, 这里读的是【实时】状态 —— 封禁与资料变更都会立即反映。
func (s *Service) UserClaims(ctx context.Context, userID int64) (*account.User, error) {
	return s.users.GetUserByID(ctx, userID)
}

// PairwiseSub 计算面向某个 sector 的 sub (OIDC Core §8 pairwise)。
//
// # sector
//
// 同一个 sector 内 sub 相同, 不同 sector 之间互不相关。登录时 sector 就是拿令牌的
// client_id; 给资源 (应用的接口) 签的访问令牌, sector 是资源登记里写明的那个应用
// 登录客户端的 client_id —— 于是应用经登录拿到的 sub 与外部程序代它调接口时令牌里的
// sub 是同一个。给不同资源服务器的令牌用互不相关的 sub 见 RFC 9068 §6。
//
// # 为什么是 pairwise 而不是所有 client 共用一个 sub
//
// 三个下游应用面向完全不同的人群 (geass 是媒体消费者, atlhyper 是运维)。
// public 模式下它们看到同一个 sub, 一比对就知道"这是同一个人";
// pairwise 让每个应用拿到不同的值, 彼此无法关联 —— 即使某个应用的库泄漏,
// 也推不出该用户在其他应用的身份。
//
// # 能力边界 (别误解)
//
// 它隔离的是【下游之间】。akasha 运维者仍然能算出任意 (user, client) 的 sub ——
// 这是逻辑必然: 算不出 sub 的 OP 无法签发 token。
// 它也【挡不住越权访问】: geass 用户能不能进 atlhyper, 取决于 atlhyper 自己的
// 准入策略, 换个 sub 该进还是进得去。认证不等于授权。
//
// # 为什么用 HMAC 而非 SHA256(salt ‖ 数据)
//
// salt 在这里的角色是密钥而非数据 —— 没有它就不能伪造出合法 sub。HMAC 是密钥
// 场景的标准构造 (顺带免疫长度扩展攻击)。\x00 作分隔符: sector (即某个 client_id)
// 与 internal_id 都不含它, 避免拼接歧义。
//
// ⚠️ salt 一旦更换或丢失, 全体下游的用户关联立即永久失效且无法重算。
func PairwiseSub(sector, internalID, salt string) string {
	mac := hmac.New(sha256.New, []byte(salt))
	mac.Write([]byte(sector + "\x00" + internalID))
	return hex.EncodeToString(mac.Sum(nil))
}

// 令牌头部的 typ (RFC 7515 §4.1.9)。
const (
	// typAccessToken RFC 9068 §2.1: JWT 格式的 access_token 带这个 typ;
	// 资源服务器据此拒绝其他种类的令牌 (§4)。
	typAccessToken = "at+jwt"
	// typIDToken id_token 用通用的 JWT (OIDC Core 没有为它另定 typ)。
	typIDToken = "JWT"
)

// accessTokenClaims 组装 access_token 的 claims (RFC 9068 §2.2 的必填项齐全)。
//
// # 不带身份 claims (A6)
//
// 理由是暴露窗口: access_token 的 TTL 是 id_token 的 6 倍 (1h vs 10min), 且它是
// 那张"到处跑"的票 —— 发给资源服务器、可能被存进日志。把 PII 放在跑得最远、
// 活得最久的那张票上, 方向是反的。要用户资料就去调 /userinfo。
//
// 保留 scope 是因为 /userinfo 必须知道该返回哪些字段, 而 access_token 是它唯一的
// 输入。scope 不是身份信息, 放这里不违反上面那条 (RFC 9068 §2.2.3 的标准 claim)。
//
// # aud 指资源服务器, 不是 client (A6 第二部分)
//
// aud 回答的是"这张票能拿去哪里用", azp 回答的是"这张票发给了谁" ——
// 两个问题, 两个 claim。此前两者都填 client_id, 等于把"用在哪"这个问题答成了
// "谁拿着", 校验方就无从判断一张票是不是给自己的。
//
// 登录时 akasha 自己就是资源服务器 (/userinfo), aud = issuer; 给资源的授权
// aud 是资源地址 (RFC 8707), 校验方各认各的 aud。
//
// ⚠️ id_token 的 aud 【不能】这样改 —— OIDC Core §2 明确 REQUIRED 它等于 client_id。
// 两张票的 aud 从此不同, 这是对的, 不是不一致。
//
// ⚠️ 往这里加字段前先想清楚: 加进来的东西会在网络上多待 50 分钟。
//
// # client_id 与 jti (RFC 9068 §2.2)
//
// client_id: 这张票发给了哪个 client, /userinfo 用它 (而非 aud) 反查 pairwise 映射。
// azp 与它同值, 一并保留。jti: 每张票唯一的随机标识, 由调用方生成传入。
func accessTokenClaims(base jwt.MapClaims, g tokenGrant, resourceAud, jti string, exp time.Time) jwt.MapClaims {
	c := cloneClaims(base)
	c["aud"] = resourceAud
	c["client_id"] = g.ClientID
	c["azp"] = g.ClientID
	c["jti"] = jti
	c["exp"] = exp.Unix()
	// 没有范围 (资源没登记任何范围) 时不带这个 claim, 不给空串 (RFC 9068 §2.2.3)
	if g.Scope != "" {
		c["scope"] = g.Scope
	}
	return c
}

// idTokenClaims 组装 id_token 的 claims (at_hash 除外 —— 它依赖已签好的
// access_token 字符串, 只能由调用方补上)。
func idTokenClaims(base jwt.MapClaims, u *account.User, g tokenGrant, exp time.Time) jwt.MapClaims {
	c := cloneClaims(base)
	// aud = client_id: OIDC Core §2 对 id_token 的 REQUIRED 规定, 不可更改。
	// (access_token 的 aud 指资源服务器, 两者不同是刻意的 —— 见 accessTokenClaims)
	c["aud"] = g.ClientID
	c["exp"] = exp.Unix()
	// 身份 claims 按 scope 分发 (OIDC Core §5.4) —— 只申请了 openid 的 RP
	// 不该收到一堆 PII。Keycloak / Auth0 / Google 都是这个行为。
	for k, v := range identityClaims(u, g.Scope) {
		c[k] = v
	}
	// auth_time: 用户完成认证的时刻 (OIDC Core §2), 刷新签发时沿用最初那次的
	// (§12.2)。时刻未知 (该记录出现在记录这项之前) 就不下发, 不编一个。
	if g.AuthTime != nil {
		c["auth_time"] = g.AuthTime.Unix()
	}
	// azp (authorized party): 拿到这张票的是谁。aud 单值且等于 client_id 时规范上
	// 可省, 但主流 OP 一律发送, 严格的 RP 也会读它做交叉校验。
	c["azp"] = g.ClientID
	// nonce 原样回显 —— RP 拿它跟自己发起时存的值比对, 防 id_token 重放。
	// 刷新签发时 g.Nonce 为空 (刷新不是新的认证事件), 此时不该出现这个 claim
	if g.Nonce != "" {
		c["nonce"] = g.Nonce
	}
	return c
}

// identityClaims 按 scope 挑出该发的身份 claims (OIDC Core §5.4)。
//
// # 为什么不无条件全发
//
// scope 是 RP 声明"我需要什么"的唯一手段。收下它却全发, 等于把这个机制变成
// 装饰 —— 只申请 openid 的 RP 会拿到一堆它没要、也没打算保管的 PII。
// 对第一方三应用没差别 (它们都申请全套), 但 atlhyper 要作为产品让别人接,
// 那时对面是通用 RP, 会按规范预期行事。
//
// # 未申请的 scope 为什么不报错
//
// 无法识别的 scope 一律忽略 —— OAuth 2.0 (RFC 6749 §3.3) 明说服务端 MAY 这么做,
// 报错反而会让宽松的 RP 接不上。缺 openid 是另一回事, 那在 ParseAuthorizeRequest
// 就已经拒了 (没有 openid 就不是一个 OIDC 请求)。
//
// 同一份映射也供 /userinfo 使用, 保证两个出口给出的字段集完全一致。
//
// # 没有值的字段不下发
//
// OIDC Core §5.3.2: 没有值的 claim 应当省略, 而不是给空串 —— 空串会被 RP 当成
// "值就是空", 例如拿 "" 去覆盖自己库里的邮箱。email_verified 只描述 email,
// 没有 email 时一并省略。
//
// # 不下发 preferred_username
//
// 用户名全库唯一, 每个应用拿到的都是同一个值: 应用之间凭它就能认出同一个人,
// 抵消了 pairwise sub 的隔离。展示名用 name。
func identityClaims(u *account.User, scope string) map[string]any {
	claims := map[string]any{}
	if hasScope(scope, "email") && u.Email != "" {
		claims["email"] = u.Email
		claims["email_verified"] = u.EmailVerified
	}
	if hasScope(scope, "profile") {
		if u.Name != "" {
			claims["name"] = u.Name
		}
		if u.AvatarURL != "" {
			claims["picture"] = u.AvatarURL
		}
	}
	return claims
}

func cloneClaims(src jwt.MapClaims) jwt.MapClaims {
	dst := jwt.MapClaims{}
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// accessTokenHash 计算 at_hash (OIDC Core §3.1.3.6)。
//
// 算法由 id_token 的签名算法决定: RS256 用 SHA-256, 取哈希的【左半边】
// (前 128 位) 再 base64url。取左半边不是随意裁剪 —— 规范如此规定,
// RP 会按同样的规则算, 少取或多取都会导致校验失败。
func accessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

func computeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomOpaque() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}
