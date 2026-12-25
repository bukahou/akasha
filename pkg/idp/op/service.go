package op

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/resource"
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

// 时长的边界。
const (
	// MinTTL 每一项的下限: 令牌与记录里的时刻只到秒, 更短的签出来就是过期的
	MinTTL = resource.MinAccessTokenTTL
	// MaxAuthCodeTTL 授权码的上限 (RFC 6749 §4.1.2 的建议): 它在浏览器地址栏与历史里走一遍, 正常几秒内就兑换掉
	MaxAuthCodeTTL = 10 * time.Minute
	// MaxAccessTokenTTL 访问令牌的上限, 与资源登记里的是同一个: 签出去收不回, 撤销之后要等它到期
	MaxAccessTokenTTL = resource.MaxAccessTokenTTL
)

// Validate 每一项都不小于 MinTTL, 授权码与访问令牌不超过各自的上限。多半是单位写错了 (把分钟写成小时), 所以不放行。
func (c TTLConfig) Validate() error {
	var errs []error
	for _, item := range []struct {
		name  string
		value time.Duration
		max   time.Duration // 0 = 没有上限
	}{
		{"IDToken", c.IDToken, 0}, {"AccessToken", c.AccessToken, MaxAccessTokenTTL}, {"Refresh", c.Refresh, 0},
		{"AuthCode", c.AuthCode, MaxAuthCodeTTL}, {"RefreshMaxLifetime", c.RefreshMaxLifetime, 0},
	} {
		switch {
		case item.value < MinTTL:
			errs = append(errs, fmt.Errorf("%s 是 %s, 至少要 %s", item.name, item.value, MinTTL))
		case item.max > 0 && item.value > item.max:
			errs = append(errs, fmt.Errorf("%s 是 %s, 最多 %s", item.name, item.value, item.max))
		}
	}
	return errors.Join(errs...)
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
	// Scope 实际给了哪些范围 (RFC 6749 §5.1: 与请求的不同时必须回)。不去比较「同不同」, 一律写出来 (空的也写):
	// 没带 scope 的登录给的是默认范围, 认不得的会被忽略, 资源的登记也可能变了, 客户端只看这一项就知道
	Scope string `json:"scope"`

	// issued 这次签给了谁、什么授权 (事件通知用; 不进响应)
	issued issuedGrant
	// access 要登记的随机串访问令牌; nil = 是 JWT, 不用登记
	access *AccessToken
}

// String 令牌的内容不进日志: 用 %v、%+v、%#v 打印出来的都只有占位 (写响应用 JSON 编码, 不经过这里)。
func (*TokenSet) String() string { return "op.TokenSet(redacted)" }

// GoString 见 String。
func (ts *TokenSet) GoString() string { return ts.String() }

// LogValue 见 String。
func (ts *TokenSet) LogValue() slog.Value { return slog.StringValue(ts.String()) }

// issuedGrant 一次签发的归属: 用户 (应用自己的编号)、客户端、资源与范围。
type issuedGrant struct {
	userID   account.UserID
	clientID string
	resource string
	scope    string
}

// 以下都是"请求方的错", 映射成 400 而非 500 —— 见 handler.grantErrors。
var (
	ErrPKCEMismatch        = errors.New("PKCE verifier 校验失败")
	ErrPKCEMalformed       = errors.New("code_verifier 不合 RFC 7636 的长度或字符集")
	ErrRedirectURIMismatch = errors.New("redirect_uri 与授权请求时的不一致")
	ErrUserUnavailable     = errors.New("用户不存在或已封禁")
	ErrRefreshExpired      = errors.New("refresh 令牌链已超过总寿命")
	ErrResourceMismatch    = errors.New("请求的资源与授权时的不一致")
	ErrScopeExceeded       = errors.New("续期要的范围没有一项是原来授权过的")
	// ErrScopeUnregistered 授权过的范围, 资源现在的登记里一项都没有了
	ErrScopeUnregistered = errors.New("授权过的范围都不在资源的登记里了")
	// errRequestedScopeUnregistered 同上, 续期时指明了要哪几项: 对外是 invalid_scope
	errRequestedScopeUnregistered = fmt.Errorf("%w (续期指明的几项)", ErrScopeUnregistered)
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
	// reason 日志里的原因 (见 tokenRejection); 只有后信道的客户端凭证给它
	reason string
}

func (e *InvalidRequestError) Error() string { return e.Desc }

// Service OIDC 协议核心业务: code 签发/兑换 + 三 token 组装。
//
// 依赖的四项能力都是接口 (见 ports.go), 由调用方注入。
type Service struct {
	records      GrantRecords // 授权记录的存取
	grants       *Grants      // 授权记录的判定 (架在 records 上)
	subs         PairwiseSubStore
	signer       ClaimsSigner
	users        UserReader
	issuer       string
	pairwiseSalt string // 只进 PairwiseSub, 永不出现在任何 token/日志里
	ttl          TTLConfig
	logger       *slog.Logger
	// accessTokens 给资源的访问令牌怎么造 (见 accesstoken.go)
	accessTokens accessTokenMinter
	// registered 登记着随机串访问令牌的存储; nil = 访问令牌是 JWT, 收不回
	registered AccessTokenRecords
}

// NewService opts 有 WithLogger、WithRefreshReuse 与 WithEvents (都同时用于它内部的 Grants)。
func NewService(grants GrantRecords, subs PairwiseSubStore, signer ClaimsSigner, users UserReader, issuer, pairwiseSalt string, ttl TTLConfig, opts ...Option) *Service {
	o := collectOptions(opts)
	return &Service{
		records: grants, grants: NewGrants(grants, opts...), subs: subs, signer: signer, users: users,
		issuer: issuer, pairwiseSalt: pairwiseSalt, ttl: ttl, logger: o.logger,
		accessTokens: jwtAccessTokens{signer: signer, issuer: issuer, pairwiseSalt: pairwiseSalt},
	}
}

// LookupUserBySub 由 (client_id, pairwise sub) 反查用户编号; 查不到返回空串。
func (s *Service) LookupUserBySub(ctx context.Context, clientID, sub string) (account.UserID, error) {
	return s.subs.LookupPairwiseSub(ctx, clientID, sub)
}

// UserClaims 取用户当前属性 (userinfo 用)。
// 与 id_token 不同, 这里读的是【实时】状态 —— 封禁与资料变更都会立即反映。
func (s *Service) UserClaims(ctx context.Context, userID account.UserID) (*account.User, error) {
	return s.users.GetUserByID(ctx, userID)
}

// opaqueBytes 不透明凭证的随机字节数 (写成两倍长的十六进制)。
const opaqueBytes = 32

func randomOpaque() (string, error) {
	raw := make([]byte, opaqueBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}
