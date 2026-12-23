package op

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/internal/refreshreuse"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// # 给资源的访问令牌: 两种造法
//
//   - 自包含的 JWT (NewService): 资源服务器是别的系统, 拿公钥离线核对。签出去收不回, 撤销之后要等它到期
//   - 随机串 (NewResourceService): 签的人与用的人在同一个应用里, 核对时查库。它与一起签出的那一张 refresh 在兑换与续期的
//     同一个原子动作里登记, 不会只写了一样; 断开、重放作废、撤销接口作废一组 refresh 时, 那一组的访问令牌一起失效

// AccessToken 一张随机串访问令牌的登记。只存哈希, 不存明文。
type AccessToken struct {
	TokenHash string
	// Scope 这一张给了哪些范围: 续期时可以只要原来授权的一部分, 所以与 RefreshToken.Scope 分开记
	Scope    string
	IssuedAt time.Time
	// ExpiresAt 到这一刻为止有效。作废 (断开、重放、撤销接口) = 写成 EndedAt: 不用知道现在几点, 谁的钟快慢都不影响
	ExpiresAt time.Time
}

// EndedAt 作废了的凭证的 ExpiresAt (Unix 0 时; 与 consent.EndedAt 是同一个, 理由见那里)。
var EndedAt = consent.EndedAt

// IssuedAccessToken 一张登记着的访问令牌, 与一起签出的那一张 refresh (它说明是谁、哪个客户端、哪个资源、哪一组)。
type IssuedAccessToken struct {
	AccessToken
	Refresh RefreshToken
}

// AccessTokenRecords 能登记随机串访问令牌的 GrantRecords。只签 JWT 的 (akasha 服务) 不用实现它。
//
// GrantRecords 里作废的几个方法多一条约定: RevokeFamily、ExpireFamily、ExpireRefresh、ExpireGrant 把那一组 (那一张、
// 那个授权) 的访问令牌一起作废, 与 refresh 在同一个原子动作里。【含已经被续期换掉的那些】: 换掉的只是 refresh, 上一次签出的
// 访问令牌还没到期。返回的条数仍然只数 refresh。
type AccessTokenRecords interface {
	GrantRecords
	// ExchangeCodeWithAccess 同 ExchangeCode, 另登记 access: 标记、next、access 三样要么都写了, 要么一样都没写。
	// access 的 TokenHash 已存在时返回错误。
	ExchangeCodeWithAccess(ctx context.Context, codeHash string, now time.Time, next *RefreshToken, access *AccessToken) (bool, error)
	// RotateRefreshWithAccess 同 RotateRefresh, 另登记 access, 原子性同上。
	RotateRefreshWithAccess(ctx context.Context, oldHash string, now time.Time, next *RefreshToken, access *AccessToken) (bool, error)
	// FindAccessToken 按访问令牌的哈希取 (不论过期、作废没有); 没有返回 nil 与 nil。
	FindAccessToken(ctx context.Context, tokenHash string) (*IssuedAccessToken, error)
	// FindAccessTokenByRefresh 与哈希是 refreshHash 的那一张 refresh 一起签出的访问令牌; 没有返回 nil 与 nil。
	FindAccessTokenByRefresh(ctx context.Context, refreshHash string) (*AccessToken, error)
}

// accessTokenMinter 造一张给资源的访问令牌。
type accessTokenMinter interface {
	mintAccessToken(accessTokenRequest) (mintedAccessToken, error)
}

// accessTokenRequest 造一张访问令牌要的全部事实。
type accessTokenRequest struct {
	grant     tokenGrant // Scope 是这一张要给的范围
	user      *account.User
	res       *resource.Resource
	now       time.Time
	presented string // 续期时交来的那一张 refresh 的明文; 兑换授权码时为空
}

func (r accessTokenRequest) expiresAt() time.Time { return r.now.Add(r.res.AccessTokenTTL) }

type mintedAccessToken struct {
	token string
	// record 要登记的 (随机串); nil = 不用登记 (JWT)
	record *AccessToken
}

// jwtAccessTokens 自包含的 JWT: aud 是资源地址, sub 按资源的 sector 算 (= 这个人登录那个应用时拿到的 sub), 不含任何用户资料。
type jwtAccessTokens struct {
	signer       ClaimsSigner
	issuer       string
	pairwiseSalt string
}

func (m jwtAccessTokens) mintAccessToken(r accessTokenRequest) (mintedAccessToken, error) {
	jti, err := randomOpaque()
	if err != nil {
		return mintedAccessToken{}, err
	}
	base := jwt.MapClaims{
		"iss": m.issuer,
		"sub": PairwiseSub(r.res.Sector, r.user.InternalID, m.pairwiseSalt),
		"iat": r.now.Unix(),
	}
	token, err := m.signer.SignClaims(typAccessToken, accessTokenClaims(base, r.grant, r.res.URI, jti, r.expiresAt()))
	return mintedAccessToken{token: token}, err
}

// opaqueAccessTokens 随机串。
//
// 重用宽限开着时, 续期签出的那一张与下一张 refresh 一样由交来的 refresh 算出: 宽限内同一张再来, 算出的就是已经登记过、
// 已经交出去的那一张, 不用再写一次库。另造一张的话, 「看过还有效」与「登记」之间断开了连接, 新登记的那一张就漏网了。
type opaqueAccessTokens struct {
	reuse RefreshReuse
}

func (m opaqueAccessTokens) mintAccessToken(r accessTokenRequest) (mintedAccessToken, error) {
	var token string
	if r.presented != "" && m.reuse.grace > 0 {
		token = hex.EncodeToString(refreshreuse.Derive(m.reuse.key, "access-token", r.presented))
	} else {
		var err error
		if token, err = randomOpaque(); err != nil {
			return mintedAccessToken{}, err
		}
	}
	return mintedAccessToken{token: token, record: &AccessToken{
		TokenHash: HashOpaque(token), Scope: r.grant.Scope, IssuedAt: r.now, ExpiresAt: r.expiresAt(),
	}}, nil
}

// IsOpaqueToken v 是不是本包造的不透明凭证 (授权码、refresh、随机串访问令牌) 的形状: 64 个小写十六进制字符。
// 不是的不用查库。
func IsOpaqueToken(v string) bool {
	if len(v) != 2*opaqueBytes {
		return false
	}
	for i := 0; i < len(v); i++ {
		if b := v[i]; !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
}

var (
	// errReusedAccessToken 宽限内交回的那一张, 登记着的访问令牌不是由同一把密钥算出的
	errReusedAccessToken = errors.New("重用宽限内已登记的访问令牌与算出的对不上")
	// errLoginNotOffered 只给资源签令牌的 Service 被要求签登录的三张令牌
	errLoginNotOffered = errors.New("这个 Service 只给资源签访问令牌, 不签登录的令牌")
)

// NewResourceService 只给资源签访问令牌的 Service: 访问令牌是随机串 (登记在 records 里, 可以随时作废), 没有 id_token、
// 签名密钥与 pairwise sub。users 只用来判断用户现在能不能用, 每次兑换与续期都问。opts 同 NewService。
//
// ttl 的 AccessToken 与 IDToken 不用 (访问令牌的时长在资源的登记里)。
func NewResourceService(records AccessTokenRecords, users UserReader, issuer string, ttl TTLConfig, opts ...Option) *Service {
	o := collectOptions(opts)
	return &Service{
		records: records, grants: newRegisteringGrants(records, opts...), users: users, issuer: issuer, ttl: ttl, logger: o.logger,
		accessTokens: opaqueAccessTokens{reuse: o.reuse}, registered: records,
	}
}

// revokeByAccessToken 撤销接口收到的是随机串访问令牌: 让签出它的那一组一起过期 (RFC 7009 §2.1 允许连 refresh 一起作废:
// 只作废这一张的话, 客户端以为断开了, 手里的 refresh 还能续下去)。verify 与返回值同 RevokeRefreshFamily。
func (s *Service) revokeByAccessToken(ctx context.Context, token string, verify func(*RefreshToken) error) (*RefreshToken, int64, error) {
	if s.registered == nil {
		return nil, 0, ErrRefreshInvalid
	}
	issued, err := s.registered.FindAccessToken(ctx, HashOpaque(token))
	if err != nil {
		return nil, 0, err
	}
	if issued == nil {
		return nil, 0, errRefreshUnknown
	}
	rt := &issued.Refresh
	if err := verify(rt); err != nil {
		return nil, 0, err
	}
	expired, err := s.grants.expireChain(ctx, rt)
	return rt, expired, err
}

// newRegisteringGrants 判定架在能登记访问令牌的存储上。
func newRegisteringGrants(records AccessTokenRecords, opts ...Option) *Grants {
	g := NewGrants(records, opts...)
	g.registered = records
	return g
}

// exchangeCode 落定兑换: access 非 nil 时连它一起登记。
func (g *Grants) exchangeCode(ctx context.Context, codeHash string, now time.Time, next *RefreshToken, access *AccessToken) (bool, error) {
	if access == nil {
		return g.records.ExchangeCode(ctx, codeHash, now, next)
	}
	return g.registered.ExchangeCodeWithAccess(ctx, codeHash, now, next, access)
}

// rotateRefresh 落定续期: access 非 nil 时连它一起登记。
func (g *Grants) rotateRefresh(ctx context.Context, oldHash string, now time.Time, next *RefreshToken, access *AccessToken) (bool, error) {
	if access == nil {
		return g.records.RotateRefresh(ctx, oldHash, now, next)
	}
	return g.registered.RotateRefreshWithAccess(ctx, oldHash, now, next, access)
}

// adoptRegistered 重用宽限内交回的是之前登记过的那一张访问令牌: 范围与剩余时长改成它的。refreshHash 是交出去的那一张 refresh。
func (s *Service) adoptRegistered(ctx context.Context, ts *TokenSet, refreshHash string) error {
	if ts.access == nil {
		return nil // JWT: 每次都是新签的, 不用登记
	}
	a, err := s.registered.FindAccessTokenByRefresh(ctx, refreshHash)
	if err != nil {
		return err
	}
	if a == nil || a.TokenHash != ts.access.TokenHash {
		return errReusedAccessToken
	}
	ts.Scope, ts.issued.scope = a.Scope, a.Scope
	ts.ExpiresIn = max(int64(time.Until(a.ExpiresAt)/time.Second), 0)
	return nil
}
