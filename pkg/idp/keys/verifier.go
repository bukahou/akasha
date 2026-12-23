package keys

import (
	"context"
	"crypto/rsa"
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

// signedAlgorithms 本服务签发令牌用的算法; 验签只认这些。
var signedAlgorithms = []string{jwt.SigningMethodRS256.Alg()}

// Verifier 验本服务签发的令牌: 当前私钥签的走快路径 (不碰公钥集),
// 其余按 kid 从在用公钥集取公钥。
type Verifier struct {
	currentKid string
	current    *rsa.PublicKey
	// keySet 在用公钥集: 验不是当前密钥签的票 (如轮换前的上一把) 时用。nil 时只认当前密钥。
	keySet *ActiveKeySet
}

// NewVerifier 用当前公钥与在用公钥集构造验签方。装配见 Open。
func NewVerifier(current *rsa.PublicKey, keySet *ActiveKeySet) (*Verifier, error) {
	if current == nil || current.N == nil {
		return nil, errNoPublicKey
	}
	kid, _, err := fingerprint(current)
	if err != nil {
		return nil, err
	}
	return &Verifier{currentKid: kid, current: current, keySet: keySet}, nil
}

// VerifyToken 验证本服务签发的 JWT (内部自检用; 下游应用走 JWKS 各验各的)。
//
// 固定的校验: 算法只认 RS256; exp 必须存在且未过期 (不带 exp 的令牌不能被当成永不过期)。
// 其余随用途而定的校验 (iss、aud 等) 由调用方经 opts 指定。返回的令牌含头部与 claims。
//
// 没见过的 kid 会触发一次刷新在用公钥集, ctx 管这次调用最多等它多久。返回的错误分两种: 含 ErrVerificationUnavailable 的
// 是这边暂时验不了 (公钥集没取到最新的), 其余都是令牌不对。
func (v *Verifier) VerifyToken(ctx context.Context, tokenStr string, opts ...jwt.ParserOption) (*jwt.Token, error) {
	base := []jwt.ParserOption{
		jwt.WithValidMethods(signedAlgorithms),
		jwt.WithExpirationRequired(),
	}
	return v.parse(ctx, tokenStr, append(base, opts...)...)
}

// VerifyTokenIgnoringExpiry 验签但不检查过期。
//
// 专供 id_token_hint 使用 (OIDC RP-Initiated Logout §2): 用户点登出时手上那张
// id_token 往往已经过期 —— 它在这里的作用只是"提示这是谁、来自哪个 client",
// 不承担授权。因此签名必须验 (否则任何人都能伪造一个 hint 指定登出目标),
// 但过期必须容忍 (否则正常的登出请求会被拒)。
//
// ⚠️ 只能用于识别, 绝不可用于授权判断 —— 一张过期的 token 不代表任何有效权限。
func (v *Verifier) VerifyTokenIgnoringExpiry(ctx context.Context, tokenStr string) (*jwt.Token, error) {
	return v.parse(ctx, tokenStr, jwt.WithValidMethods(signedAlgorithms), jwt.WithoutClaimsValidation())
}

func (v *Verifier) parse(ctx context.Context, tokenStr string, opts ...jwt.ParserOption) (*jwt.Token, error) {
	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		// 算法类型断言 —— 防 alg confusion 攻击:
		// 攻击者把 header 改成 alg=HS256, 用我们**公开的**公钥当 HMAC 密钥重签,
		// 若此处不校验算法类型, 库会拿公钥去做 HMAC 验证并通过, token 随便伪造。
		// 所以永远不能"信 token 自己声明的 alg"。WithValidMethods 已把算法限定为
		// RS256; 这里再断言一次类型, 两道各自独立, 漏掉其中一道仍拦得住。
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("非预期的签名算法: %v", t.Header["alg"])
		}
		// kid 决定用哪把公钥。缺 kid 时退回当前密钥 —— 本服务签发的票一律带 kid,
		// 不带的多半不是我们签的, 让它在签名校验那一步自然失败即可。
		kid, _ := t.Header["kid"].(string)
		return v.publicKeyByKid(ctx, kid)
	}, opts...)
	if err != nil {
		return nil, err
	}
	return token, nil
}

// publicKeyByKid 按 kid 取验签公钥。
//
// 接受范围与 /jwks 输出【完全一致】(同一个在用公钥集) —— 两边不一致会让
// "下游验得过而 akasha 验不过"这类问题以另一种形式回来。
func (v *Verifier) publicKeyByKid(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	// 快路径: 绝大多数请求验的是刚签发的票, 不必碰公钥集
	if kid == "" || kid == v.currentKid {
		return v.current, nil
	}
	if v.keySet == nil {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKid, kid)
	}
	return v.keySet.publicKeyByKid(ctx, kid)
}
