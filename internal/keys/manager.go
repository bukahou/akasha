// Package keys RS256 签名的物理根基: 私钥加载 / kid 指纹 / 签名门面 / 在用公钥集。
//
// # 为什么必须是 RS256 (非对称) 而不是 HS256 (对称)
//
// 对称签名要求"签的人和验的人共享同一把密钥"。中枢时代验签方是 geass/atlhyper/…
// 每多一个下游就多一份密钥副本, 任何一个应用泄漏 = 全体可被伪造身份。
// 非对称下 akasha 独占私钥签发, 下游只拿公钥 (JWKS 公开可取) 验签 —— 下游被攻破
// 也伪造不出 token。这是"单应用自签 JWT"演进到"中枢签发"时最本质的改造点。
//
// # kid 的作用
//
// JWT header 里的 kid 告诉验签方"这张票用哪把公钥验"。没有 kid, 轮换期间
// 下游拿到 JWKS 里的多把公钥只能逐个试; 有了 kid 就是精确命中。
//
// # 在用公钥集 (/jwks 输出、本服务验签认的)
//
// 当前私钥签新 token; 旧 token 在自然过期前要靠上一把公钥验 —— 所以在用的是一个
// 集合。它以哪里为准由部署选 (KeySetSource):
//
//   - 数据库: signing_keys 表里未停用的行
//   - 比对: 仍以数据库为准, 另与挂载的公钥集比对, 不一致只记告警
//   - 挂载: 当前私钥推出的公钥 + 随部署挂载的上一把公钥文件; 数据库里的行一概不信
//
// 以数据库为准时, 能写这张表的人插一行自己的公钥就能签出所有下游都认的令牌;
// 挂载的公钥集只随部署变化, 变更走配置仓的审阅与滚动重启。
// 不论哪种, 当前公钥都会登记进 signing_keys 留作历史。
//
// 集合载入后缓存在进程内 (ActiveKeySet): /jwks 与验签都从缓存取, 后台定期刷新,
// 请求路径上不查库。
//
// # 私钥的物理边界
//
// 只存在于挂载文件 (本地 PEM / 生产 K8s Secret) 与本进程内存。永不入库、
// 不打日志、不出 Manager —— 对外只暴露 SignClaims 这个签名门面, 调用方
// 拿不到私钥本身。
package keys

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

// Manager 持有当前私钥并提供签名门面; 验签按 kid 从在用公钥集取公钥。
// 字段全小写不导出: 私钥不可能被包外代码摸到, 只能经 SignClaims 间接使用。
type Manager struct {
	kid     string
	private *rsa.PrivateKey
	// keySet 在用公钥集: 验上一把密钥签的票时用。nil 时只认当前密钥。
	keySet *ActiveKeySet
}

// NewManager 用已加载的私钥与在用公钥集构造签名门面。装配见 Open。
func NewManager(private *rsa.PrivateKey, keySet *ActiveKeySet) (*Manager, error) {
	kid, _, err := fingerprint(&private.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Manager{kid: kid, private: private, keySet: keySet}, nil
}

// LoadPrivateKey 读取签名私钥 PEM (PKCS8 或 PKCS1), 必须是 RSA。
// 错误信息只带原因, 不带文件内容。
func LoadPrivateKey(path string) (*rsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取签名私钥失败: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("签名私钥 PEM 解码失败")
	}

	// PKCS8 是现代默认格式 (openssl genpkey, 即 scripts/genkey.sh 产出);
	// PKCS1 是老式 openssl genrsa 的产物 —— 两种都收, 免得换台机器生成的密钥装不进来
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if k1, err1 := x509.ParsePKCS1PrivateKey(block.Bytes); err1 == nil {
			parsed = k1
		} else {
			return nil, fmt.Errorf("解析签名私钥失败: %w", err)
		}
	}
	// PKCS8 能装 RSA/ECDSA/Ed25519 等多种密钥, 断言确保拿到的确实是 RSA
	// (配了把 EC 密钥进来会在这里被拦下, 而不是等第一次签名时 panic)
	private, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("签名私钥不是 RSA 类型")
	}
	return private, nil
}

// Kid 当前签名密钥指纹 (启动日志打它, 排查验签问题时对照 JWT header)。
func (m *Manager) Kid() string { return m.kid }

// SignClaims 用当前私钥签发 RS256 JWT, 头部带 kid 与 typ。
// 这是本包对外的唯一签名出口 —— claims 由调用方 (op) 组装, 本包只管盖章。
//
// typ 是 JOSE 头部的令牌类型 (RFC 7515 §4.1.9): 不同用途的令牌用不同的 typ,
// 验证方据此拒绝拿错用途的令牌 (RFC 8725 §3.11)。
func (m *Manager) SignClaims(typ string, claims jwt.MapClaims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = m.kid
	token.Header["typ"] = typ
	return token.SignedString(m.private)
}

// signedAlgorithms 本服务签发令牌用的算法; 验签只认这些。
var signedAlgorithms = []string{jwt.SigningMethodRS256.Alg()}

// VerifyToken 验证本服务签发的 JWT (内部自检用; 下游应用走 JWKS 各验各的)。
//
// 固定的校验: 算法只认 RS256; exp 必须存在且未过期 (不带 exp 的令牌不能被当成永不过期)。
// 其余随用途而定的校验 (iss、aud 等) 由调用方经 opts 指定。返回的令牌含头部与 claims。
//
// ctx 约束按 kid 刷新在用公钥集的那次查询 (只在遇到没见过的 kid 时才可能发生)。
func (m *Manager) VerifyToken(ctx context.Context, tokenStr string, opts ...jwt.ParserOption) (*jwt.Token, error) {
	base := []jwt.ParserOption{
		jwt.WithValidMethods(signedAlgorithms),
		jwt.WithExpirationRequired(),
	}
	return m.parse(ctx, tokenStr, append(base, opts...)...)
}

// VerifyTokenIgnoringExpiry 验签但不检查过期。
//
// 专供 id_token_hint 使用 (OIDC RP-Initiated Logout §2): 用户点登出时手上那张
// id_token 往往已经过期 —— 它在这里的作用只是"提示这是谁、来自哪个 client",
// 不承担授权。因此签名必须验 (否则任何人都能伪造一个 hint 指定登出目标),
// 但过期必须容忍 (否则正常的登出请求会被拒)。
//
// ⚠️ 只能用于识别, 绝不可用于授权判断 —— 一张过期的 token 不代表任何有效权限。
func (m *Manager) VerifyTokenIgnoringExpiry(ctx context.Context, tokenStr string) (*jwt.Token, error) {
	return m.parse(ctx, tokenStr, jwt.WithValidMethods(signedAlgorithms), jwt.WithoutClaimsValidation())
}

func (m *Manager) parse(ctx context.Context, tokenStr string, opts ...jwt.ParserOption) (*jwt.Token, error) {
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
		return m.publicKeyByKid(ctx, kid)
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
func (m *Manager) publicKeyByKid(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	// 快路径: 绝大多数请求验的是刚签发的票, 不必碰公钥集
	if kid == "" || kid == m.kid {
		return &m.private.PublicKey, nil
	}
	if m.keySet == nil {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKid, kid)
	}
	return m.keySet.publicKeyByKid(ctx, kid)
}

// fingerprint 由公钥内容派生 kid (SHA-256 前 8 字节 = 16 hex) + 导出公钥 PEM。
//
// 用内容派生而不是随机数/自增: 同一把密钥在任何机器、任何次重启算出的 kid 都一致,
// 天然幂等 (upsert 靠它去重)。截断到 8 字节也够 —— kid 只需在本系统内不撞,
// 它是"索引"不是"安全属性", 伪造 kid 骗不过签名验证。
func fingerprint(pub *rsa.PublicKey) (kid string, publicPEM string, err error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("序列化公钥失败: %w", err)
	}
	sum := sha256.Sum256(der)
	kid = hex.EncodeToString(sum[:8])
	publicPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	return kid, publicPEM, nil
}
