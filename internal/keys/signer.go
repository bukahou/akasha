// Package keys RS256 签名的物理根基: 私钥加载 / kid 指纹 / 签名 (Signer) / 验签 (Verifier) / 在用公钥集。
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
// 不打日志、不出 Signer —— 对外只暴露 SignClaims 这个签名门面, 调用方
// 拿不到私钥本身。
package keys

import (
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

// Signer 持有当前私钥, 是本包唯一的签名出口。
// 字段全小写不导出: 私钥不可能被包外代码摸到, 只能经 SignClaims 间接使用。
type Signer struct {
	kid     string
	private *rsa.PrivateKey
}

// NewSigner 用已加载的私钥构造签名门面。装配见 Open。
func NewSigner(private *rsa.PrivateKey) (*Signer, error) {
	kid, _, err := fingerprint(&private.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Signer{kid: kid, private: private}, nil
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
func (s *Signer) Kid() string { return s.kid }

// SignClaims 用当前私钥签发 RS256 JWT, 头部带 kid 与 typ。
// 这是本包对外的唯一签名出口 —— claims 由调用方 (op) 组装, 本包只管盖章。
//
// typ 是 JOSE 头部的令牌类型 (RFC 7515 §4.1.9): 不同用途的令牌用不同的 typ,
// 验证方据此拒绝拿错用途的令牌 (RFC 8725 §3.11)。
func (s *Signer) SignClaims(typ string, claims jwt.MapClaims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = s.kid
	token.Header["typ"] = typ
	return token.SignedString(s.private)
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
