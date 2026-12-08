package keys

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// testKey 生成一次复用 —— RSA-2048 生成要上百毫秒, 每个用例来一次会让整个包变慢。
var testKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

// testKeys 测试里同时要签与验的一对: Signer 与 Verifier 各自构造, 共用同一把私钥。
type testKeys struct {
	*Signer
	*Verifier
}

// newTestKeys 构造只认当前密钥的签名与验签 (没有在用公钥集, 不依赖数据库)。
func newTestKeys(t *testing.T) *testKeys {
	t.Helper()
	priv := testKey()
	s, err := NewSigner(priv)
	if err != nil {
		t.Fatalf("构造 Signer 失败: %v", err)
	}
	v, err := NewVerifier(&priv.PublicKey, nil)
	if err != nil {
		t.Fatalf("构造 Verifier 失败: %v", err)
	}
	return &testKeys{Signer: s, Verifier: v}
}

func validClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss": "https://akasha.test",
		"sub": "test-subject",
		"aud": "test-client",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
	}
}

// TestVerifyToken_RejectsAlgConfusion 是本仓最重要的一条测试。
//
// # 攻击原理
//
// akasha 用 RSA 私钥签名, 公钥经 /jwks 【公开】给所有人。攻击者据此构造:
//
//	① 取走公开的公钥
//	② 把 JWT header 的 alg 从 RS256 改成 HS256
//	③ 用【公钥的字节】当作 HMAC 密钥重新签名
//
// 若验证方"信任 token 自己声明的 alg", 就会拿公钥去做 HMAC 校验 —— 而攻击者
// 正是用同一份公钥签的, 校验必然通过。于是任何人都能伪造任意身份的 token,
// 整个信任链归零。
//
// 防线是 VerifyToken 里那句算法类型断言。它看起来只是一行, 删掉后【功能完全
// 正常】—— 正常 token 照签照验, 没有任何症状 —— 但系统已经彻底洞开。
// 这正是它必须由测试守住而不能只靠注释的原因。
func TestVerifyToken_RejectsAlgConfusion(t *testing.T) {
	m := newTestKeys(t)
	priv := testKey()

	// 攻击者能拿到的东西: 公钥的 PEM (就是 /jwks 上那份的等价物)
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("序列化公钥失败: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	// 用公钥当 HMAC 密钥伪造一张 "管理员" token
	forgedClaims := validClaims()
	forgedClaims["sub"] = "victim-account"
	forged, err := jwt.NewWithClaims(jwt.SigningMethodHS256, forgedClaims).SignedString(pubPEM)
	if err != nil {
		t.Fatalf("构造伪造 token 失败: %v", err)
	}

	if _, err := m.VerifyToken(t.Context(), forged); err == nil {
		t.Fatal("HS256 伪造 token 被接受 —— alg confusion 防护失效, 任何人都可伪造任意身份")
	}
}

func TestVerifyToken(t *testing.T) {
	m := newTestKeys(t)

	t.Run("正常签发的 token 通过", func(t *testing.T) {
		signed, err := m.SignClaims("JWT", validClaims())
		if err != nil {
			t.Fatalf("签名失败: %v", err)
		}
		tok, err := m.VerifyToken(t.Context(), signed)
		if err != nil {
			t.Fatalf("验证自己签发的 token 失败: %v", err)
		}
		if sub := tok.Claims.(jwt.MapClaims)["sub"]; sub != "test-subject" {
			t.Errorf("sub = %v, 期望 test-subject", sub)
		}
	})

	t.Run("篡改 payload 后签名失效", func(t *testing.T) {
		signed, err := m.SignClaims("JWT", validClaims())
		if err != nil {
			t.Fatalf("签名失败: %v", err)
		}
		parts := strings.Split(signed, ".")
		if len(parts) != 3 {
			t.Fatalf("JWT 结构异常: %d 段", len(parts))
		}
		// 换成另一段合法 base64 的 payload, 签名保持不动
		other, err := m.SignClaims("JWT", jwt.MapClaims{
			"iss": "https://akasha.test", "sub": "attacker",
			"exp": time.Now().Add(time.Hour).Unix(),
		})
		if err != nil {
			t.Fatalf("签名失败: %v", err)
		}
		tampered := parts[0] + "." + strings.Split(other, ".")[1] + "." + parts[2]

		if _, err := m.VerifyToken(t.Context(), tampered); err == nil {
			t.Fatal("篡改 payload 后仍验证通过")
		}
	})

	t.Run("另一把私钥签的 token 被拒", func(t *testing.T) {
		otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("生成密钥失败: %v", err)
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, validClaims())
		signed, err := tok.SignedString(otherKey)
		if err != nil {
			t.Fatalf("签名失败: %v", err)
		}
		if _, err := m.VerifyToken(t.Context(), signed); err == nil {
			t.Fatal("其他私钥签发的 token 被接受")
		}
	})

	t.Run("过期 token 被拒", func(t *testing.T) {
		claims := validClaims()
		claims["exp"] = time.Now().Add(-time.Hour).Unix()
		signed, err := m.SignClaims("JWT", claims)
		if err != nil {
			t.Fatalf("签名失败: %v", err)
		}
		if _, err := m.VerifyToken(t.Context(), signed); err == nil {
			t.Fatal("过期 token 被接受")
		}
	})
}

// TestVerifyTokenIgnoringExpiry id_token_hint 专用路径: 容忍过期, 但绝不容忍伪造。
func TestVerifyTokenIgnoringExpiry(t *testing.T) {
	m := newTestKeys(t)

	t.Run("过期 token 仍可解析", func(t *testing.T) {
		claims := validClaims()
		claims["exp"] = time.Now().Add(-24 * time.Hour).Unix()
		signed, err := m.SignClaims("JWT", claims)
		if err != nil {
			t.Fatalf("签名失败: %v", err)
		}
		tok, err := m.VerifyTokenIgnoringExpiry(t.Context(), signed)
		if err != nil {
			t.Fatalf("过期的 id_token_hint 应当仍可用于识别: %v", err)
		}
		if aud := tok.Claims.(jwt.MapClaims)["aud"]; aud != "test-client" {
			t.Errorf("aud = %v, 期望 test-client", aud)
		}
	})

	t.Run("放宽过期不等于放宽签名", func(t *testing.T) {
		priv := testKey()
		pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
		forged, err := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims()).SignedString(pubPEM)
		if err != nil {
			t.Fatalf("构造伪造 token 失败: %v", err)
		}
		if _, err := m.VerifyTokenIgnoringExpiry(t.Context(), forged); err == nil {
			t.Fatal("宽松路径同样必须拒绝 alg confusion")
		}
	})
}

// TestVerifyToken_LibraryChecks 验签时由 golang-jwt 执行的几项校验。
// 每项都配一个只差这一项的对照: 对照通过, 被拒才说明是因为这一项。
func TestVerifyToken_LibraryChecks(t *testing.T) {
	m := newTestKeys(t)
	sign := func(method jwt.SigningMethod, claims jwt.MapClaims) string {
		t.Helper()
		tok := jwt.NewWithClaims(method, claims)
		tok.Header["kid"] = m.Kid()
		s, err := tok.SignedString(testKey())
		if err != nil {
			t.Fatalf("签名失败: %v", err)
		}
		return s
	}

	t.Run("同一把 RSA 密钥、别的 RSA 算法 (RS384) 被拒", func(t *testing.T) {
		if _, err := m.VerifyToken(t.Context(), sign(jwt.SigningMethodRS384, validClaims())); err == nil {
			t.Error("RS384 签的令牌被接受 —— 本服务只签 RS256, 别的算法不该验得过")
		}
		if _, err := m.VerifyTokenIgnoringExpiry(t.Context(), sign(jwt.SigningMethodRS384, validClaims())); err == nil {
			t.Error("宽松路径接受了 RS384 签的令牌")
		}
		if _, err := m.VerifyToken(t.Context(), sign(jwt.SigningMethodRS256, validClaims())); err != nil {
			t.Errorf("对照: RS256 被拒: %v", err)
		}
	})

	t.Run("不带 exp 的令牌被拒", func(t *testing.T) {
		claims := validClaims()
		delete(claims, "exp")
		if _, err := m.VerifyToken(t.Context(), sign(jwt.SigningMethodRS256, claims)); err == nil {
			t.Error("不带 exp 的令牌被接受 —— 等于一张永不过期的票")
		}
	})

	t.Run("调用方要求的 iss 与 aud", func(t *testing.T) {
		tok := sign(jwt.SigningMethodRS256, validClaims())
		if _, err := m.VerifyToken(t.Context(), tok, jwt.WithIssuer("https://elsewhere.test")); err == nil {
			t.Error("iss 不符的令牌被接受")
		}
		if _, err := m.VerifyToken(t.Context(), tok, jwt.WithAudience("other-client")); err == nil {
			t.Error("aud 不符的令牌被接受")
		}
		if _, err := m.VerifyToken(t.Context(), tok, jwt.WithIssuer("https://akasha.test"), jwt.WithAudience("test-client")); err != nil {
			t.Errorf("对照: iss 与 aud 都相符却被拒: %v", err)
		}
	})
}

// TestSignClaims_CarriesType 头部的 typ 由调用方指定, 验签后原样可读。
func TestSignClaims_CarriesType(t *testing.T) {
	m := newTestKeys(t)
	signed, err := m.SignClaims("at+jwt", validClaims())
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}
	tok, err := m.VerifyToken(t.Context(), signed)
	if err != nil {
		t.Fatalf("验签失败: %v", err)
	}
	if tok.Header["typ"] != "at+jwt" {
		t.Errorf("typ = %v, 期望 at+jwt", tok.Header["typ"])
	}
}

// TestFingerprint_Deterministic kid 必须由公钥内容决定。
//
// RegisterPublicKey 靠 kid 去重 —— 若 kid 带随机性, 每次重启都会往 signing_keys
// 插一条新记录, JWKS 里堆满同一把公钥的不同 kid, 下游缓存也会失效。
func TestFingerprint_Deterministic(t *testing.T) {
	priv := testKey()
	kid1, pem1, err := fingerprint(&priv.PublicKey)
	if err != nil {
		t.Fatalf("fingerprint 失败: %v", err)
	}
	kid2, pem2, err := fingerprint(&priv.PublicKey)
	if err != nil {
		t.Fatalf("fingerprint 失败: %v", err)
	}
	if kid1 != kid2 {
		t.Errorf("同一把公钥算出两个 kid: %s != %s", kid1, kid2)
	}
	if pem1 != pem2 {
		t.Error("同一把公钥导出两份不同的 PEM")
	}
	if len(kid1) != 16 {
		t.Errorf("kid 长度 = %d, 期望 16 (SHA-256 前 8 字节的 hex)", len(kid1))
	}

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	otherKid, _, err := fingerprint(&other.PublicKey)
	if err != nil {
		t.Fatalf("fingerprint 失败: %v", err)
	}
	if otherKid == kid1 {
		t.Error("不同公钥算出了相同的 kid")
	}
}

// TestFingerprint_FixedVector 固定公钥 → 固定 kid, 期望值写成字面量。
//
// 上面那条只比较两次计算是否相同, 算法整体换掉也照样通过。kid 的算法变了,
// 同一把私钥重启后就是一个新 kid —— 等于做了一次没人计划过的轮换。
// 模数是编造的 (2^2047+1, 不对应任何私钥), 只为固定 DER 编码的输入;
// 期望值另用 openssl 按同一结构编码后取 SHA-256 前 8 字节核对过。
func TestFingerprint_FixedVector(t *testing.T) {
	n := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 2047), big.NewInt(1))
	kid, _, err := fingerprint(&rsa.PublicKey{N: n, E: 65537})
	if err != nil {
		t.Fatalf("fingerprint 失败: %v", err)
	}
	if kid != "e69d5956f0a1ff8d" {
		t.Errorf("kid = %s, 期望 e69d5956f0a1ff8d", kid)
	}
}

// TestSignClaims_CarriesKid 下游靠 header 里的 kid 从 JWKS 里精确选公钥。
// 轮换期间 JWKS 有多把公钥, 没有 kid 就只能逐个试。
func TestSignClaims_CarriesKid(t *testing.T) {
	m := newTestKeys(t)
	signed, err := m.SignClaims("JWT", validClaims())
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}
	tok, _, err := jwt.NewParser().ParseUnverified(signed, jwt.MapClaims{})
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if tok.Header["kid"] != m.Kid() {
		t.Errorf("header kid = %v, 期望 %s", tok.Header["kid"], m.Kid())
	}
	if tok.Header["alg"] != "RS256" {
		t.Errorf("alg = %v, 期望 RS256", tok.Header["alg"])
	}
}
