package keys

import (
	"crypto/rand"
	"crypto/rsa"
	"sync"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// 轮换期的验签能力。
//
// # 为什么这组测试存在
//
// keys 包用 26 行注释描述了轮换模型: 新私钥签新票, JWKS 输出全部未 retire 的
// 公钥, 旧票在自然过期前始终可验。但 2026-08-18 的代码走查发现, parse() 永远
// 只用【当前】那把公钥 —— 于是:
//
//	下游  按 kid 从 JWKS 取公钥 → 旧票验得过 ✅
//	akasha 自己只认当前公钥      → 旧票验不过 ✗
//
// 后果不会立刻显形 (要等真的轮换一次): /userinfo 对旧 access_token 返 401,
// 登出时的 id_token_hint 验签失败导致回跳静默失效。文档描述得越详细,
// 越没人想到去验证它是不是真的。

// secondKey 轮换后的"旧密钥"用 —— 与 testKey 是两把不同的密钥。
var secondKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

// newRotatedKeys 模拟"刚换过密钥"的状态: 当前私钥是 testKey,
// 在用公钥集里还留着上一把 (secondKey) 的公钥 —— 正是 /jwks 会一并输出的那把。
// 公钥集取自挂载的来源, 不碰数据库。
func newRotatedKeys(t *testing.T) (m *testKeys, oldKid string, oldPriv *rsa.PrivateKey) {
	t.Helper()
	m = newTestKeys(t)

	oldPriv = secondKey()
	mounted, err := MountedKeySet(&testKey().PublicKey, []*rsa.PublicKey{&oldPriv.PublicKey})
	if err != nil {
		t.Fatalf("组装挂载的公钥集失败: %v", err)
	}
	m.keySet = openKeySet(t, NewPublicKeySource(SourceMounted, nil, mounted, nil))
	return m, mounted[0].Kid, oldPriv
}

// openKeySet 载入第一份在用公钥集, 失败即终止测试。
func openKeySet(t *testing.T, source PublicKeySource) *ActiveKeySet {
	t.Helper()
	s, err := OpenActiveKeySet(t.Context(), source, nil)
	if err != nil {
		t.Fatalf("载入在用公钥集失败: %v", err)
	}
	return s
}

func mustPublicPEM(t *testing.T, pub *rsa.PublicKey) string {
	t.Helper()
	_, pemStr, err := fingerprint(pub)
	if err != nil {
		t.Fatalf("导出公钥 PEM 失败: %v", err)
	}
	return pemStr
}

func signWith(t *testing.T, priv *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}
	return s
}

// TestVerify_AcceptsPreviousKey ⭐ 轮换后, 上一把密钥签的票仍然验得过。
func TestVerify_AcceptsPreviousKey(t *testing.T) {
	m, oldKid, oldPriv := newRotatedKeys(t)

	old := signWith(t, oldPriv, oldKid, validClaims())
	tok, err := m.VerifyToken(t.Context(), old)
	if err != nil {
		t.Fatalf("旧密钥签的 token 验签失败: %v\n"+
			"  JWKS 已经把这把公钥给了下游, akasha 自己却认不出来 ——\n"+
			"  轮换窗口内 /userinfo 会 401, 登出的 id_token_hint 也会失效", err)
	}
	if claims := tok.Claims.(jwt.MapClaims); claims["sub"] != "test-subject" {
		t.Errorf("claims 解析异常: %v", claims)
	}
}

// TestVerify_CurrentKeyNeedsNoLookup 当前密钥走快路径, 不碰在用公钥集。
//
// 绝大多数请求验的都是刚签发的票。这条确保常规路径没有因为轮换支持而
// 变成"每次验签都去公钥集里找、找不到就查一次库"。
func TestVerify_CurrentKeyNeedsNoLookup(t *testing.T) {
	m := newTestKeys(t)
	source := &scriptedSource{}
	m.keySet = openKeySet(t, source) // 第一次载入: 空集
	m.keySet.unknownKidMinAge = 0    // 一旦走到"没见过的 kid"就必然重新载入
	loadsBefore := source.loadCount()

	tok, err := m.SignClaims("JWT", validClaims())
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}
	if _, err := m.VerifyToken(t.Context(), tok); err != nil {
		t.Errorf("当前密钥签的 token 验签失败: %v —— 快路径应当完全不依赖在用公钥集", err)
	}
	if n := source.loadCount() - loadsBefore; n != 0 {
		t.Errorf("验当前密钥签的票载入了 %d 次公钥集, 期望 0", n)
	}
}

// TestVerify_RejectsUnknownKid 未知 kid 必须拒绝, 且不能退回"拿当前公钥碰运气"。
func TestVerify_RejectsUnknownKid(t *testing.T) {
	m, _, _ := newRotatedKeys(t)

	// 用当前私钥签, 但谎报一个不存在的 kid
	forged := signWith(t, testKey(), "kid-that-never-existed", validClaims())
	if _, err := m.VerifyToken(t.Context(), forged); err == nil {
		t.Error("未知 kid 的 token 被接受了 —— kid 必须真的用于选 key, 而不是摆设")
	}
}

// TestVerify_ForeignKeyRejected 别人的密钥签的票, 即使 kid 对得上也必须拒。
//
// kid 是索引不是凭证。这条确保按 kid 取到公钥之后, 签名本身依然被验证。
func TestVerify_ForeignKeyRejected(t *testing.T) {
	m, oldKid, _ := newRotatedKeys(t)

	foreign, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成外部密钥失败: %v", err)
	}
	// 冒用一个我们认得的 kid, 但用完全无关的私钥签
	forged := signWith(t, foreign, oldKid, validClaims())
	if _, err := m.VerifyToken(t.Context(), forged); err == nil {
		t.Error("外部密钥签的 token 被接受了 —— kid 只是索引, 签名必须仍然算数")
	}
}

// TestVerify_AlgConfusionStillBlocked 引入按 kid 选 key 之后, 算法白名单不能失效。
//
// 这是本仓最重要的一条防线: 攻击者把 header 改成 alg=HS256, 拿【公开的】公钥
// 当 HMAC 密钥重签。改动验签路径时最容易顺手破坏它。
func TestVerify_AlgConfusionStillBlocked(t *testing.T) {
	m, oldKid, oldPriv := newRotatedKeys(t)

	pubPEM := mustPublicPEM(t, &oldPriv.PublicKey)
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims())
	tok.Header["kid"] = oldKid // 用一个我们认得的 kid, 让它能取到公钥
	forged, err := tok.SignedString([]byte(pubPEM))
	if err != nil {
		t.Fatalf("构造攻击 token 失败: %v", err)
	}
	if _, err := m.VerifyToken(t.Context(), forged); err == nil {
		t.Error("alg confusion 攻击成功 —— 按 kid 选 key 的改动破坏了算法白名单")
	}
}

// TestRotation_挂载模式 挂载模式下的轮换: 换新私钥, 并把旧公钥放进附加公钥文件。
//
//	轮换前      私钥 A, 文件空          → /jwks [A]
//	轮换        私钥 B, 文件 [A 的公钥] → /jwks [A, B]; A 签的票 (还没过期的) 仍验得过
//	收尾        私钥 B, 文件空          → /jwks [B]; A 签的票验不过
//
// 不碰数据库 (登记失败只留痕, 挂载模式下不影响签发与验签)。
func TestRotation_挂载模式(t *testing.T) {
	a, b := newRSAKey(t), newRSAKey(t)
	open := func(priv *rsa.PrivateKey, previous ...*rsa.PublicKey) (*testKeys, *ActiveKeySet) {
		t.Helper()
		s := Settings{PrivateKeyPath: writePrivateKeyFile(t, priv), Source: SourceMounted, Logger: (&logRecorder{}).logger()}
		if previous != nil {
			s.AdditionalPublicKeysPath = writePublicKeysFile(t, previous...)
		}
		signer, verifier, keySet, err := Open(t.Context(), s)
		m := &testKeys{Signer: signer, Verifier: verifier}
		if err != nil {
			t.Fatalf("打开失败: %v", err)
		}
		return m, keySet
	}
	kidA, kidB := mustPublicKey(t, &a.PublicKey).Kid, mustPublicKey(t, &b.PublicKey).Kid

	before, beforeSet := open(a)
	if got := beforeSet.PublishedKids(); len(got) != 1 || got[0] != kidA {
		t.Fatalf("轮换前 /jwks = %v", got)
	}
	tokenA, err := before.SignClaims("JWT", validClaims())
	if err != nil {
		t.Fatal(err)
	}

	during, duringSet := open(b, &a.PublicKey)
	if got := duringSet.PublishedKids(); len(got) != 2 || got[0] != kidA || got[1] != kidB {
		t.Fatalf("轮换后 /jwks = %v, 期望 [%s %s]", got, kidA, kidB)
	}
	if _, err := during.VerifyToken(t.Context(), tokenA); err != nil {
		t.Errorf("轮换后旧私钥签的票验不过: %v", err)
	}
	tokenB, err := during.SignClaims("JWT", validClaims())
	if err != nil {
		t.Fatal(err)
	}
	if tok, _, _ := jwt.NewParser().ParseUnverified(tokenB, jwt.MapClaims{}); tok.Header["kid"] != kidB {
		t.Errorf("轮换后签名用的不是新私钥: kid %v", tok.Header["kid"])
	}

	after, afterSet := open(b)
	if got := afterSet.PublishedKids(); len(got) != 1 || got[0] != kidB {
		t.Fatalf("旧公钥拿掉后 /jwks = %v", got)
	}
	if _, err := after.VerifyToken(t.Context(), tokenA); err == nil {
		t.Error("旧公钥已从文件里拿掉, 旧私钥签的票仍验得过")
	}
	if _, err := after.VerifyToken(t.Context(), tokenB); err != nil {
		t.Errorf("对照: 新私钥签的票验不过: %v", err)
	}
}
