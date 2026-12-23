// 生成 ../gokit-v0.2.0.json 与 ../../redisstore/testdata/gokit-v0.2.0-epoch.json 的程序 (留档, 不参与构建: testdata 下的
// 代码 go 工具不编译)。用 gokit localauth v0.2.0 的代码生成一组合成数据; 口令、pepper、地址都是编的。
//
// 重新生成 (令牌与码是随机的, 每次结果不同): 在仓外的临时目录里
//
//	git -C <gokit 仓> archive localauth/v0.2.0 localauth | tar -x -C <目录>/src
//	go mod init fixturegen && go mod edit -require=github.com/bukahou/gokit/localauth@v0.2.0 \
//	    -replace=github.com/bukahou/gokit/localauth=<目录>/src/localauth && go mod tidy
//	FIXTURE_REDIS_ADDR=127.0.0.1:<端口> go run .   # 一个临时的 Redis; 不给就不生成纪元那一段
//
// 输出的 JSON 里 redis_epoch 那一段放进 redisstore 的夹具, 其余放进本目录的夹具。
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/bukahou/gokit/localauth"
	"github.com/bukahou/gokit/localauth/redisstore"
	"github.com/redis/go-redis/v9"
)

// recording 记下被 Bump 的键的 FailureStore。
type recording struct {
	localauth.FailureStore
	mu   sync.Mutex
	keys []string
}

func (r *recording) Bump(ctx context.Context, key string, now time.Time) (localauth.FailureState, error) {
	r.mu.Lock()
	r.keys = append(r.keys, key)
	r.mu.Unlock()
	return r.FailureStore.Bump(ctx, key, now)
}

type codeCapture struct{ code string }

func (c *codeCapture) SendVerification(_ context.Context, m localauth.VerificationMessage) error {
	c.code = m.Code
	return nil
}

type hashCapture struct {
	localauth.VerificationStore
	hash []byte
}

func (h *hashCapture) Issue(ctx context.Context, rec localauth.VerificationRecord, hash []byte) (string, error) {
	h.hash = append([]byte(nil), hash...)
	return h.VerificationStore.Issue(ctx, rec, hash)
}

type epochRecorder struct {
	saved map[string]time.Time
}

func (e *epochRecorder) LoadEpoch(_ context.Context, u string) (time.Time, bool, error) {
	t, ok := e.saved[u]
	return t, ok, nil
}
func (e *epochRecorder) SaveEpoch(_ context.Context, u string, t time.Time) error {
	e.saved[u] = t
	return nil
}

type creds struct{ hash string }

func (c *creds) LoadCredential(context.Context, string) (localauth.Credential, bool, error) {
	return localauth.Credential{Hash: c.hash, Active: true}, true, nil
}
func (c *creds) SaveCredential(_ context.Context, _ string, hash string, _ time.Time) error {
	c.hash = hash
	return nil
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	ctx := context.Background()
	out := map[string]any{"generator": "github.com/bukahou/gokit/localauth v0.2.0"}
	fixed := time.Date(2030, 1, 2, 3, 4, 5, 400_000_000, time.UTC)
	clock := func() time.Time { return fixed }

	// 口令哈希 (来源的取法只是构造要求, 这里直接把来源交给 Login)
	ipStore, acctStore := &recording{FailureStore: localauth.NewMemStore()}, &recording{FailureStore: localauth.NewMemStore()}
	g, err := localauth.New(localauth.TrustCloudflare(), localauth.AdmitAll(), ipStore, acctStore, localauth.WithClock(clock))
	must(err)
	const plain = "correct horse battery staple"
	hash, err := g.HashPassword(plain)
	must(err)
	out["password"] = map[string]string{"plain": plain, "bcrypt_hash": hash}

	// 登录失败的计数键
	const submitted, source = "Alice@Example.com", "203.0.113.9"
	lookup := func(context.Context, string) (string, bool, error) { return hash, true, nil }
	if res, err := g.Login(ctx, source, submitted, "wrong password", lookup); err == nil && res.Allowed {
		panic("错的口令放行了")
	}
	out["login_counters"] = map[string]any{"submitted": submitted, "source": source, "account_keys": acctStore.keys, "source_keys": ipStore.keys}

	// refresh 令牌
	tok, err := localauth.NewRefreshToken()
	must(err)
	out["refresh"] = map[string]string{"token": tok, "sha256_hex": hex.EncodeToString(localauth.HashRefreshToken(tok))}

	// 验证码与发码计数
	pepper := []byte("synthetic-pepper-0123456789abcdef")
	addrStore, sendIP := &recording{FailureStore: localauth.NewMemStore()}, &recording{FailureStore: localauth.NewMemStore()}
	sender, store := &codeCapture{}, &hashCapture{VerificationStore: localauth.NewVerificationMemStore()}
	vg, err := localauth.NewVerificationGuard(store, sender, addrStore, sendIP, pepper, localauth.WithVerificationClock(clock))
	must(err)
	const address, subject = "alice@example.com", "u-1"
	must(vg.CheckSendAllowed(ctx, localauth.PurposeRecoverPassword, address, source))
	must(vg.IssueAndSend(ctx, localauth.PurposeRecoverPassword, subject, address, address))
	if _, err := vg.Verify(ctx, localauth.PurposeRecoverPassword, subject, sender.code); err != nil {
		panic(err)
	}
	out["code"] = map[string]string{"pepper_hex": hex.EncodeToString(pepper), "purpose": string(localauth.PurposeRecoverPassword),
		"subject": subject, "code": sender.code, "hmac_hex": hex.EncodeToString(store.hash)}
	out["purposes"] = []string{string(localauth.PurposeRegister), string(localauth.PurposeRecoverPassword), string(localauth.PurposeChangeEmail)}
	out["send_counters"] = map[string]any{"purpose": string(localauth.PurposeRecoverPassword), "address": address, "source": source,
		"address_keys": addrStore.keys, "source_keys": sendIP.keys}

	// 改口令: 吊销纪元与为当前设备重签的 iat
	rec := &epochRecorder{saved: map[string]time.Time{}}
	revoker := localauth.NewRevocationChecker(rec, localauth.WithRevocationClock(clock))
	status := func(context.Context, string) (localauth.AccountStatus, error) {
		return localauth.AccountStatus{Active: true}, nil
	}
	sg, err := localauth.NewSessionGuard(localauth.NewSessionMemStore(), status, time.Hour, localauth.WithSessionClock(clock))
	must(err)
	var issuedAt time.Time
	issuer := func(_ context.Context, _, _ string, at time.Time) (string, time.Time, error) {
		issuedAt = at
		return "access", at.Add(time.Hour), nil
	}
	cs := &creds{hash: hash}
	pg, err := localauth.NewPasswordGuard(cs, sg, localauth.NewPasswordPolicy(), localauth.WithPasswordRevoker(revoker),
		localauth.WithAccessTokenIssuer(issuer), localauth.WithPasswordClock(clock))
	must(err)
	if _, err := pg.Change(ctx, localauth.ChangeRequest{UserID: subject, OldPassword: plain, NewPassword: "another synthetic passphrase",
		CurrentSessionID: "s-1", DeviceInfo: "fixture", ClientIP: source}); err != nil {
		panic(err)
	}
	out["password_change"] = map[string]string{"changed_at": fixed.Format(time.RFC3339Nano),
		"epoch": rec.saved[subject].UTC().Format(time.RFC3339Nano), "reissue_issued_at": issuedAt.UTC().Format(time.RFC3339Nano)}

	// Redis 里的吊销纪元
	if addr := os.Getenv("FIXTURE_REDIS_ADDR"); addr != "" {
		const prefix = "legacy:revoke:"
		rs, err := redisstore.NewRedisRevocationStore("redis://"+addr+"/0", prefix, 2*time.Hour)
		must(err)
		epoch := time.Date(2030, 1, 2, 3, 4, 6, 0, time.UTC)
		must(rs.SaveEpoch(ctx, subject, epoch))
		c := redis.NewClient(&redis.Options{Addr: addr})
		v, err := c.Get(ctx, prefix+subject).Result()
		must(err)
		ttl, err := c.TTL(ctx, prefix+subject).Result()
		must(err)
		c.Del(ctx, prefix+subject)
		out["redis_epoch"] = map[string]any{"prefix": prefix, "user": subject, "epoch": epoch.Format(time.RFC3339), "key": prefix + subject,
			"value": v, "has_ttl": ttl > 0}
	}
	b, err := json.MarshalIndent(out, "", "  ")
	must(err)
	fmt.Println(string(b))
}
