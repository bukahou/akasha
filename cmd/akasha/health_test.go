package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mysqldriver "gorm.io/driver/mysql"
	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/server"
	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/op"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// readyz 用这几项检查调一次 /readyz (经与生产相同的 server.Health)。
func readyz(checks ...server.Check) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	server.NewHealth(checks...).Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	return w
}

// TestReadiness_签名公钥要在公布的公钥集里 当前签名公钥在 /jwks 里才就绪 (经身份内核的检查项与外壳的 /readyz);
// 一开始就不在的, 装配不起来, 走不到就绪检查。
func TestReadiness_签名公钥要在公布的公钥集里(t *testing.T) {
	signing, other := testRSAKey(t), testRSAKey(t)
	// 在用公钥集里有签名公钥 (另有一把旧的)
	withBoth, err := keys.MountedKeySet(&signing.PublicKey, []*rsa.PublicKey{&other.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	if w := readyz(readinessChecks(testEngine(t, signing, mountedKeySet(t, withBoth)))...); w.Code != http.StatusOK {
		t.Errorf("在公钥集里: %d %s", w.Code, w.Body.String())
	}
	// 在用公钥集里只有别的公钥 (例如签名公钥在数据库里被标成了停用)
	onlyOther, err := keys.MountedKeySet(&other.PublicKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := idp.NewEngine(testEngineConfig(signing, mountedKeySet(t, onlyOther))); !errors.Is(err, keys.ErrSigningKeyNotPublished) {
		t.Errorf("不在公钥集里: %v, 期望装配失败", err)
	}
}

// testRSAKey 运行时生成的签名私钥。
func testRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// mountedKeySet 只认 list 的在用公钥集。
func mountedKeySet(t *testing.T, list []keys.PublicKey) *keys.ActiveKeySet {
	t.Helper()
	set, err := keys.OpenActiveKeySet(t.Context(), keys.NewPublicKeySource(keys.SourceMounted, nil, list, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// testEngine 只为就绪检查装配的身份内核 (内存存储、空的客户端名单、没有上游)。
func testEngine(t *testing.T, signing *rsa.PrivateKey, keySet *keys.ActiveKeySet) *idp.Engine {
	t.Helper()
	engine, err := idp.NewEngine(testEngineConfig(signing, keySet))
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func testEngineConfig(signing *rsa.PrivateKey, keySet *keys.ActiveKeySet) idp.Config {
	return idp.Config{
		Issuer: "https://idp.example.test", SigningKey: signing, PublicKeys: keySet,
		Secret: strings.Repeat("s", idp.MinSecretBytes), Accounts: account.NewMemoryStore(), Records: store.NewMemory(),
		Clients: &client.Registry{}, DefaultLocale: "en",
		TTL: op.TTLConfig{IDToken: time.Minute, AccessToken: time.Minute, Refresh: time.Hour, AuthCode: time.Minute, RefreshMaxLifetime: time.Hour},
	}
}

// TestReadiness_数据库 数据库真的去探: 能连上 200; 连接池已关、地址不通都是 503, 而且在
// 就绪检查的时限内返回。⛔ 不动共用的 dev 库: 关的是本测试自己开的连接池, 不通的是文档保留地址。
func TestReadiness_数据库(t *testing.T) {
	db := storagetest.Open(t)
	if w := readyz(databaseCheck(db)); w.Code != http.StatusOK {
		t.Fatalf("数据库能连上却不就绪: %d %s", w.Code, w.Body.String())
	}

	// 连接池关掉 (本测试自己开的那个)
	closed := storagetest.Open(t)
	sqlDB, err := closed.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	if w := readyz(databaseCheck(closed)); w.Code != http.StatusServiceUnavailable || w.Body.String() != "not ready: database" {
		t.Errorf("连接池已关: %d %q", w.Code, w.Body.String())
	}

	// 地址不通: 拒绝连接的端口, 与不回应的地址 (RFC 5737 文档保留段, 包会被丢掉)
	for _, addr := range []string{"127.0.0.1:1", "203.0.113.1:4000"} {
		// 只建连接池、不连 (不问版本、不自动 ping): 连接留到就绪检查那一刻才建
		unreachable, err := gorm.Open(mysqldriver.New(mysqldriver.Config{
			DSN: "user:password@tcp(" + addr + ")/akasha?timeout=30s", SkipInitializeWithVersion: true,
		}), &gorm.Config{DisableAutomaticPing: true})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		w := readyz(databaseCheck(unreachable))
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "database") {
			t.Errorf("%s: %d %q", addr, w.Code, w.Body.String())
		}
		// 就绪检查自己的时限是 2 秒 (连接串里写了 30 秒, 不该等到那时)
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s: 用了 %v, 应在就绪检查的时限内返回", addr, d)
		}
		if s, err := unreachable.DB(); err == nil {
			_ = s.Close()
		}
	}

	// 对照: 同样的检查函数对能连上的库照样通过 (上面的失败不是检查本身坏了)
	if err := storage.PingContext(context.Background(), db); err != nil {
		t.Errorf("能连上的库 ping 失败: %v", err)
	}
}
