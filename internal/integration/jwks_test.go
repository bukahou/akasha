package integration_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// /jwks: 在用公钥集从进程内取。三种模式 (数据库 / 比对 / 挂载) 在同一组公钥下输出逐字节相同,
// 并与改动前的实现逐字节相同。

// baselinePublicKeys 基准用的三把公钥。模数是编造的 (2^2047 + 1 / 3 / 5, 不对应任何私钥),
// 只为让输出固定; 第三把的指数是 3, 顺带覆盖 e 的编码。
func baselinePublicKeys() []*rsa.PublicKey {
	base := new(big.Int).Lsh(big.NewInt(1), 2047)
	return []*rsa.PublicKey{
		{N: new(big.Int).Add(base, big.NewInt(1)), E: 65537},
		{N: new(big.Int).Add(base, big.NewInt(3)), E: 65537},
		{N: new(big.Int).Add(base, big.NewInt(5)), E: 3},
	}
}

// jwksBaseline testdata/jwks-baseline.txt: 改动前的实现 (/jwks 每次查 signing_keys) 对上面三把
// 公钥的响应。生成方式: 在新建的临时库里按顺序登记这三把 (kid 用同一个 fingerprint 算法),
// 用当时的 op.Handler 处理 GET /jwks, 原样记下状态码、Cache-Control、Content-Type 与响应体。
// 格式: 状态码一行、两个头各一行、空行、响应体 (含 json.Encoder 结尾的换行)。
type jwksBaseline struct {
	status       string
	cacheControl string
	contentType  string
	body         []byte
}

func readJWKSBaseline(t *testing.T) jwksBaseline {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "jwks-baseline.txt"))
	if err != nil {
		t.Fatal(err)
	}
	head, body, ok := bytes.Cut(raw, []byte("\n\n"))
	if !ok {
		t.Fatal("基准文件格式不对")
	}
	lines := strings.Split(string(head), "\n")
	if len(lines) != 3 {
		t.Fatalf("基准文件头部 %d 行", len(lines))
	}
	return jwksBaseline{
		status:       lines[0],
		cacheControl: strings.TrimPrefix(lines[1], "Cache-Control: "),
		contentType:  strings.TrimPrefix(lines[2], "Content-Type: "),
		body:         body,
	}
}

// serveJWKS 用真实的 op.Handler 处理一次 GET /jwks。
func serveJWKS(t *testing.T, publisher op.KeySetPublisher) *httptest.ResponseRecorder {
	t.Helper()
	h := newOPHandler(t, op.HandlerDeps{JWKS: publisher, Issuer: "https://akasha.example.test"})
	mux := http.NewServeMux()
	h.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/jwks", nil))
	return rec
}

func assertMatchesBaseline(t *testing.T, rec *httptest.ResponseRecorder, want jwksBaseline) {
	t.Helper()
	if got := strconv.Itoa(rec.Code); got != want.status {
		t.Errorf("状态码 %s, 基准 %s", got, want.status)
	}
	if got := rec.Header().Get("Cache-Control"); got != want.cacheControl {
		t.Errorf("Cache-Control = %q, 基准 %q", got, want.cacheControl)
	}
	if got := rec.Header().Get("Content-Type"); got != want.contentType {
		t.Errorf("Content-Type = %q, 基准 %q", got, want.contentType)
	}
	if !bytes.Equal(rec.Body.Bytes(), want.body) {
		t.Errorf("响应体与基准不是逐字节相同\n得到: %s\n基准: %s", rec.Body.Bytes(), want.body)
	}
}

// discardLogger 测试里不看的日志。
func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// TestJWKS_三种模式与改动前逐字节相同 同一组公钥下, 数据库为准、比对、挂载为准三种模式的
// /jwks 响应体与缓存相关的头都与改动前的实现逐字节相同。
//
// 数据库为准用新建的临时库 (要断言整张表的输出, 共用库里有别人的行); 挂载为准时上一把
// 公钥文件放前两把 (从旧到新), 第三把当作"当前私钥推出的公钥"。
func TestJWKS_三种模式与改动前逐字节相同(t *testing.T) {
	want := readJWKSBaseline(t)
	pubs := baselinePublicKeys()

	db := storagetest.OpenMigratedScratchDatabase(t)
	for _, pub := range pubs {
		k, err := keys.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		if err := keys.RegisterPublicKey(t.Context(), storage.NewSigningKeyStore(db), k); err != nil {
			t.Fatal(err)
		}
	}

	// 附加公钥文件: 经与启动相同的读取与校验
	var file []byte
	for _, pub := range pubs[:2] {
		k, _ := keys.NewPublicKey(pub)
		file = append(file, k.PEM()...)
	}
	path := filepath.Join(t.TempDir(), "additional.pem")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	previous, err := keys.LoadPublicKeysFile(path)
	if err != nil {
		t.Fatal(err)
	}
	mounted, err := keys.MountedKeySet(pubs[2], previous)
	if err != nil {
		t.Fatal(err)
	}

	for _, mode := range []keys.KeySetSource{keys.SourceDatabase, keys.SourceCompare, keys.SourceMounted} {
		t.Run(mode.String(), func(t *testing.T) {
			keySet, err := keys.OpenActiveKeySet(t.Context(), keys.NewPublicKeySource(mode, storage.NewSigningKeyStore(db), mounted, discardLogger()), discardLogger())
			if err != nil {
				t.Fatal(err)
			}
			assertMatchesBaseline(t, serveJWKS(t, keySet), want)
		})
	}

	// 对照: 基准确实对顺序敏感 —— 挂载的顺序反了就不再逐字节相同
	reversed, err := keys.MountedKeySet(pubs[2], []*rsa.PublicKey{previous[1], previous[0]})
	if err != nil {
		t.Fatal(err)
	}
	keySet, err := keys.OpenActiveKeySet(t.Context(), keys.NewPublicKeySource(keys.SourceMounted, nil, reversed, nil), discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if rec := serveJWKS(t, keySet); bytes.Equal(rec.Body.Bytes(), want.body) {
		t.Error("对照失败: 顺序不同也与基准相同, 这条测试看不出顺序")
	}
}

// countingSource 记下载入次数的公钥集来源。
type countingSource struct {
	inner keys.PublicKeySource
	mu    sync.Mutex
	loads int
}

func (c *countingSource) LoadActivePublicKeys(ctx context.Context) ([]keys.PublicKey, error) {
	c.mu.Lock()
	c.loads++
	c.mu.Unlock()
	return c.inner.LoadActivePublicKeys(ctx)
}

// TestJWKS_请求路径上不查库 /jwks 从进程内的快照取: 请求再多也不碰来源; 数据库断了照样回 200。
func TestJWKS_请求路径上不查库(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	k, err := keys.NewPublicKey(baselinePublicKeys()[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.RegisterPublicKey(t.Context(), storage.NewSigningKeyStore(db), k); err != nil {
		t.Fatal(err)
	}
	source := &countingSource{inner: keys.NewPublicKeySource(keys.SourceDatabase, storage.NewSigningKeyStore(db), nil, discardLogger())}
	keySet, err := keys.OpenActiveKeySet(t.Context(), source, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	first := serveJWKS(t, keySet)
	for range 100 {
		serveJWKS(t, keySet)
	}
	if source.loads != 1 {
		t.Errorf("101 次 /jwks 载入了 %d 次公钥集, 期望只有打开时那 1 次", source.loads)
	}

	// 数据库断了: /jwks 不受影响 (公钥集从进程内的快照取)
	closeDB(t, db)
	if _, err := keys.NewPublicKeySource(keys.SourceDatabase, storage.NewSigningKeyStore(db), nil, discardLogger()).LoadActivePublicKeys(t.Context()); err == nil {
		t.Fatal("装置不对: 关掉连接之后查库仍然成功")
	}
	rec := serveJWKS(t, keySet)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), first.Body.Bytes()) {
		t.Errorf("数据库断了之后 /jwks: %d %s", rec.Code, rec.Body.Bytes())
	}
}

func closeDB(t *testing.T, db *gorm.DB) {
	t.Helper()
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
}

// foreignKeyCreatedAt 测试往共用库插入的陌生公钥行的 created_at: 一眼可辨的测试标记
// (正常登记的行是登记时刻)。测试结束按 kid 删掉。
var foreignKeyCreatedAt = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// TestSigningKeys_数据库里的陌生公钥 阳性对照: 往 signing_keys 插一行别人的公钥 (能写库的人
// 就能这么做)。以挂载的为准时 /jwks 里没有它、它签的令牌验不过; 以数据库为准时它出现、
// 也验得过 —— 证明这条测试看得见两种模式的差别; 比对模式行为同数据库为准, 并记下告警。
//
// 本包测试共用的临时库: 只动测试自己的两行 (陌生公钥一行, 测试的当前公钥一行), 结束时按 kid 删掉。
func TestSigningKeys_数据库里的陌生公钥(t *testing.T) {
	db := storagetest.Open(t)
	foreign, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	foreignKey, err := keys.NewPublicKey(&foreign.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO signing_keys (kid, public_pem, created_at) VALUES (?, ?, ?)",
		foreignKey.Kid, foreignKey.PEM(), foreignKeyCreatedAt).Error; err != nil {
		t.Fatal(err)
	}
	current, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	currentKey, _ := keys.NewPublicKey(&current.PublicKey)
	t.Cleanup(func() {
		for _, kid := range []string{foreignKey.Kid, currentKey.Kid} {
			if err := db.Exec("DELETE FROM signing_keys WHERE kid = ?", kid).Error; err != nil {
				t.Errorf("清理 %s 失败: %v", kid, err)
			}
		}
	})
	keyPath := writeKeyFile(t, current)

	// 能写库的人签的令牌: 头部 kid 是陌生公钥的
	forged := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": "https://akasha.example.test", "sub": "someone", "exp": time.Now().Add(time.Hour).Unix(),
	})
	forged.Header["kid"] = foreignKey.Kid
	forgedToken, err := forged.SignedString(foreign)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		mode      keys.KeySetSource
		published bool // /jwks 里有没有它、它签的令牌验不验得过
	}{
		{keys.SourceMounted, false},
		{keys.SourceDatabase, true},
		{keys.SourceCompare, true},
	}
	for _, tc := range cases {
		t.Run(tc.mode.String(), func(t *testing.T) {
			logs := &capturedLogs{}
			signer, verifier, keySet, err := keys.Open(t.Context(), keys.Settings{
				PrivateKeyPath: keyPath, Source: tc.mode, Registry: storage.NewSigningKeyStore(db), Logger: slog.New(logs),
			})
			if err != nil {
				t.Fatal(err)
			}
			var set keys.JWKSet
			if err := json.Unmarshal(serveJWKS(t, keySet).Body.Bytes(), &set); err != nil {
				t.Fatal(err)
			}
			var kids []string
			for _, k := range set.Keys {
				kids = append(kids, k.Kid)
			}
			if got := slices.Contains(kids, foreignKey.Kid); got != tc.published {
				t.Errorf("/jwks 里有没有陌生公钥: %v, 期望 %v (kids %v)", got, tc.published, kids)
			}
			if !slices.Contains(kids, signer.Kid()) {
				t.Errorf("/jwks 里没有当前公钥 (kids %v)", kids)
			}
			_, err = verifier.VerifyToken(t.Context(), forgedToken)
			if verified := err == nil; verified != tc.published {
				t.Errorf("陌生公钥签的令牌验得过: %v, 期望 %v (%v)", verified, tc.published, err)
			}

			mismatch := logs.withEvent("keyset.mismatch")
			if tc.mode != keys.SourceCompare {
				if len(mismatch) != 0 {
					t.Errorf("%v 模式不该比对, 却记了 %d 条不一致", tc.mode, len(mismatch))
				}
				return
			}
			if len(mismatch) != 1 {
				t.Fatalf("比对模式记了 %d 条不一致, 期望 1", len(mismatch))
			}
			if only, _ := mismatch[0]["only_in_database"].([]string); !slices.Contains(only, foreignKey.Kid) {
				t.Errorf("告警里 only_in_database = %v, 应含陌生公钥 %s", only, foreignKey.Kid)
			}
		})
	}
}

func writeKeyFile(t *testing.T, k *rsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "signing-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// capturedLogs 记下日志的属性, 测试据此断言事件名与字段。
type capturedLogs struct {
	mu      sync.Mutex
	records []map[string]any
}

func (c *capturedLogs) Enabled(context.Context, slog.Level) bool { return true }

func (c *capturedLogs) Handle(_ context.Context, r slog.Record) error {
	attrs := map[string]any{}
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	c.mu.Lock()
	c.records = append(c.records, attrs)
	c.mu.Unlock()
	return nil
}

func (c *capturedLogs) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *capturedLogs) WithGroup(string) slog.Handler      { return c }

func (c *capturedLogs) withEvent(event string) []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]any
	for _, r := range c.records {
		if r["event"] == event {
			out = append(out, r)
		}
	}
	return out
}
