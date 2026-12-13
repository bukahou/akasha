package storage_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/pkg/idp/keys"
)

// signing_keys 那组测试用的小工具。与 keys 包自己测试里的同名工具做的是同一件事;
// 这组测试在 keys 包之外, 拿不到那边未导出的工具。

// keys 包留痕日志的事件名 (固定, 运维按它们检索日志; 测试按字面量核对)。
const (
	eventKeySetInvalidRow     = "keyset.invalid_row"
	eventKeySetRegisterFailed = "keyset.register_failed"
)

// testKeys 测试里同时要签与验的一对: Signer 与 Verifier 各自构造, 共用同一把私钥。
type testKeys struct {
	*keys.Signer
	*keys.Verifier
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

func signedWith(t *testing.T, priv any, kid string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, validClaims())
	tok.Header["kid"] = kid
	s, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}
	return s
}

// logRecorder 记下写进来的日志, 测试据此断言事件名与字段。
type logRecorder struct {
	mu      sync.Mutex
	records []loggedRecord
}

type loggedRecord struct {
	level slog.Level
	msg   string
	attrs map[string]any
}

func (r *logRecorder) logger() *slog.Logger { return slog.New(&recordingHandler{rec: r}) }

// withEvent 事件名为 event 的记录。
func (r *logRecorder) withEvent(event string) []loggedRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []loggedRecord
	for _, rec := range r.records {
		if rec.attrs["event"] == event {
			out = append(out, rec)
		}
	}
	return out
}

type recordingHandler struct {
	rec   *logRecorder
	attrs []slog.Attr
}

func (h *recordingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *recordingHandler) Handle(_ context.Context, r slog.Record) error {
	rec := loggedRecord{level: r.Level, msg: r.Message, attrs: map[string]any{}}
	for _, a := range h.attrs {
		rec.attrs[a.Key] = a.Value.Any()
	}
	r.Attrs(func(a slog.Attr) bool {
		rec.attrs[a.Key] = a.Value.Any()
		return true
	})
	h.rec.mu.Lock()
	h.rec.records = append(h.rec.records, rec)
	h.rec.mu.Unlock()
	return nil
}

func (h *recordingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &recordingHandler{rec: h.rec, attrs: append(slices.Clone(h.attrs), attrs...)}
}

func (h *recordingHandler) WithGroup(string) slog.Handler { return h }

// newRSAKey 现生成一把测试密钥 (不落盘进仓库)。
func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	return k
}

func mustPublicKey(t *testing.T, pub *rsa.PublicKey) keys.PublicKey {
	t.Helper()
	k, err := keys.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("算 kid 失败: %v", err)
	}
	return k
}

// writePrivateKeyFile 把私钥写进本测试的临时目录, 返回路径。
func writePrivateKeyFile(t *testing.T, k *rsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatalf("编码私钥失败: %v", err)
	}
	path := filepath.Join(t.TempDir(), "signing-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatalf("写私钥失败: %v", err)
	}
	return path
}
