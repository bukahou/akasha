package keys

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
)

// scriptedSource 测试用的公钥集来源: 第 n 次载入返回 results[n] (用完后一直返回最后一个;
// 没有 results 时返回空集), 并记下载入次数。block 非 nil 时每次载入都等它关闭或 ctx 结束。ctx 已经结束的载入一律失败
// (真的来源也是), 不管 block 关没关: 两件事同时发生时 select 挑哪个是随机的。
type scriptedSource struct {
	mu      sync.Mutex
	results []scriptedLoad
	loads   int
	block   chan struct{}
}

type scriptedLoad struct {
	keys []PublicKey
	err  error
}

func (s *scriptedSource) LoadActivePublicKeys(ctx context.Context) ([]PublicKey, error) {
	s.mu.Lock()
	n := s.loads
	s.loads++
	var r scriptedLoad
	if len(s.results) > 0 {
		r = s.results[min(n, len(s.results)-1)]
	}
	block := s.block
	s.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return slices.Clone(r.keys), r.err
}

// then 追加之后几次载入的结果。
func (s *scriptedSource) then(results ...scriptedLoad) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// 已经用掉的结果去掉, 让下一次载入就从新追加的开始
	if s.loads < len(s.results) {
		s.results = s.results[:s.loads]
	}
	for len(s.results) < s.loads {
		s.results = append(s.results, scriptedLoad{})
	}
	s.results = append(s.results, results...)
}

func (s *scriptedSource) loadCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loads
}

// fakeClock 手动拨动的时钟。
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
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

func mustPublicKey(t *testing.T, pub *rsa.PublicKey) PublicKey {
	t.Helper()
	k, err := NewPublicKey(pub)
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

// writePublicKeysFile 把公钥依次写成附加公钥文件, 返回路径。
func writePublicKeysFile(t *testing.T, pubs ...*rsa.PublicKey) string {
	t.Helper()
	var raw []byte
	for _, pub := range pubs {
		raw = append(raw, mustPublicKey(t, pub).PEM()...)
	}
	path := filepath.Join(t.TempDir(), "additional-public-keys.pem")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("写公钥文件失败: %v", err)
	}
	return path
}
