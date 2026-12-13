package main

import (
	"bytes"
	"encoding/xml"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/bukahou/akasha/internal/server"
)

// resolveRef 页面里的地址 (可以是相对的) 按页面地址解析成绝对地址。
func resolveRef(t *testing.T, base *url.URL, ref string) string {
	t.Helper()
	u, err := base.Parse(ref)
	if err != nil {
		t.Fatalf("页面里的地址 %q 不合法: %v", ref, err)
	}
	return u.String()
}

// htmlStartTags 页面里的全部开始标签。用标准库 encoding/xml 的非严格模式, 按 HTML 的规矩
// 补齐不闭合的标签 (meta、input 等) 并认得 HTML 的实体。
func htmlStartTags(t *testing.T, page string) []xml.StartElement {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(page))
	d.Strict = false
	d.AutoClose = xml.HTMLAutoClose
	d.Entity = xml.HTMLEntity
	var out []xml.StartElement
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("解析页面失败: %v", err)
		}
		if el, ok := tok.(xml.StartElement); ok {
			out = append(out, el.Copy())
		}
	}
}

func attrOf(el xml.StartElement, name string) string {
	for _, a := range el.Attr {
		if strings.EqualFold(a.Name.Local, name) {
			return a.Value
		}
	}
	return ""
}

// captureDefaultLog 测试期间默认日志写进内存 (与生产相同的 JSON 格式与请求信息), 测试失败时打印。
func captureDefaultLog(t *testing.T) *lockedBuffer {
	t.Helper()
	buf := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(server.NewContextLogHandler(slog.NewJSONHandler(buf, nil))))
	t.Cleanup(func() {
		slog.SetDefault(prev)
		if t.Failed() {
			t.Logf("服务端日志:\n%s", buf)
		}
	})
	return buf
}

// lockedBuffer 并发安全的缓冲 (服务端的 goroutine 在写, 测试在读)。
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
