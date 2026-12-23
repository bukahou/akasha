package messages

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/bukahou/akasha/pkg/idp/i18n"
	"github.com/bukahou/akasha/pkg/idp/i18n/i18ntest"
)

var sampleOperator = i18n.Operator{Name: "Example", ContactEmail: "help@example.com"}

// sample 基准用的一封信: 码用一眼即假的值, 地址用 example.com。
func sample(m Message, locale string) Message {
	m.Locale, m.To, m.Channel = locale, "user@example.com", ChannelEmail
	switch {
	case m.Purpose == PurposeSetupPassword:
		m.Code, m.ValidFor = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", 24*time.Hour
		m.Identifier = "sample-user"
	case m.Notice == "":
		m.Code, m.ValidFor = "123456", 10*time.Minute
	}
	if m.Notice == NoticeEmailChanged {
		m.NewAddress = "new@example.com"
	}
	return m
}

func renderAll(t *testing.T, c *Catalog, locale string) string {
	t.Helper()
	var b strings.Builder
	write := func(label string, m Message) {
		r, err := c.Render(m)
		if err != nil {
			t.Fatalf("%s %s: %v", locale, label, err)
		}
		if r.Locale != locale || strings.ContainsAny(r.Subject, "\r\n") || r.Subject == "" || r.HTML != "" {
			t.Errorf("%s %s: 语言 %q、标题 %q、HTML %q", locale, label, r.Locale, r.Subject, r.HTML)
		}
		fmt.Fprintf(&b, "===== %s =====\nSubject: %s\n\n%s\n", label, r.Subject, r.Text)
	}
	for _, p := range AllPurposes() {
		write("code."+string(p), sample(Message{Purpose: p}, locale))
	}
	withLink := sample(Message{Purpose: PurposeRecoverPassword}, locale)
	withLink.Link, withLink.LinkValidFor = "https://app.example.com/recover?token=sample-token", 24*time.Hour
	write("code.recover_password (link)", withLink)
	for _, n := range AllNotices() {
		write("notice."+string(n), sample(Message{Notice: n}, locale))
	}
	// 「不是你做的怎么办」那一句的另外两种写法: 应用给了去处、部署者什么都没配
	withSupport, err := DefaultCatalog(CatalogOptions{Operator: sampleOperator, Support: "https://example.com/help"})
	if err != nil {
		t.Fatal(err)
	}
	unnamed, err := DefaultCatalog(CatalogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		label string
		cat   *Catalog
	}{{"support", withSupport}, {"unnamed", unnamed}} {
		r, err := v.cat.Render(sample(Message{Notice: NoticePasswordChanged}, locale))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "===== notice.password_changed (%s) =====\nSubject: %s\n\n%s\n", v.label, r.Subject, r.Text)
	}
	return b.String()
}

// 每种语言的全部信件 (AllPurposes、AllNotices 各一封) 与基准文件逐字节相同。
func TestDefaultCatalog_基准(t *testing.T) {
	c, err := DefaultCatalog(CatalogOptions{Operator: sampleOperator})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Locales(); strings.Join(got, ",") != "zh-CN,ja,en" {
		t.Fatalf("语言表应与页面相同, 得到 %v", got)
	}
	for _, locale := range c.Locales() {
		i18ntest.AssertGolden(t, "testdata/golden/messages."+locale+".txt", []byte(renderAll(t, c, locale)))
	}
}

func TestCatalog_语言协商(t *testing.T) {
	c, err := DefaultCatalog(CatalogOptions{DefaultLocale: "ja"})
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"zh": "zh-CN", "zh-CN": "zh-CN", "ja-JP": "ja", "en-GB": "en", "": "ja", "fr": "ja"} {
		if got := c.Locale(in); got != want {
			t.Errorf("%q → %q, 期望 %q", in, got, want)
		}
	}
	if _, err := DefaultCatalog(CatalogOptions{DefaultLocale: "fr"}); !errors.Is(err, ErrTemplate) {
		t.Fatalf("不支持的默认语言应报错, 得到 %v", err)
	}
	def, err := DefaultCatalog(CatalogOptions{})
	if err != nil || def.Locale("") != "en" {
		t.Fatalf("没给默认语言时是 en: %v", err)
	}
}

// 整份替换: 每种语言都要有全部段, 缺一段、缺一种语言、语法错都在构造时报出。
func TestNewCatalog_缺段与缺语言报错(t *testing.T) {
	full := map[string]string{}
	for _, tag := range []string{"zh-CN", "ja", "en"} {
		var b strings.Builder
		for _, p := range AllPurposes() {
			fmt.Fprintf(&b, `{{define "code.%s.subject"}}S{{end}}{{define "code.%s.text"}}{{.Code}}{{end}}`, p, p)
		}
		for _, n := range AllNotices() {
			fmt.Fprintf(&b, `{{define "notice.%s.subject"}}S{{end}}{{define "notice.%s.text"}}T{{end}}`, n, n)
		}
		full[tag+".txt"] = b.String()
	}
	build := func(files map[string]string) error {
		fsys := fstest.MapFS{}
		for k, v := range files {
			fsys[k] = &fstest.MapFile{Data: []byte(v)}
		}
		_, err := NewCatalog(fsys, CatalogOptions{})
		return err
	}
	if err := build(full); err != nil {
		t.Fatalf("配齐了应当能构造: %v", err)
	}
	cases := map[string]func(m map[string]string){
		"缺一段": func(m map[string]string) {
			m["ja.txt"] = strings.Replace(m["ja.txt"], `{{define "notice.account_deleted.text"}}T{{end}}`, "", 1)
		},
		"缺一种语言":    func(m map[string]string) { delete(m, "en.txt") },
		"语法错":      func(m map[string]string) { m["zh-CN.txt"] += "{{define" },
		"HTML 语法错": func(m map[string]string) { m["en.html"] = "{{define" },
	}
	for name, mutate := range cases {
		m := map[string]string{}
		for k, v := range full {
			m[k] = v
		}
		mutate(m)
		if err := build(m); !errors.Is(err, ErrTemplate) {
			t.Errorf("%s: 期望 ErrTemplate, 得到 %v", name, err)
		}
	}
}

// HTML 模板可选: 有就渲染 (按 HTML 转义), 没有的段 HTML 为空。
func TestCatalog_HTML可选且转义(t *testing.T) {
	sub := fstest.MapFS{}
	for _, tag := range []string{"zh-CN", "ja", "en"} {
		raw, err := defaultTemplates.ReadFile("templates/" + tag + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		sub[tag+".txt"] = &fstest.MapFile{Data: raw}
	}
	sub["en.html"] = &fstest.MapFile{Data: []byte(`{{define "code.register.html"}}<p>{{.Code}}</p>{{end}}`)}
	c, err := NewCatalog(sub, CatalogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Render(Message{Purpose: PurposeRegister, Code: "<b>1</b>", Locale: "en", ValidFor: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if r.HTML != "<p>&lt;b&gt;1&lt;/b&gt;</p>" {
		t.Errorf("HTML 应转义参数, 得到 %q", r.HTML)
	}
	if r2, _ := c.Render(Message{Purpose: PurposeRegister, Code: "1", Locale: "ja", ValidFor: time.Minute}); r2.HTML != "" {
		t.Errorf("没有 HTML 模板的语言 HTML 应为空, 得到 %q", r2.HTML)
	}
}

func TestCatalog_不认识的种类(t *testing.T) {
	c, err := DefaultCatalog(CatalogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []Message{{Purpose: "nope"}, {Notice: "nope"}, {}} {
		if _, err := c.Render(m); !errors.Is(err, ErrUnknownMessage) {
			t.Errorf("%+v: 期望 ErrUnknownMessage, 得到 %v", m, err)
		}
	}
}
