package i18n

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func mustBundle(t *testing.T, fallback string) *Bundle {
	t.Helper()
	b, err := NewBundle(fallback)
	if err != nil {
		t.Fatalf("加载文案失败: %v", err)
	}
	return b
}

// TestNewBundle_默认语言必须是支持的语言 写错的默认语言在启动时就拒绝。
func TestNewBundle_默认语言必须是支持的语言(t *testing.T) {
	for _, bad := range []string{"", "fr", "zh", "EN", "en-US"} {
		if _, err := NewBundle(bad); !errors.Is(err, errUnsupportedFallback) {
			t.Errorf("默认语言 %q: err = %v, 期望 errUnsupportedFallback", bad, err)
		}
	}
	for _, ok := range []string{"zh-CN", "ja", "en"} {
		if _, err := NewBundle(ok); err != nil {
			t.Errorf("默认语言 %q 被拒: %v", ok, err)
		}
	}
}

// TestMessages_各语言的键相同且有值 缺键会在页面上露出键名; 空值会让页面少一段话。
// 只有「中文页独有的英文摘要」那几个键允许在另两种语言里为空。
func TestMessages_各语言的键相同且有值(t *testing.T) {
	b := mustBundle(t, "en")
	if err := sameKeys(b.langs); err != nil {
		t.Fatal(err)
	}
	mayBeEmpty := func(key string) bool { return strings.HasPrefix(key, "privacy.summary_") }
	for _, l := range b.langs {
		for k, v := range l.messages {
			if strings.TrimSpace(v) == "" && !(mayBeEmpty(k) && l.tag != "zh-CN") {
				t.Errorf("%s 的 %s 是空的", l.tag, k)
			}
		}
	}
	// 对照: 少一个键时能被发现
	broken := []*Language{
		{tag: "a", messages: map[string]string{"x": "1", "y": "2"}},
		{tag: "b", messages: map[string]string{"x": "1"}},
	}
	if err := sameKeys(broken); err == nil {
		t.Error("少了一个键却没报错")
	}
}

// TestMessages_占位个数一致 带 %s 的文案, 各语言的占位个数必须相同 (否则填参后多出 %!(EXTRA…))。
func TestMessages_占位个数一致(t *testing.T) {
	b := mustBundle(t, "en")
	ref := b.langs[0]
	for k, v := range ref.messages {
		want := strings.Count(v, "%s")
		for _, l := range b.langs[1:] {
			if got := strings.Count(l.messages[k], "%s"); got != want {
				t.Errorf("%s: %s 有 %d 个 %%s, %s 有 %d 个", k, ref.tag, want, l.tag, got)
			}
		}
		if strings.Count(v, "%") != want && !strings.Contains(v, "%%") {
			t.Errorf("%s: 文案里有 %%s 以外的 %% —— 填参时会被当成格式符", k)
		}
	}
}

// TestNegotiate 依次认 ui_locales、Accept-Language、默认语言。
func TestNegotiate(t *testing.T) {
	b := mustBundle(t, "en")
	cases := []struct {
		ui, accept, want, why string
	}{
		{"ja", "zh-CN", "ja", "ui_locales 优先于浏览器语言"},
		{"fr ja", "zh-CN", "ja", "ui_locales 是按偏好排序的列表, 第一个认不出就看下一个"},
		{"fr", "zh-CN,zh;q=0.9", "zh-CN", "ui_locales 一个都认不出时看浏览器语言"},
		{"", "ja-JP,ja;q=0.9,en;q=0.8", "ja", "浏览器语言带地区"},
		{"", "zh-TW", "zh-CN", "繁体中文落到简体 (置信度低但不是不匹配)"},
		{"", "en-GB", "en", "英式英语"},
		{"", "fr-CH, de;q=0.8", "en", "都认不出用默认语言"},
		{"", "", "en", "什么都没带用默认语言"},
		{"%%%", "!!!", "en", "格式不合法的输入当没带"},
		{"ZH-cn", "", "zh-CN", "标签不分大小写"},
	}
	for _, c := range cases {
		if got := b.Negotiate(c.ui, c.accept).Tag(); got != c.want {
			t.Errorf("%s: ui_locales=%q Accept-Language=%q → %s, 期望 %s", c.why, c.ui, c.accept, got, c.want)
		}
	}
	// 默认语言由部署者定
	if got := mustBundle(t, "ja").Negotiate("", "fr").Tag(); got != "ja" {
		t.Errorf("默认语言 ja 时认不出的请求 → %s", got)
	}
}

// TestLanguage_HTML 只有 _html 键能按 HTML 输出; tf 的参数要转义。
func TestLanguage_HTML(t *testing.T) {
	l := &Language{tag: "x", messages: map[string]string{
		"plain":      "a < b",
		"dest_html":  "go to <strong>%s</strong>",
		"bold_html":  "<b>hi</b>",
		"greet":      "hello %s",
		"missing_ok": "",
	}}
	if _, err := l.HTML("plain"); !errors.Is(err, errNotHTMLKey) {
		t.Errorf("非 _html 键按 HTML 输出: err = %v", err)
	}
	if got, err := l.HTML("bold_html"); err != nil || got != "<b>hi</b>" {
		t.Errorf("HTML(bold_html) = %q, %v", got, err)
	}
	got, err := l.HTMLf("dest_html", `<script>"x"&'y'</script>`)
	if err != nil || string(got) != "go to <strong>&lt;script&gt;&#34;x&#34;&amp;&#39;y&#39;&lt;/script&gt;</strong>" {
		t.Errorf("HTMLf 没有转义参数: %q, %v", got, err)
	}
	if got := l.Textf("greet", "<b>"); got != "hello <b>" {
		t.Errorf("Textf = %q (纯文本由模板转义, 这里原样)", got)
	}
	if got := l.Text("no.such.key"); got != "no.such.key" {
		t.Errorf("缺键时 Text = %q, 期望把键原样返回", got)
	}
}

// TestParseTemplates_检查用到的键 模板里写死的键必须存在; _html 键只能用 th / thf。
func TestParseTemplates_检查用到的键(t *testing.T) {
	b := mustBundle(t, "en")
	good := fstest.MapFS{"p.html": {Data: []byte(
		`<html lang="{{lang}}"><p>{{t "common.privacy"}}</p>{{if .X}}{{thf "login.destination_html" .X}}{{end}}</html>`)}}
	ts, err := b.ParseTemplates(good, "*.html")
	if err != nil {
		t.Fatalf("合法模板被拒: %v", err)
	}
	for _, l := range b.Languages() {
		w := httptest.NewRecorder()
		ts.Render(w, 200, l, "p.html", map[string]string{"X": "<i>"})
		body := w.Body.String()
		if !strings.Contains(body, `lang="`+l.Tag()+`"`) || !strings.Contains(body, "&lt;i&gt;") {
			t.Errorf("%s 渲染结果不对: %s", l.Tag(), body)
		}
	}

	for name, src := range map[string]string{
		"缺键":            `{{t "no.such.key"}}`,
		"条件里缺键":         `{{if .X}}{{with .Y}}{{t "nested.missing"}}{{end}}{{end}}`,
		"_html 键用了 t":   `{{t "login.destination_html"}}`,
		"普通键用了 th":      `{{th "common.privacy"}}`,
		"管道里的缺键":        `{{.X | printf "%s" | print (t "pipe.missing")}}`,
		"range else 缺键": `{{range .X}}{{else}}{{t "else.missing"}}{{end}}`,
	} {
		bad := fstest.MapFS{"p.html": {Data: []byte(src)}}
		if _, err := b.ParseTemplates(bad, "*.html"); err == nil {
			t.Errorf("%s: 模板被接受了", name)
		}
	}
}
