package messages

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io/fs"
	"strings"
	texttemplate "text/template"
	"time"

	"github.com/bukahou/akasha/pkg/idp/i18n"
)

// 库自带的三语模板: templates/<语言标签>.txt, 语言表与页面同一张 (i18n)。
//
//go:embed templates/*.txt
var defaultTemplates embed.FS

// defaultLocale 没有指定语言、也协商不出时用的语言。
const defaultLocale = "en"

// CatalogOptions 模板的参数。
type CatalogOptions struct {
	// Operator 部署者的名称与联系邮箱 (信的署名、「不是你做的怎么办」那一句)。零值 = 用不指名的说法
	Operator i18n.Operator
	// Support 「不是你做的怎么办」那一句里由应用给的去处 (链接或一句说明); 空 = 用 Operator.ContactEmail,
	// 再空 = 「联系这个服务的管理员」
	Support string
	// DefaultLocale 请求没有给语言、或给的语言协商不出时用的语言; 空 = en。必须是支持的语言之一
	DefaultLocale string
}

// TemplateData 模板拿到的数据 (整份替换模板的应用照这个写)。
type TemplateData struct {
	// To 收件地址
	To string
	// Code 码 (发码的信)
	Code string
	// Link、LinkValidFor 设新口令的链接与它的有效期 (只有找回的信可能有; 空 = 没有链接, 只放码)
	Link         string
	LinkValidFor time.Duration
	// Identifier 设口令时要报的登录名 (只有设定码的信有)
	Identifier string
	// NewAddress 改邮箱时的新地址
	NewAddress string
	// ValidFor 码的有效期 (发码的信); 模板里用 minutes / hours 换成整数
	ValidFor time.Duration
	Operator i18n.Operator
	Support  string
}

// Catalog 信件模板: 每种语言一份。纯文本模板 (text/template) 必有, HTML 模板 (html/template) 可选。
//
// 一份模板文件里为每个用途与通知种类定义两段: "code.<用途>.subject" 与 "code.<用途>.text",
// "notice.<种类>.subject" 与 "notice.<种类>.text"; HTML 文件里定义 "code.<用途>.html"、"notice.<种类>.html"
// (只定义想要的那些)。构造时核对每种语言都有 AllPurposes 与 AllNotices 的全部纯文本两段, 缺了就报错。
//
// 模板里的函数: minutes、hours 把 time.Duration 换成整数 (向下取整)。
type Catalog struct {
	bundle *i18n.Bundle
	text   map[string]*texttemplate.Template
	html   map[string]*htmltemplate.Template
	opts   CatalogOptions
}

var (
	// ErrTemplate 模板缺段、语法错, 或渲染失败。
	ErrTemplate = errors.New("信件模板不合法")
	// ErrUnknownMessage 用途或通知种类不在封闭枚举里。
	ErrUnknownMessage = errors.New("不认识的信件种类")
)

// DefaultCatalog 库自带的三语模板 (zh-CN / ja / en)。
func DefaultCatalog(opts CatalogOptions) (*Catalog, error) {
	sub, err := fs.Sub(defaultTemplates, "templates")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTemplate, err)
	}
	return NewCatalog(sub, opts)
}

// NewCatalog 整份替换模板: fsys 里每种支持的语言一个 <语言标签>.txt (必有) 与 <语言标签>.html (可选),
// 写法同 DefaultCatalog 的模板文件。
func NewCatalog(fsys fs.FS, opts CatalogOptions) (*Catalog, error) {
	if opts.DefaultLocale == "" {
		opts.DefaultLocale = defaultLocale
	}
	bundle, err := i18n.NewBundle(opts.DefaultLocale)
	if err != nil {
		return nil, fmt.Errorf("%w: 默认语言: %w", ErrTemplate, err)
	}
	c := &Catalog{bundle: bundle, text: map[string]*texttemplate.Template{}, html: map[string]*htmltemplate.Template{}, opts: opts}
	for _, tag := range bundle.Supported() {
		raw, err := fs.ReadFile(fsys, tag+".txt")
		if err != nil {
			return nil, fmt.Errorf("%w: %s 的纯文本模板: %w", ErrTemplate, tag, err)
		}
		t, err := texttemplate.New(tag).Funcs(templateFuncs).Option("missingkey=error").Parse(string(raw))
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrTemplate, tag, err)
		}
		if missing := missingSections(t); len(missing) > 0 {
			return nil, fmt.Errorf("%w: %s 缺少 %s", ErrTemplate, tag, strings.Join(missing, ", "))
		}
		c.text[tag] = t
		rawHTML, err := fs.ReadFile(fsys, tag+".html")
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, fmt.Errorf("%w: %s 的 HTML 模板: %w", ErrTemplate, tag, err)
		}
		h, err := htmltemplate.New(tag).Funcs(htmltemplate.FuncMap(templateFuncs)).Option("missingkey=error").Parse(string(rawHTML))
		if err != nil {
			return nil, fmt.Errorf("%w: %s 的 HTML 模板: %w", ErrTemplate, tag, err)
		}
		c.html[tag] = h
	}
	return c, nil
}

var templateFuncs = texttemplate.FuncMap{
	"minutes": func(d time.Duration) int { return int(d / time.Minute) },
	"hours":   func(d time.Duration) int { return int(d / time.Hour) },
}

// sectionPrefix 一种信的模板段名的前缀: code.<用途> 或 notice.<种类>。
func sectionPrefix(m Message) (string, error) {
	if m.Notice != "" {
		for _, n := range AllNotices() {
			if n == m.Notice {
				return "notice." + string(n), nil
			}
		}
		return "", fmt.Errorf("%w: 通知 %q", ErrUnknownMessage, m.Notice)
	}
	for _, p := range AllPurposes() {
		if p == m.Purpose {
			return "code." + string(p), nil
		}
	}
	return "", fmt.Errorf("%w: 用途 %q", ErrUnknownMessage, m.Purpose)
}

func missingSections(t *texttemplate.Template) []string {
	var prefixes []string
	for _, p := range AllPurposes() {
		prefixes = append(prefixes, "code."+string(p))
	}
	for _, n := range AllNotices() {
		prefixes = append(prefixes, "notice."+string(n))
	}
	var missing []string
	for _, p := range prefixes {
		for _, part := range []string{".subject", ".text"} {
			if t.Lookup(p+part) == nil {
				missing = append(missing, p+part)
			}
		}
	}
	return missing
}

// Locales 支持的语言标签。
func (c *Catalog) Locales() []string { return c.bundle.Supported() }

// Locale 为请求给的语言 (zh-CN、zh、ja-JP、en……, 可空) 协商出一种支持的语言; 都不沾边时是默认语言。
func (c *Catalog) Locale(requested string) string {
	return c.bundle.Negotiate(requested, "").Tag()
}

// Render 按 m.Locale (先协商) 渲染, 填好 Locale、Subject、Text 与 HTML (没有 HTML 模板时为空) 的副本。
func (c *Catalog) Render(m Message) (Message, error) {
	prefix, err := sectionPrefix(m)
	if err != nil {
		return m, err
	}
	m.Locale = c.Locale(m.Locale)
	data := TemplateData{To: m.To, Code: m.Code, Link: m.Link, LinkValidFor: m.LinkValidFor, Identifier: m.Identifier, NewAddress: m.NewAddress, ValidFor: m.ValidFor, Operator: c.opts.Operator, Support: c.opts.Support}
	t := c.text[m.Locale]
	subject, err := execText(t, prefix+".subject", data)
	if err != nil {
		return m, err
	}
	body, err := execText(t, prefix+".text", data)
	if err != nil {
		return m, err
	}
	m.Subject = strings.Join(strings.Fields(subject), " ")
	m.Text = strings.TrimSpace(body) + "\n"
	m.HTML = ""
	if h := c.html[m.Locale]; h != nil && h.Lookup(prefix+".html") != nil {
		var buf bytes.Buffer
		if err := h.ExecuteTemplate(&buf, prefix+".html", data); err != nil {
			return m, fmt.Errorf("%w: %s %s.html: %w", ErrTemplate, m.Locale, prefix, err)
		}
		m.HTML = buf.String()
	}
	return m, nil
}

func execText(t *texttemplate.Template, name string, data TemplateData) (string, error) {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		return "", fmt.Errorf("%w: %s %s: %w", ErrTemplate, t.Name(), name, err)
	}
	return buf.String(), nil
}
