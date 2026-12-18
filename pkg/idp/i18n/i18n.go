// Package i18n 界面文案的多语言: 编进程序的几份文案, 与按请求挑语言。
//
// # 文案在哪
//
// messages/<语言标签>.yaml, 每份是一张「键 → 文案」的平表, 编进程序。模板与代码只写键,
// 不写文案。各份的键必须完全相同 (测试比对), 缺一个键在启动时就报错。
//
// 键以 _html 结尾的文案会原样当 HTML 输出 (可以带 <code>、<a> 等标记), 只在模板里经
// th / tf 使用。文案编进程序、不来自任何输入, 所以可以信任; 插进 tf 的参数仍会转义。
//
// # 挑哪种语言
//
// 依次认: OIDC 的 ui_locales 参数 (应用发起登录时带来的界面语言, 空格分隔、按偏好排序),
// 浏览器的 Accept-Language, 都认不出时用部署者配置的语言。匹配用 x/text 的
// language.Matcher —— 地区与书写系统的远近由它判断 (例如 zh-TW 匹配到简体中文,
// 置信度低但不是「不匹配」)。
package i18n

import (
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"strings"

	"go.yaml.in/yaml/v3"
	"golang.org/x/text/language"
)

//go:embed messages/*.yaml
var messageFiles embed.FS

// supportedTags 支持的语言 (BCP 47), 文件名与它一致。顺序即对外声明的顺序。
var supportedTags = []string{"zh-CN", "ja", "en"}

// htmlSuffix 文案按 HTML 原样输出的键的后缀。
const htmlSuffix = "_html"

var (
	errUnsupportedFallback = errors.New("默认界面语言不在支持的语言里")
	errNotHTMLKey          = errors.New("只有 _html 结尾的键能按 HTML 输出")
)

// Language 一种语言的全部文案。
type Language struct {
	tag      string
	messages map[string]string
	// logger 记文案缺键; nil = 写日志那一刻的 slog.Default()
	logger *slog.Logger
}

// log nil 时取写日志那一刻的 slog.Default()。
func (l *Language) log() *slog.Logger {
	if l.logger == nil {
		return slog.Default()
	}
	return l.logger
}

// Tag 这种语言的 BCP 47 标签 (写进页面的 lang 属性与 Content-Language)。
func (l *Language) Tag() string { return l.tag }

// Text 取一条纯文本文案; 输出到页面时由模板转义。
//
// 键不存在是代码写错了: 记日志并把键原样返回, 页面上看得出缺了什么, 不至于空白。
func (l *Language) Text(key string) string {
	msg, ok := l.messages[key]
	if !ok {
		l.log().Error("界面文案缺少键", "key", key, "lang", l.tag)
		return key
	}
	return msg
}

// Has 这种语言有没有这个键。键由代码动态给出 (不写死在模板里、解析时查不到) 的页面,
// 构造时用它逐个核对, 缺了就拒绝启动。
func (l *Language) Has(key string) bool {
	_, ok := l.messages[key]
	return ok
}

// Textf 取一条带 %s 占位的纯文本文案并填入参数; 输出到页面时由模板转义。
func (l *Language) Textf(key string, args ...string) string {
	return fmt.Sprintf(l.Text(key), toAny(args)...)
}

// HTML 取一条 _html 文案, 原样当 HTML 输出。
func (l *Language) HTML(key string) (template.HTML, error) {
	if !strings.HasSuffix(key, htmlSuffix) {
		return "", fmt.Errorf("%w: %s", errNotHTMLKey, key)
	}
	return template.HTML(l.Text(key)), nil
}

// HTMLf 取一条带 %s 占位的 _html 文案, 参数先按 HTML 转义再填入。
func (l *Language) HTMLf(key string, args ...string) (template.HTML, error) {
	if !strings.HasSuffix(key, htmlSuffix) {
		return "", fmt.Errorf("%w: %s", errNotHTMLKey, key)
	}
	escaped := make([]any, len(args))
	for i, a := range args {
		escaped[i] = template.HTMLEscapeString(a)
	}
	return template.HTML(fmt.Sprintf(l.Text(key), escaped...)), nil
}

func toAny(args []string) []any {
	out := make([]any, len(args))
	for i, a := range args {
		out[i] = a
	}
	return out
}

// Bundle 全部语言的文案与语言协商。
type Bundle struct {
	langs    []*Language // 与 supportedTags 同序
	matcher  language.Matcher
	fallback *Language
	operator Operator
	// logger 文案缺键、页面渲染失败的日志; nil = 写日志那一刻的 slog.Default()
	logger *slog.Logger
}

// Operator 部署者的信息, 页面上显示 (由部署者配置)。零值 = 没配: 页面用不指名的说法,
// 隐私页不显示联系邮箱。值只经模板输出, 由 html/template 按所在位置转义。
type Operator struct {
	// Name 部署者的名称
	Name string
	// ContactEmail 隐私页上的联系邮箱
	ContactEmail string
}

// WithOperator 带上部署者信息的同一套文案 (原来的 Bundle 不变)。要在解析模板之前调用:
// 模板里 operatorName / operatorContactEmail 取的是解析时那个 Bundle 的值。
func (b *Bundle) WithOperator(op Operator) *Bundle {
	c := *b
	c.operator = op
	return &c
}

// WithLogger 日志写进 l 的同一套文案 (原来的 Bundle 不变)。要在解析模板之前调用:
// 模板渲染失败的日志写进解析时那个 Bundle 的 logger。
func (b *Bundle) WithLogger(l *slog.Logger) *Bundle {
	c := *b
	c.logger = l
	c.langs = make([]*Language, len(b.langs))
	for i, lang := range b.langs {
		copied := *lang
		copied.logger = l
		c.langs[i] = &copied
		if lang == b.fallback {
			c.fallback = &copied
		}
	}
	return &c
}

// NewBundle 读入编进程序的文案。fallbackTag 是都认不出时用的语言, 必须是支持的语言之一。
func NewBundle(fallbackTag string) (*Bundle, error) {
	b := &Bundle{}
	tags := make([]language.Tag, 0, len(supportedTags))
	for _, tag := range supportedTags {
		msgs, err := loadMessages(messageFiles, tag)
		if err != nil {
			return nil, err
		}
		b.langs = append(b.langs, &Language{tag: tag, messages: msgs})
		tags = append(tags, language.MustParse(tag))
	}
	if err := sameKeys(b.langs); err != nil {
		return nil, err
	}
	b.matcher = language.NewMatcher(tags)
	for _, l := range b.langs {
		if l.tag == fallbackTag {
			b.fallback = l
		}
	}
	if b.fallback == nil {
		return nil, fmt.Errorf("%w: %q (支持 %s)", errUnsupportedFallback, fallbackTag, strings.Join(supportedTags, " / "))
	}
	return b, nil
}

// Supported 支持的语言标签 (发现文档的 ui_locales_supported)。
func (b *Bundle) Supported() []string {
	return append([]string(nil), supportedTags...)
}

// Languages 全部语言 (测试与逐语言检查用)。
func (b *Bundle) Languages() []*Language {
	return append([]*Language(nil), b.langs...)
}

// Negotiate 为一个请求挑语言: 先 ui_locales, 再 Accept-Language, 最后默认语言。
func (b *Bundle) Negotiate(uiLocales, acceptLanguage string) *Language {
	var fromUI []language.Tag
	for _, s := range strings.Fields(uiLocales) {
		if t, err := language.Parse(s); err == nil {
			fromUI = append(fromUI, t)
		}
	}
	if l := b.match(fromUI); l != nil {
		return l
	}
	if accepted, _, err := language.ParseAcceptLanguage(acceptLanguage); err == nil {
		if l := b.match(accepted); l != nil {
			return l
		}
	}
	return b.fallback
}

// match 按偏好顺序挑支持的语言; 一个都不沾边 (置信度 No) 时返回 nil。
func (b *Bundle) match(wanted []language.Tag) *Language {
	if len(wanted) == 0 {
		return nil
	}
	_, idx, conf := b.matcher.Match(wanted...)
	if conf == language.No {
		return nil
	}
	return b.langs[idx]
}

func loadMessages(fsys fs.FS, tag string) (map[string]string, error) {
	raw, err := fs.ReadFile(fsys, "messages/"+tag+".yaml")
	if err != nil {
		return nil, fmt.Errorf("读取 %s 的界面文案失败: %w", tag, err)
	}
	msgs := map[string]string{}
	if err := yaml.Unmarshal(raw, &msgs); err != nil {
		return nil, fmt.Errorf("解析 %s 的界面文案失败: %w", tag, err)
	}
	return msgs, nil
}

// sameKeys 各语言的键必须完全相同: 少一个键, 那种语言的页面上就会露出键名。
func sameKeys(langs []*Language) error {
	ref := langs[0]
	var errs []error
	for _, l := range langs[1:] {
		for k := range ref.messages {
			if _, ok := l.messages[k]; !ok {
				errs = append(errs, fmt.Errorf("%s 缺少键 %s (%s 有)", l.tag, k, ref.tag))
			}
		}
		for k := range l.messages {
			if _, ok := ref.messages[k]; !ok {
				errs = append(errs, fmt.Errorf("%s 缺少键 %s (%s 有)", ref.tag, k, l.tag))
			}
		}
	}
	return errors.Join(errs...)
}
