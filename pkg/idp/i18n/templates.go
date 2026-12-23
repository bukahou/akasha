package i18n

import (
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"text/template/parse"
)

// Templates 一组页面模板, 按语言各解析一份。
//
// 模板里取文案的函数:
//
//	lang              当前语言的标签 (写进 <html lang>)
//	t   "键"          纯文本, 由模板转义
//	tf  "键" 参数…    纯文本 (文案里 %s 占位), 由模板转义
//	th  "键"          _html 文案, 原样输出
//	thf "键" 参数…    _html 文案 (文案里 %s 占位), 参数先按 HTML 转义
//
// 部署者信息 (见 Operator; 没配时是空串, 模板用 with 分两种说法):
//
//	operatorName          部署者的名称
//	operatorContactEmail  联系邮箱
//
// 部署者信息只经 t / tf 或直接输出, 由 html/template 转义; 不填进 _html 文案。
//
// 解析时检查模板里写死的每个键都在文案里, 缺了就返回错误 (调用方据此拒绝启动)。
type Templates struct {
	byTag map[string]*template.Template
	// logger 渲染失败的日志 (解析时那个 Bundle 的); nil = 写日志那一刻的 slog.Default()
	logger *slog.Logger
}

// templateFuncNames 取文案的函数名; 解析时据此找出模板里用到的键。
var templateFuncNames = map[string]bool{"t": true, "tf": true, "th": true, "thf": true}

var errMissingKey = errors.New("模板用到的文案键不存在")

// partialFiles 各页面共用的片段 (样式、品牌行), 解析任何一组页面时都带上。
//
//go:embed partials/*.html
var partialFiles embed.FS

// ParseTemplates 解析 fsys 里符合 patterns 的模板, 每种语言一份。
// 共用片段 (partials/) 先解析, 页面模板可以直接 {{template "…"}} 引用它们。
func (b *Bundle) ParseTemplates(fsys fs.FS, patterns ...string) (*Templates, error) {
	ts := &Templates{byTag: map[string]*template.Template{}, logger: b.logger}
	for _, l := range b.langs {
		tmpl, err := template.New("").Funcs(b.funcsFor(l)).ParseFS(partialFiles, "partials/*.html")
		if err != nil {
			return nil, err
		}
		if tmpl, err = tmpl.ParseFS(fsys, patterns...); err != nil {
			return nil, err
		}
		if err := checkKeys(tmpl, l); err != nil {
			return nil, err
		}
		ts.byTag[l.tag] = tmpl
	}
	return ts, nil
}

func (b *Bundle) funcsFor(l *Language) template.FuncMap {
	op := b.operator
	return template.FuncMap{
		"lang":                 l.Tag,
		"t":                    l.Text,
		"tf":                   l.Textf,
		"th":                   l.HTML,
		"thf":                  l.HTMLf,
		"operatorName":         func() string { return op.Name },
		"operatorContactEmail": func() string { return op.ContactEmail },
		// Cloudflare 的「邮箱混淆」会把页面里的邮箱换成占位文字, 再靠它插进来的脚本换回来 —— 那段脚本被页面的 CSP 挡住,
		// 访客看不到地址。它认这一对注释, 夹在中间的不改。模板里直接写的注释会被 html/template 去掉, 所以经函数原样输出;
		// 夹在中间的邮箱照旧转义
		"emailOff": func() template.HTML { return "<!--email_off-->" },
		"emailOn":  func() template.HTML { return "<!--/email_off-->" },
	}
}

// Render 用 lang 那一份模板渲染 name 页。
//
// 页面随 Accept-Language 变化, 带上 Vary 让中间层按语言分开缓存。
func (ts *Templates) Render(w http.ResponseWriter, status int, lang *Language, name string, data any) {
	tmpl := ts.byTag[lang.Tag()]
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Language", lang.Tag())
	h.Add("Vary", "Accept-Language")
	w.WriteHeader(status)
	if err := tmpl.ExecuteTemplate(w, name, data); err != nil {
		// 已经写过 header 了, 这里只能记录 —— 所以模板与文案的错误要在解析时抓住
		logger := ts.logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Error("页面渲染失败", "err", err, "template", name, "lang", lang.Tag())
	}
}

// checkKeys 模板里以字符串字面量写的每个键都必须在这种语言的文案里;
// th / thf 用的键必须以 _html 结尾。
func checkKeys(tmpl *template.Template, l *Language) error {
	var errs []error
	for _, t := range tmpl.Templates() {
		if t.Tree == nil {
			continue
		}
		walkNode(t.Tree.Root, func(fn, key string) {
			if _, ok := l.messages[key]; !ok {
				errs = append(errs, fmt.Errorf("%w: 模板 %s 的 %s %q (%s)", errMissingKey, t.Name(), fn, key, l.tag))
			}
			if (fn == "th" || fn == "thf") != strings.HasSuffix(key, htmlSuffix) {
				errs = append(errs, fmt.Errorf("模板 %s: %s 不能用键 %q (_html 结尾的键只能用 th / thf, 反之亦然)", t.Name(), fn, key))
			}
		})
	}
	return errors.Join(errs...)
}

// walkNode 遍历模板语法树, 对每个「取文案函数 + 字符串字面量键」调用 visit。
func walkNode(n parse.Node, visit func(fn, key string)) {
	switch n := n.(type) {
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, c := range n.Nodes {
			walkNode(c, visit)
		}
	case *parse.ActionNode:
		walkNode(n.Pipe, visit)
	case *parse.IfNode:
		walkBranch(&n.BranchNode, visit)
	case *parse.RangeNode:
		walkBranch(&n.BranchNode, visit)
	case *parse.WithNode:
		walkBranch(&n.BranchNode, visit)
	case *parse.TemplateNode:
		walkNode(n.Pipe, visit)
	case *parse.PipeNode:
		if n == nil {
			return
		}
		for _, cmd := range n.Cmds {
			walkNode(cmd, visit)
		}
	case *parse.CommandNode:
		if len(n.Args) >= 2 {
			if id, ok := n.Args[0].(*parse.IdentifierNode); ok && templateFuncNames[id.Ident] {
				if s, ok := n.Args[1].(*parse.StringNode); ok {
					visit(id.Ident, s.Text)
				}
			}
		}
		for _, a := range n.Args {
			walkNode(a, visit)
		}
	}
}

func walkBranch(b *parse.BranchNode, visit func(fn, key string)) {
	walkNode(b.Pipe, visit)
	walkNode(b.List, visit)
	walkNode(b.ElseList, visit)
}
