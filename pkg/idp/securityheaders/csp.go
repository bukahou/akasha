// Package securityheaders 页面的安全响应头。
//
// 目前只有 Content-Security-Policy: 全站共用一份策略, 同意页在它的基础上放行这一次的回调来源。
// 外壳的全局中间件给每条响应发同一份策略, 同意页覆盖成放行后的那一份 —— 两边调的是同一个函数,
// 策略只有一个出处。
package securityheaders

import "strings"

const (
	// cspPolicy 默认拒绝一切外部资源。
	//
	//	default-src 'none'    基线全拒, 下面逐项开口子
	//	style-src 'unsafe-inline'  登录页样式内联在模板里 (无构建链, 不引外部 CSS)。
	//	                      开这个口子的风险前提是"能注入 HTML", 而模板走
	//	                      html/template 自动转义, 该前提不成立
	//	img-src https: data:  留给上游头像等图片
	//	form-action 'self'    表单只能提交回本站 —— 挡住"注入一个指向外部的 form"
	//	frame-ancestors 'none' 任何站点都不能 iframe 本页 (点击劫持防线)
	//	base-uri 'none'       禁 <base> 改写相对 URL 的注入手法
	cspPolicyHead = "default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; form-action 'self'"
	cspPolicyTail = "; frame-ancestors 'none'; base-uri 'none'"
)

// ContentSecurityPolicy 全站的 CSP; formTargets 是表单提交后还要放行的外部来源
// (scheme://host[:port])。
//
// 为什么要放行: 浏览器对表单提交之后的重定向同样执行 form-action —— 同意页的表单
// 提交到本站, 本站再 302 回应用的回调地址, 那个地址不在 'self' 里就会被拦下。
// 只有同意页这样做, 放行的只是这一次的回调来源。不像来源的值 (含空白、引号、分号
// 等会改变策略结构的字符) 一律丢弃 —— 丢了顶多那一跳被浏览器拦下, 不会放宽别的指令。
func ContentSecurityPolicy(formTargets ...string) string {
	policy := cspPolicyHead
	for _, origin := range formTargets {
		if isPlainOrigin(origin) {
			policy += " " + origin
		}
	}
	return policy + cspPolicyTail
}

// isPlainOrigin 形如 scheme://host[:port] 的来源, 只含 CSP 来源表达式里安全的字符。
func isPlainOrigin(s string) bool {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok || (scheme != "https" && scheme != "http") || rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		b := rest[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
			b == '.' || b == '-' || b == ':' || b == '[' || b == ']') {
			return false
		}
	}
	return true
}
