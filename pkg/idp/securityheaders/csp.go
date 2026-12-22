// Package securityheaders 页面的安全响应头。
//
// 目前只有 Content-Security-Policy: 全站共用一份策略, 同意页的那一份只比它少一条 form-action。
// 外壳的全局中间件给每条响应发全站的那一份, 同意页覆盖成自己的 —— 两份从同一组常量拼出来,
// 策略只有一个出处。
package securityheaders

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
	cspPolicyHead       = "default-src 'none'; style-src 'unsafe-inline'; img-src https: data:"
	cspPolicyFormAction = "; form-action 'self'"
	cspPolicyTail       = "; frame-ancestors 'none'; base-uri 'none'"
)

// ContentSecurityPolicy 全站的 CSP。
func ContentSecurityPolicy() string { return cspPolicyHead + cspPolicyFormAction + cspPolicyTail }

// ConsentContentSecurityPolicy 同意页的 CSP: 不带 form-action, 其余与全站相同。
//
// 浏览器对表单提交之后的【每一次】跳转都执行 form-action: 同意页的表单提交到本站, 本站 302 去客户端的回调地址,
// 回调往往再跳去别的来源或自定义协议 (把结果交回桌面程序)。后面那几跳去哪, 本站不知道, 列不进名单, 漏一个
// 浏览器就拦下, 用户点了「允许」却停在原页。default-src 不管表单, 所以不写就是不限制。
//
// 不写它丢掉的是一道纵深防线, 主防线不靠它: 页面由 html/template 转义, 提交要带回加密凭证里的防跨站令牌。
func ConsentContentSecurityPolicy() string { return cspPolicyHead + cspPolicyTail }
