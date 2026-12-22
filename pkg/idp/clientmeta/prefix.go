// Package clientmeta 按网址认客户端 (OAuth Client ID Metadata Document)。
//
// client_id 是一个 https 网址, 那个网址上放着客户端自己的说明文档 (名字、允许的回调等)。
// 授权请求带着这样的 client_id 来时, 本服务去取那份文档, 据此认识这个客户端 ——
// 客户端不用预先登记。这是本服务唯一按外部给的地址主动向外发请求的地方, 所以:
//
//   - 只信部署者列出的网址前缀 (TrustedPrefixes); 一个都没列 = 功能关着
//   - 取文档时层层设防 (见 fetch.go、dial.go): 只连公网地址、不跟随跳转、限大小、限时、限次数
//   - 换令牌与撤销 (后信道) 不取文档, 只按前缀认 (见 Directory.Offline)
//
// 依据: draft-ietf-oauth-client-id-metadata-document; MCP 规范授权部分的客户端登记一节。
package clientmeta

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/bukahou/akasha/pkg/idp/client"
)

// TrustedPrefixes 部署者列出的可信网址前缀: 只有落在这些前缀下的 client_id 才会被按网址认。
// 零值 = 一个都不信, 功能关着。
type TrustedPrefixes struct {
	list []prefix
}

// prefix 一个可信前缀, 已按原文切开。
type prefix struct {
	raw  string
	host string // 含端口, 原样
	// segments 路径按 "/" 切开的段 (开头的 "/" 不产生空段)
	segments []string
	// directory 前缀以 "/" 结尾: 只认它【下面】的网址, 不认这个目录本身
	directory bool
}

var (
	errNotHTTPS        = errors.New("必须以 https:// 开头 (协议小写)")
	errHasQuery        = errors.New("不得带查询串")
	errHasFragment     = errors.New("不得带 fragment")
	errHasUserinfo     = errors.New("不得带用户名部分")
	errBadHost         = errors.New("主机只能由小写字母、数字、- . 组成, 可带端口 (IPv6 用 [ ])")
	errNoPath          = errors.New("必须带路径")
	errRootPath        = errors.New("路径不能只是 /")
	errBadPathChar     = errors.New("路径里有不允许的字符 (不收百分号编码、分号、反斜杠、空白与非 ASCII 字符)")
	errDotSegment      = errors.New("路径里不得有 . 或 .. 段")
	errEmptySegment    = errors.New("路径里不得有空段 (//)")
	errTooLong         = fmt.Errorf("不得超过 %d 字节", client.MaxClientIDLength)
	errParseDisagrees  = errors.New("与标准解析的结果不一致")
	errDuplicatePrefix = errors.New("前缀重复")
)

// ParseTrustedPrefixes 解析并校验部署者列出的前缀。任何一条不合格都返回错误 (拒绝启动)。
// 空列表返回零值 (功能关着)。
//
// 前缀的写法与 client_id 网址同一套规则 (见 parseHTTPSURL): https、不带查询串与 fragment、
// 不带用户名、主机小写、路径里不收百分号编码与 . / .. 段。前缀可以只是 "https://主机/"
// (整个主机都信)。
func ParseTrustedPrefixes(raw []string) (TrustedPrefixes, error) {
	var tp TrustedPrefixes
	seen := map[string]bool{}
	for _, r := range raw {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		u, err := parseHTTPSURL(r)
		if err != nil {
			return TrustedPrefixes{}, fmt.Errorf("可信前缀 %q: %w", r, err)
		}
		if seen[r] {
			return TrustedPrefixes{}, fmt.Errorf("可信前缀 %q: %w", r, errDuplicatePrefix)
		}
		seen[r] = true
		tp.list = append(tp.list, prefix{raw: r, host: u.host, segments: u.segments, directory: u.directory})
	}
	return tp, nil
}

// Enabled 列了至少一个前缀 (功能开着)。
func (tp TrustedPrefixes) Enabled() bool { return len(tp.list) > 0 }

// Strings 列出的前缀原文 (启动日志用)。
func (tp TrustedPrefixes) Strings() []string {
	out := make([]string, len(tp.list))
	for i, p := range tp.list {
		out[i] = p.raw
	}
	return out
}

// Covers clientID 是不是一个合格的 client_id 网址, 且落在某个可信前缀下。
//
// 比的是切开之后的各部分, 不比字符串开头: 主机 (含端口) 逐字相同, 路径按段比 ——
// 前缀 ".../oauth/" 不认 ".../oauth-evil/x", 也不认 "...oauth/../x" (含 . 段的网址本身就不合格)。
func (tp TrustedPrefixes) Covers(clientID string) bool {
	if len(tp.list) == 0 {
		return false
	}
	u, err := parseClientIDURL(clientID)
	if err != nil {
		return false
	}
	for _, p := range tp.list {
		if p.covers(u) {
			return true
		}
	}
	return false
}

func (p prefix) covers(u httpsURL) bool {
	if u.host != p.host {
		return false
	}
	if len(u.segments) < len(p.segments) {
		return false
	}
	// 以 "/" 结尾的前缀是一个目录: 只认它下面的, 不认目录本身
	if p.directory && len(u.segments) == len(p.segments) {
		return false
	}
	for i, seg := range p.segments {
		if u.segments[i] != seg {
			return false
		}
	}
	return true
}

// httpsURL 按原文切开的 https 网址。
type httpsURL struct {
	host      string
	segments  []string
	directory bool // 以 "/" 结尾
}

// parseClientIDURL client_id 网址: 在 parseHTTPSURL 之上, 路径不能只是 "/"
// (draft-ietf-oauth-client-id-metadata-document §3)。
func parseClientIDURL(raw string) (httpsURL, error) {
	u, err := parseHTTPSURL(raw)
	if err != nil {
		return httpsURL{}, err
	}
	if len(u.segments) == 0 {
		return httpsURL{}, errRootPath
	}
	return u, nil
}

// parseHTTPSURL 按原文切开一个 https 网址, 不做任何规整 (大小写、百分号编码、. 段都不改写),
// 不合规矩的一律拒绝。
//
// 为什么这么严: 这个网址决定本服务去哪里取东西、同意页上告诉用户「这是谁」。百分号编码的
// 斜杠与点、反斜杠、. / .. 段, 在不同的服务器上会被解释成不同的路径 —— 按段比对时看着在
// 可信目录下, 对方服务器却把它当成目录外的文件。正常的 client_id 用不到这些写法, 全部拒绝。
//
// 另用标准库解析一遍, 两边的主机必须一致: 防止本函数与发请求时用的解析器对同一个串理解不同。
func parseHTTPSURL(raw string) (httpsURL, error) {
	if len(raw) > client.MaxClientIDLength {
		return httpsURL{}, errTooLong
	}
	rest, ok := strings.CutPrefix(raw, "https://")
	if !ok {
		return httpsURL{}, errNotHTTPS
	}
	if strings.Contains(rest, "#") {
		return httpsURL{}, errHasFragment
	}
	if strings.Contains(rest, "?") {
		return httpsURL{}, errHasQuery
	}
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return httpsURL{}, errNoPath
	}
	host, path := rest[:slash], rest[slash:]
	if strings.Contains(host, "@") {
		return httpsURL{}, errHasUserinfo
	}
	if !validHost(host) {
		return httpsURL{}, errBadHost
	}
	for i := 0; i < len(path); i++ {
		if !pathChar(path[i]) {
			return httpsURL{}, errBadPathChar
		}
	}
	u := httpsURL{host: host}
	trimmed := strings.TrimPrefix(path, "/")
	if trimmed != "" {
		u.directory = strings.HasSuffix(trimmed, "/")
		for _, seg := range strings.Split(strings.TrimSuffix(trimmed, "/"), "/") {
			switch seg {
			case "":
				return httpsURL{}, errEmptySegment
			case ".", "..":
				return httpsURL{}, errDotSegment
			}
			u.segments = append(u.segments, seg)
		}
	} else {
		u.directory = true
	}
	std, err := url.Parse(raw)
	if err != nil || std.Scheme != "https" || std.Host != host || std.User != nil ||
		std.RawQuery != "" || std.Fragment != "" || std.Opaque != "" {
		return httpsURL{}, errParseDisagrees
	}
	return u, nil
}

// validHost 主机 (可带端口): 小写的域名或 IPv4 字面量, 或 [IPv6]; 端口是 1–5 位数字。
func validHost(host string) bool {
	name, port := host, ""
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return false
		}
		name, port = host[:end+1], host[end+1:]
		for i := 1; i < len(name)-1; i++ {
			c := name[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == ':' || c == '.') {
				return false
			}
		}
		if len(name) <= 2 {
			return false
		}
	} else if i := strings.LastIndexByte(host, ':'); i >= 0 {
		name, port = host[:i], host[i:]
	}
	if port != "" {
		digits := strings.TrimPrefix(port, ":")
		if digits == port || len(digits) == 0 || len(digits) > 5 {
			return false
		}
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				return false
			}
		}
	}
	if strings.HasPrefix(name, "[") {
		return true
	}
	if name == "" || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// pathChar 路径里允许的字符: RFC 3986 的 unreserved、sub-delims (";" 除外)、":"、"@" 与 "/"。
// 不收 "%" (百分号编码)、"\"、空白与非 ASCII; 也不收 ";": 有的服务器把它之后的当成这一段的参数去掉,
// "/oauth/..;/x" 在那里就是 "/x", 逃出了可信前缀。
func pathChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("-._~!$&'()*+,=:@/", c) >= 0
}

// displayHost client_id 网址的主机 (带端口时含端口)。同意页、登录页据它告诉用户「这是谁」。
func displayHost(clientID string) string {
	u, err := url.Parse(clientID)
	if err != nil {
		return ""
	}
	return u.Host
}
