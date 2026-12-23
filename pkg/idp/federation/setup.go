package federation

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// 按说明装配上游: 构造全部上游与注册表、上游名不重复、按名字取一次发现文档, 以及端点前缀与对外根地址的形状。
// 用上游登录的入口 (身份内核的 Engine、第三方登录入口) 都调这一份, 规则只写在这里。

// ErrUnknownUpstream 没有这个名字的上游。
var ErrUnknownUpstream = errors.New("没有这个上游")

// UpstreamSetupError 按说明构造某个上游失败: Upstream 是它的名字, Err 是原因。
type UpstreamSetupError struct {
	Upstream string
	Err      error
}

func (e *UpstreamSetupError) Error() string { return "上游 " + e.Upstream + ": " + e.Err.Error() }
func (e *UpstreamSetupError) Unwrap() error { return e.Err }

// errDuplicateUpstream 两个上游同名: 注册表按名字查, 后一个会悄悄盖掉前一个。
var errDuplicateUpstream = errors.New("与前面的上游重名")

// BuildUpstreams 按说明与本服务的参数逐个构造上游 (顺序与 upstreams 相同), 连同按名字查找的注册表。不访问网络。
// 某个上游构造失败 (名字、issuer、范围、凭证、回调地址不合法, 与前面的重名, 或身份键与 issuer 不同的另一个相同) 时
// 返回 *UpstreamSetupError。
func BuildUpstreams(upstreams []OIDCUpstream, host HostSettings) ([]Provider, *Registry, error) {
	if dups := DuplicateUpstreamNames(upstreams); len(dups) > 0 {
		return nil, nil, &UpstreamSetupError{Upstream: dups[0], Err: errDuplicateUpstream}
	}
	providers := make([]Provider, 0, len(upstreams))
	byKey := make(map[string]OIDCUpstream, len(upstreams))
	for _, u := range upstreams {
		if other, ok := byKey[u.identityKey()]; ok && other.IssuerURL != u.IssuerURL {
			return nil, nil, &UpstreamSetupError{Upstream: u.Name, Err: fmt.Errorf("%w (身份键 %q, 另一个上游是 %s)", ErrSharedIdentityKey, u.identityKey(), other.Name)}
		}
		byKey[u.identityKey()] = u
		p, err := u.Build(host)
		if err != nil {
			return nil, nil, &UpstreamSetupError{Upstream: u.Name, Err: err}
		}
		providers = append(providers, p)
	}
	return providers, NewRegistry(providers...), nil
}

// DuplicateUpstreamNames upstreams 里重复出现的名字: 每多出现一次记一次, 按出现的顺序; 没有重复返回 nil。
func DuplicateUpstreamNames(upstreams []OIDCUpstream) []string {
	var dups []string
	seen := make(map[string]bool, len(upstreams))
	for _, u := range upstreams {
		if seen[u.Name] {
			dups = append(dups, u.Name)
		}
		seen[u.Name] = true
	}
	return dups
}

// DiscoverUpstream 取一次 providers 里名为 name 的上游的发现文档 (ctx 约束这一次请求; 已经取到过、或这个上游不用发现文档时
// 什么都不做)。没有这个名字 → ErrUnknownUpstream。
func DiscoverUpstream(ctx context.Context, providers []Provider, name string) error {
	for _, p := range providers {
		if p.Name() != name {
			continue
		}
		if d, ok := p.(interface{ Discover(context.Context) error }); ok {
			return d.Discover(ctx)
		}
		return nil
	}
	return fmt.Errorf("%w: %q", ErrUnknownUpstream, name)
}

// mountShape 端点前缀的形状: 以 / 开头, 段与段之间一个 /, 只含 URL 路径里不用编码的字符。
var mountShape = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)

// ValidMount 端点前缀 (Deps.Mount、HostSettings.Mount) 合不合规: 空串 (= 根), 或以 / 开头、不以 / 结尾、只含字母、
// 数字与 -._~/ 的路径, 且不在 /.well-known 下 (那里留给按约定地址取的文档, RFC 8615)。
func ValidMount(mount string) bool {
	return mount == "" || (mountShape.MatchString(mount) && !strings.HasPrefix(mount, "/.well-known"))
}

// 对外根地址 (给上游登记的回调地址的根) 的形状不对。
var (
	// ErrOriginScheme 不以小写的 https:// 或 http:// 开头: 回调地址要与在上游登记的逐字一致, 大小写不同就是另一个地址
	ErrOriginScheme = errors.New("对外根地址必须以小写的 https:// 开头 (本机测试可用 http://)")
	// ErrOriginShape 不是不带路径、查询串与片段的绝对地址 (路径前缀用 Mount)
	ErrOriginShape = errors.New("对外根地址必须是不带路径、查询串与片段的绝对地址 (路径前缀用 Mount)")
)

// CheckOrigin 对外根地址合不合规: 以小写的 https:// (或本机测试用的 http://) 开头, 有主机, 不带路径 (末尾一个 / 可以)、
// 查询串与片段。不合规返回 ErrOriginScheme 或 ErrOriginShape; 空串由调用方先判。
func CheckOrigin(origin string) error {
	if !strings.HasPrefix(origin, "https://") && !strings.HasPrefix(origin, "http://") {
		return ErrOriginScheme
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return ErrOriginShape
	}
	return nil
}

// OriginIsHTTPS 对外根地址是否 https: 往返 cookie 的 Secure 由它决定。只认小写的 https:// (CheckOrigin 拒绝别的写法,
// 所以两者一致)。看根地址而不看请求本身: 在终止 TLS 的反向代理后面, 到达进程的请求永远是明文 HTTP。
func OriginIsHTTPS(origin string) bool { return strings.HasPrefix(origin, "https://") }
