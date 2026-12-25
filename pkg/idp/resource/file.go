package resource

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// 加载资源文件时各条校验规则的错误。错误信息进启动日志, 人靠它定位;
// 程序 (与测试) 靠 errors.Is 区分是哪一条。
var (
	// ErrNoResources 资源文件里一条都没有 (不需要资源时不给资源文件即可)。导出给调用方: 它可以在自己的
	// 边界上换成指明自己那项配置的说法
	ErrNoResources         = errors.New("资源文件没有任何条目 —— 不需要资源时不配置资源文件即可")
	errNoResources         = ErrNoResources
	errDuplicateURI        = errors.New("resource 重复")
	errInvalidURI          = errors.New("resource 必须是不带 query、fragment、用户名部分的绝对地址, 非本机地址只收 https")
	errURITooLong          = fmt.Errorf("resource 最长 %d 字节", MaxURILength)
	errEmptyName           = errors.New("name 不能为空")
	errUnknownSector       = errors.New("sector 必须是 clients 文件里登记过的 client_id (这个应用登录客户端的 client_id)")
	errInvalidTTL          = fmt.Errorf("access_token_ttl 要在 %s 到 %s 之间", MinAccessTokenTTL, MaxAccessTokenTTL)
	errInvalidScopeName    = errors.New("scope 名字只能用 RFC 6749 §3.3 允许的字符 (可打印 ASCII, 不含空格、\" 与 \\)")
	errReservedScope       = errors.New("openid / email / profile / offline_access 是身份类范围, 不能登记成资源的范围")
	errDuplicateScope      = errors.New("scope 名字重复")
	errUnknownLanguage     = errors.New("scope 说明的语言不在支持之列")
	errEmptyDescription    = errors.New("scope 说明不能为空串 (不需要就整条不写)")
	errUnknownDefaultScope = errors.New("默认给的范围没有登记")
	errScopesTooLong       = fmt.Errorf("全部 scope 名字用空格连起来最长 %d 字节 (授权记录里 scope 列的宽度)", MaxScopeLength)
)

// MaxURILength 资源地址的长度上限 (库里 resource 列的宽度)。
const MaxURILength = 512

// MaxScopeLength 一次授权的范围 (空格分隔) 的长度上限, 字节: 授权记录 (授权码、refresh、
// 同意记录) 里 scope 列的宽度。不带 scope 的请求会拿到资源登记的全部范围, 所以全部连起来
// 也要放得下; 普通登录的 scope 原样落库, 授权请求的解析处按它拒绝超长的。
const MaxScopeLength = 255

// reservedScopes 身份类范围: 带 resource 的请求里它们被忽略, 登记成资源的范围只会让人误解。
var reservedScopes = map[string]bool{"openid": true, "email": true, "profile": true, "offline_access": true}

// LoadOptions 加载时要用到、却属于别处的判据。
type LoadOptions struct {
	// IsClient 这个 client_id 是否登记过 (sector 必须指向一个登录客户端)
	IsClient func(clientID string) bool
	// Languages scope 说明可以用的语言标签
	Languages []string
}

type resourcesFile struct {
	Resources []Resource `yaml:"resources"`
}

// NewRegistryFromFile 加载并校验资源文件, 构建只读登记。
//
// 任何一条不合法 → 返回错误 → 调用方 (main) 启动失败: 坏配置到不了线上。
func NewRegistryFromFile(path string, opts LoadOptions) (*Registry, error) {
	if opts.IsClient == nil {
		return nil, errors.New("加载资源文件缺少 client 判据 (LoadOptions.IsClient)")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取资源文件失败: %w", err)
	}
	var f resourcesFile
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	// 拒绝未知字段: 字段名笔误在宽松模式下会被静默丢弃 (例如把 sector 写错,
	// sub 就按空串算了), 一个拼写错误不该以「应用认不出人」的形式暴露
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("资源文件解析失败: %w", err)
	}
	if len(f.Resources) == 0 {
		return nil, errNoResources
	}
	seen := map[string]bool{}
	for i := range f.Resources {
		res := &f.Resources[i]
		if err := validateResource(res, opts); err != nil {
			return nil, fmt.Errorf("resources[%d] (%s): %w", i, res.URI, err)
		}
		if seen[res.URI] {
			return nil, fmt.Errorf("%w: %q", errDuplicateURI, res.URI)
		}
		seen[res.URI] = true
		if res.AccessTokenTTL == 0 {
			res.AccessTokenTTL = DefaultAccessTokenTTL
		}
	}
	return newRegistry(f.Resources), nil
}

// NewSingleRegistry 只登记一个资源 (应用给自己的接口签令牌时)。规则同资源文件, 只有两处不同: 不用 sector (令牌里没有 sub);
// 说明的语言不限, 写了就不能是空的。DefaultScopes 里的都要登记过。没写时长 = DefaultAccessTokenTTL。
func NewSingleRegistry(res Resource) (*Registry, *Resource, error) {
	if err := validateURI(res.URI); err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(res.Name) == "" {
		return nil, nil, errEmptyName
	}
	if err := validateDescribed(&res, nil); err != nil {
		return nil, nil, err
	}
	for _, name := range res.DefaultScopes {
		if _, ok := res.FindScope(name); !ok {
			return nil, nil, fmt.Errorf("%w: %q", errUnknownDefaultScope, name)
		}
	}
	if res.AccessTokenTTL == 0 {
		res.AccessTokenTTL = DefaultAccessTokenTTL
	}
	reg := newRegistry([]Resource{res})
	return reg, reg.byURI[res.URI], nil
}

func validateResource(res *Resource, opts LoadOptions) error {
	if err := validateURI(res.URI); err != nil {
		return err
	}
	if strings.TrimSpace(res.Name) == "" {
		return errEmptyName
	}
	if !opts.IsClient(res.Sector) {
		return fmt.Errorf("%w: %q", errUnknownSector, res.Sector)
	}
	return validateDescribed(res, opts.Languages)
}

// validateDescribed 时长与范围; languages 为 nil = 说明的语言不限。
func validateDescribed(res *Resource, languages []string) error {
	if res.AccessTokenTTL != 0 && (res.AccessTokenTTL < MinAccessTokenTTL || res.AccessTokenTTL > MaxAccessTokenTTL) {
		return errInvalidTTL
	}
	names := map[string]bool{}
	total := 0
	for _, s := range res.Scopes {
		total += len(s.Name) + 1
		if !isScopeToken(s.Name) {
			return fmt.Errorf("%w: %q", errInvalidScopeName, s.Name)
		}
		if reservedScopes[s.Name] {
			return fmt.Errorf("%w: %q", errReservedScope, s.Name)
		}
		if names[s.Name] {
			return fmt.Errorf("%w: %q", errDuplicateScope, s.Name)
		}
		names[s.Name] = true
		for lang, text := range s.Description {
			if languages != nil && !slices.Contains(languages, lang) {
				return fmt.Errorf("%w: scope %q 的 %q (支持 %s)", errUnknownLanguage, s.Name, lang, strings.Join(languages, " / "))
			}
			if strings.TrimSpace(text) == "" {
				return fmt.Errorf("%w: scope %q 的 %q", errEmptyDescription, s.Name, lang)
			}
		}
	}
	if total-1 > MaxScopeLength {
		return errScopesTooLong
	}
	return nil
}

// validateURI 资源地址 (RFC 8707 §2): 绝对地址, 不带 fragment; 这里另外不收 query
// 与用户名部分 (规范不建议带 query), 并且非本机地址只收 https —— 令牌按这个地址
// 发给资源服务器, 明文 http 上会被截获。本机地址留给开发时在本机起的资源。
func validateURI(raw string) error {
	if len(raw) > MaxURILength {
		return errURITooLong
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") ||
		strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return errInvalidURI
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLocalHost(u.Hostname()):
	default:
		return errInvalidURI
	}
	return nil
}

// isLocalHost 只有本机进程能监听的主机。
func isLocalHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// isScopeToken RFC 6749 §3.3: scope-token = 1*( %x21 / %x23-5B / %x5D-7E )。
func isScopeToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x21 || b > 0x7e || b == '"' || b == '\\' {
			return false
		}
	}
	return true
}
