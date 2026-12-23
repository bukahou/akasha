package client

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

// 加载 clients.yaml 时各条校验规则的错误。错误信息会进启动日志, 人靠它定位;
// 程序 (与测试) 靠 errors.Is 区分是哪一条。
var (
	errNoClients         = errors.New("clients 文件没有任何条目 —— 空注册表意味着没有应用能登录, 若是有意为之请显式确认文件内容")
	errDuplicateClientID = errors.New("client_id 重复 —— 后一条会静默覆盖前一条, 拒绝加载")
	errEmptyClientID     = errors.New("client_id 不能为空")
	errClientIDTooLong   = fmt.Errorf("client_id 不得超过 %d 字节 (库里的列宽)", MaxClientIDLength)
	errInvalidClientType = fmt.Errorf("client_type 必须是 %q 或 %q", TypeConfidential, TypePublic)
	errEmptyName         = errors.New("name 不能为空")
	errPublicWithSecret  = errors.New("public 客户端不得配置 secret_hash (它无法保管 secret, 配了说明类型写错了)")
	errMissingSecretHash = errors.New("confidential 客户端必须配置 secret_hash")
	errSecretHashFormat  = errors.New("secret_hash 不是认得的哈希 (bcrypt, 或 sha256: 加 64 位小写十六进制) —— 最常见的原因是把明文 secret 粘了进来; 明文须放各应用的 K8s Secret, 这里只放哈希")
	errNoRedirectURIs    = errors.New("redirect_uris 至少要有一条")
	// errRedirectURITooLong 放行的话, 用户登录完、签授权码时才写不进库
	errRedirectURITooLong = fmt.Errorf("redirect_uris 里的地址不得超过 %d 字节 (库里的列宽)", MaxRedirectURILength)
	errURINotAbsolute     = errors.New("必须是绝对 URL (含 scheme)")
	errURIHasFragment     = errors.New("不得携带 fragment (RFC 6749 §3.1.2)")
	// errInsecureURIScheme 回调或登出地址的协议不可接受。
	errInsecureURIScheme = errors.New("非本机地址必须是 https (本机地址 localhost / 127.0.0.1 / [::1] 可用 http)")
	// errURIMissingHost 回调或登出地址没有主机。
	errURIMissingHost = errors.New("必须带主机")
)

// clientsFile clients.yaml 的顶层结构。
type clientsFile struct {
	Clients []Client `yaml:"clients"`
}

// NewRegistryFromFile 加载并校验 clients.yaml, 构建只读注册表。
//
// 任何一条不合法 → 返回错误 → 调用方 (main) 启动失败。这是刻意的闸门:
// readiness 不过, 旧 pod 继续服务, 坏配置到不了线上。
func NewRegistryFromFile(path string) (*Registry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 clients 文件失败: %w", err)
	}

	var f clientsFile
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	// 拒绝未知字段: "redirect_uri" 这类字段名笔误在宽松模式下会被静默丢弃,
	// 结果是白名单为空 —— 一个拼写错误不该以"该应用无人能登录"的形式暴露。
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("clients 文件解析失败: %w", err)
	}

	if len(f.Clients) == 0 {
		return nil, errNoClients
	}
	seen := make(map[string]bool, len(f.Clients))
	for i := range f.Clients {
		c := &f.Clients[i]
		if err := validateClient(c); err != nil {
			return nil, fmt.Errorf("clients[%d] (%s): %w", i, c.ClientID, err)
		}
		if seen[c.ClientID] {
			return nil, fmt.Errorf("%w: %q", errDuplicateClientID, c.ClientID)
		}
		seen[c.ClientID] = true
	}
	return newRegistry(f.Clients), nil
}

// validateClient 单条注册记录的完整性校验。
func validateClient(c *Client) error {
	if c.ClientID == "" {
		return errEmptyClientID
	}
	if len(c.ClientID) > MaxClientIDLength {
		return errClientIDTooLong
	}
	if c.ClientType != TypeConfidential && c.ClientType != TypePublic {
		return fmt.Errorf("%w, 实际是 %q", errInvalidClientType, c.ClientType)
	}
	if c.Name == "" {
		// 登录页要显示"继续前往 <name>" —— 空名会让反钓鱼提示变成空白
		return errEmptyName
	}
	switch {
	case c.IsPublic() && c.SecretHash != "":
		return errPublicWithSecret
	case !c.IsPublic() && c.SecretHash == "":
		return errMissingSecretHash
	case !c.IsPublic() && !isSecretHash(c.SecretHash):
		return errSecretHashFormat
	}
	if len(c.RedirectURIs) == 0 {
		return errNoRedirectURIs
	}
	for _, u := range c.RedirectURIs {
		if len(u) > MaxRedirectURILength {
			return errRedirectURITooLong
		}
		if err := validateURI(u); err != nil {
			return fmt.Errorf("redirect_uris %q: %w", u, err)
		}
	}
	for _, u := range c.PostLogoutRedirectURIs {
		if err := validateURI(u); err != nil {
			return fmt.Errorf("post_logout_redirect_uris %q: %w", u, err)
		}
	}
	return nil
}

// CheckRedirectURI 回调地址本身合不合格 (与 clients.yaml 里的 redirect_uris 同一套规则,
// 见 validateURI)。按网址认的客户端, 说明文档里的回调地址也用它核对。
func CheckRedirectURI(raw string) error {
	return validateURI(raw)
}

// validateURI 白名单条目必须是不带 fragment 的绝对 URL, 且非本机地址只收 https。
//
// 绝对: 相对路径拼不出确定的落点。
// 无 fragment: RFC 6749 §3.1.2 明文禁止 redirect_uri 携带 fragment ——
// OP 回投时要在它后面追加自己的参数, fragment 会吞掉它们。
// https: http 回调让授权码在网络上明文传输 (RFC 6749 §3.1.2.1 要求 TLS);
// javascript: / data: / 自定义协议都不是本服务能投递授权码的地方。
// 本机地址 (见 isLocalHost) 只有本机进程能监听, 允许 http —— 桌面应用、CLI
// 与本地开发靠它接收回调。
func validateURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("无法解析: %w", err)
	}
	if !u.IsAbs() {
		return errURINotAbsolute
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return errURIHasFragment
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLocalHost(u.Hostname()):
	default:
		return errInsecureURIScheme
	}
	// "https:///cb" 与 "https:cb" 都是绝对 URL 且协议合法, 但没有主机:
	// 浏览器会把前者的第一段路径当成主机, 落点与写的人以为的不是同一个
	if u.Host == "" {
		return errURIMissingHost
	}
	return nil
}
