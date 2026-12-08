// Package client RP 注册表: 谁有资格找 akasha 要身份。
// 注册表校验 = OIDC 安全的第一道门: client_id 存在 + secret 匹配 + redirect_uri 精确白名单。
//
// # 为什么是文件而不是数据库表
//
// clients 本质是配置不是状态: akasha 不做动态客户端注册 (RFC 7591),
// 这份数据在运行时【没有任何合法写路径】—— 放在库里, 唯一的写者是拿着 SQL 提示符的人,
// 零审计。随部署挂载的 yaml 文件: 变更走版本库的 diff 与评审, 内容一变就滚动重启生效,
// 没有手改生产库这条路。
//
// 坏文件在启动时被校验拦下 → 新 pod 起不来 → 旧 pod 继续服务。
// ⚠️ 这张安全网只在旧 pod 活着时有效: 滚动失败必须立即 revert, 不许留着
// Degraded 过夜 —— 否则之后任何节点故障都会让容量单调衰减。
package client

import (
	"context"
	"errors"
	"net/url"
	"strings"
)

// 客户端类型 (RFC 6749 §2.1)。
const (
	// TypeConfidential 服务端应用, 能安全保管 client_secret。
	TypeConfidential = "confidential"
	// TypePublic 移动 App / SPA / CLI —— 无法保管密钥:
	// App 反编译即得, SPA 的 secret 直接躺在 JS 源码里, 且全球用户共用同一份。
	// RFC 8252 的方案是不带 secret, 改由 PKCE 保护本次会话。
	TypePublic = "public"
)

// Client 一条 RP 注册记录 (来源: AKASHA_CLIENTS_FILE 指向的 yaml)。
type Client struct {
	ClientID   string `yaml:"client_id"`
	ClientType string `yaml:"client_type"`
	// SecretHash client_secret 的哈希: bcrypt, 或 "sha256:" + 64 位十六进制 (见 secret.go)。
	// confidential 必填; public 必须为空 —— public 客户端带 secret 说明写的人对类型
	// 有误解, 加载时直接拒绝。
	SecretHash string `yaml:"secret_hash"`
	Name       string `yaml:"name"`
	// RedirectURIs 回调白名单, 精确匹配 (本机回调豁免端口, 见 ValidateRedirectURI)。
	RedirectURIs []string `yaml:"redirect_uris"`
	// PostLogoutRedirectURIs 登出后可回跳的地址, 与 RedirectURIs 分开注册。
	// 两者语义不同: 一个接收授权码, 一个是给用户看的落地页; 混用会让
	// "能接收 code 的端点"和"能被登出流程跳到的页面"这两个权限意外等价。
	PostLogoutRedirectURIs []string `yaml:"post_logout_redirect_uris"`
	// SkipConsent 部署者自己的应用: 登录与访问自己的资源 (资源的 sector 是它的 client_id) 时
	// 不显示同意页; 申请别的应用的资源照样要问 (见 op 的 needsConsent)。
	//
	// 不写即为 false —— 没标明的客户端一律要用户点允许, 安全开关默认取安全的一边。
	SkipConsent bool `yaml:"skip_consent"`

	// FromMetadataDocument 这条登记不是部署者写进名单的, 而是按网址认出来的: client_id 是一个
	// 网址, 落在部署者列出的可信前缀下 (见 clientmeta 包)。这类客户端一律是公开客户端,
	// 不能跳过同意页; Name 是 client_id 网址的主机名 (用户据它判断「这是谁」)。
	// 只由程序设置, clients.yaml 里写不了。
	FromMetadataDocument bool `yaml:"-"`
	// ClaimedName 按网址认的客户端在说明文档里自称的名字 (client_name)。没人核实过,
	// 只能标明「对方自称」后展示; 名单里的客户端为空。
	ClaimedName string `yaml:"-"`
}

// MaxClientIDLength client_id 的最大长度 (字节)。
//
// 与库里各表 client_id 列的宽度相同 (迁移 00008–00011 加宽到 512; 测试核对两边一致)。
// 超过它的 client_id 在查登记这一步就认不出来, 走不到写库 —— 不靠数据库截断或报错。
// 按网址认的客户端, client_id 是网址, 所以要这么宽。
const MaxClientIDLength = 512

// MaxRedirectURILength 回调地址的最大长度 (字节), 与授权码表 redirect_uri 列的宽度相同 (测试核对)。
// 按网址认的客户端, 说明文档里更长的回调地址不收 —— 否则签授权码时才写不进库。
const MaxRedirectURILength = 500

// IsPublic 是否为公开客户端 (不要求 client_secret)。
func (c *Client) IsPublic() bool { return c.ClientType == TypePublic }

var (
	ErrClientNotFound    = errors.New("client 未注册")
	ErrSecretMismatch    = errors.New("client_secret 不匹配")
	ErrRedirectURIDenied = errors.New("redirect_uri 不在白名单")
	ErrSecretNotAllowed  = errors.New("public 客户端不应携带 client_secret")
)

// Directory 按 client_id 找到客户端的登记。
//
// 协议核心只认这个接口: 随部署挂载的固定名单 (Registry) 是一种实现, 别的来源
// 实现同一个方法即可接入, 协议核心不用改。回调白名单与 secret 的核对是 Client
// 自己的方法, 与登记从哪来无关。查不到返回 ErrClientNotFound。
type Directory interface {
	FindByClientID(ctx context.Context, clientID string) (*Client, error)
}

// Chain 依次查几个 Directory, 第一个认得的为准 (部署者写的名单排在前面)。
//
// 某一个返回 ErrClientNotFound 以外的错误 (例如按网址认时取说明文档失败) 时, 原样返回,
// 不再往后查。
type Chain []Directory

var _ Directory = Chain(nil)

// FindByClientID 见 Directory。
func (ch Chain) FindByClientID(ctx context.Context, clientID string) (*Client, error) {
	for _, d := range ch {
		c, err := d.FindByClientID(ctx, clientID)
		if err == nil {
			return c, nil
		}
		if !errors.Is(err, ErrClientNotFound) {
			return nil, err
		}
	}
	return nil, ErrClientNotFound
}

// MetadataError 按网址认的客户端: client_id 落在可信前缀下, 但取不到它的说明文档, 或文档
// 不合格。与 ErrClientNotFound 分开: 这时不能回跳 (回调地址还不可信), 要在本站告诉用户。
type MetadataError struct {
	// Reason 失败的类别 (固定的短词, 进日志), 如 status、too_large、client_id_mismatch
	Reason string
	// Transient 暂时性的 (网络、超时、对方 5xx、取文档被限流): 过一会儿重试可能就好
	Transient bool
	Err       error
}

func (e *MetadataError) Error() string {
	if e.Err != nil {
		return "客户端说明文档不可用 (" + e.Reason + "): " + e.Err.Error()
	}
	return "客户端说明文档不可用 (" + e.Reason + ")"
}

func (e *MetadataError) Unwrap() error { return e.Err }

// Registry 注册表的查询门面 (Directory 的固定名单实现)。
//
// 内容在进程启动时从文件一次性加载并校验, 之后只读 —— 变更靠改文件触发
// 滚动重启, 不做运行时热更新 (ConfigMap 卷更新有 kubelet 延迟且 subPath
// 不更新, 滚动重启是零代码的标准做法)。
type Registry struct {
	byID map[string]*Client
}

var _ Directory = (*Registry)(nil)

// newRegistry 由已通过校验的条目构建注册表。
func newRegistry(clients []Client) *Registry {
	m := make(map[string]*Client, len(clients))
	for i := range clients {
		m[clients[i].ClientID] = &clients[i]
	}
	return &Registry{byID: m}
}

// FindByClientID 按 client_id 取注册信息。
// ctx 保留在签名里: 调用方不该关心注册表在内存还是远端, 换实现不改调用点。
func (r *Registry) FindByClientID(_ context.Context, clientID string) (*Client, error) {
	c, ok := r.byID[clientID]
	if !ok {
		return nil, ErrClientNotFound
	}
	return c, nil
}

// Has 是否登记了这个 client_id。
func (r *Registry) Has(clientID string) bool {
	_, ok := r.byID[clientID]
	return ok
}

// ValidateRedirectURI 回调白名单校验 —— 开放重定向的唯一防线。
//
// 默认精确匹配, 不做前缀或通配。唯一的例外是本机回调忽略端口 (见 loopbackMatches):
// 127.0.0.1 / [::1] 对所有客户端 (RFC 8252 §7.3 的硬性要求), localhost 只对公开客户端
// (见 portFreeHost)。
func (c *Client) ValidateRedirectURI(redirectURI string) error {
	return matchURI(c.RedirectURIs, redirectURI, c.portFreeHost)
}

// portFreeHost 回调比对时可以忽略端口的主机。
//
// IP 字面量 127.0.0.1 / [::1] 对所有客户端都忽略端口。主机名 localhost 只对【公开客户端】
// 忽略: 桌面与命令行客户端常把回调登记成不带端口的 http://localhost/…, 实际回调用系统
// 临时分配的端口, 不放宽就登录不了。它要经名字解析 (RFC 8252 §8.3 不建议用), 但把它
// 指向别处需要改这台机器的配置 —— 能做到的人已经控制了这台机器; 公开客户端的授权码
// 又绑着 PKCE, 光截到码换不了令牌。机密客户端登记的 localhost 回调仍逐字比对, 行为不变。
func (c *Client) portFreeHost(host string) bool {
	return isLoopbackHost(host) || (c.IsPublic() && host == "localhost")
}

// ValidatePostLogoutRedirectURI 登出回跳白名单校验。
//
// 与授权回调分开校验 —— 它们是两份独立的白名单。一个应用可能有多个授权回调
// 端点却只有一个登出落地页, 反之亦然; 更重要的是不该让"能接收授权码"顺带
// 获得"能被登出流程跳到"的能力。
func (c *Client) ValidatePostLogoutRedirectURI(uri string) error {
	return matchURI(c.PostLogoutRedirectURIs, uri, isLoopbackHost)
}

// IsLocalRedirect 回调地址是否指向本机 (localhost / 127.0.0.1 / [::1])。
//
// 回调到本机的授权, akasha 证明不了接收方就是登记的那个客户端 —— 本机任何程序
// 都能监听那个地址并冒用公开的 client_id (RFC 8252 §8.6)。
func IsLocalRedirect(redirectURI string) bool {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return false
	}
	return isLocalHost(u.Hostname())
}

func matchURI(uris []string, want string, portFree func(host string) bool) error {
	for _, u := range uris {
		if u == want || loopbackMatches(u, want, portFree) {
			return nil
		}
	}
	return ErrRedirectURIDenied
}

// loopbackMatches 判定两个本机回调是否视为同一个 (仅端口不同)。portFree 决定哪些主机
// 可以忽略端口。
//
// # 为什么必须放宽
//
// 桌面应用与 CLI 登录时会在本机起一个临时 HTTP 服务接收回调, 端口由操作系统
// 动态分配 —— 注册时根本不知道将来会是哪个端口。RFC 8252 §7.3 因此规定:
// OP 【必须】对 loopback 地址忽略端口比对。不放宽等于这类客户端无法登录。
//
// # 为什么放宽是安全的
//
// 127.0.0.1 / [::1] 只能被本机进程监听。攻击者要利用它, 前提是已经能在用户
// 机器上跑代码 —— 那时他有比劫持回调更直接的手段。
//
// "localhost" 只对公开客户端豁免 (见 Client.portFreeHost): 它要经过名字解析, 可被
// hosts 文件改指向别处 (RFC 8252 §8.3 建议用 IP 字面量)。
//
// # 只放宽端口这一项
//
// 两边去掉端口之后的原串必须逐字节相同: 协议、主机 (含大小写)、路径 (含百分号编码的写法)、
// 查询串都不做任何规整。带 fragment 或用户名部分的请求一律不走豁免 —— 注册值在加载时
// 已禁止 fragment, 请求值若带上它, 就不是"同一个回调换了端口"。判 "#" 看原串而不是
// 解析结果: "...#" 解析后 Fragment 为空, 但它确实带了 fragment。
func loopbackMatches(registered, given string, portFree func(host string) bool) bool {
	if strings.Contains(given, "#") {
		return false
	}
	ru, err := url.Parse(registered)
	if err != nil {
		return false
	}
	gu, err := url.Parse(given)
	if err != nil {
		return false
	}
	if !portFree(ru.Hostname()) || !portFree(gu.Hostname()) {
		return false
	}
	if ru.User != nil || gu.User != nil {
		return false
	}
	rs, ok := withoutPort(registered, ru)
	if !ok {
		return false
	}
	gs, ok := withoutPort(given, gu)
	return ok && rs == gs
}

// withoutPort 原串去掉 authority 里的端口, 其余字节原样:
// "http://localhost:8080/cb" → "http://localhost/cb"。
//
// authority 的原文必须与解析出的 Host 逐字相同 (百分号编码的主机等写法不处理, 返回 false)。
func withoutPort(raw string, u *url.URL) (string, bool) {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return "", false
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority := rest[:end]
	if authority != u.Host {
		return "", false
	}
	host := authority
	if port := u.Port(); port != "" {
		host = strings.TrimSuffix(authority, ":"+port)
	}
	return scheme + "://" + host + rest[end:], true
}

// isLoopbackHost 对所有客户端都忽略端口的主机: 只认 IP 字面量。
func isLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "::1"
}

// isLocalHost 只有本机进程能监听的主机, 回调地址可以用 http。
//
// 比 isLoopbackHost 多一个主机名 localhost: 这里管的是"授权码会不会在网络上
// 明文传输", 而 localhost 按标准解析到回环地址 (RFC 6761 §6.3), 能把它改指向
// 别处的人已经控制了这台机器。它的端口豁免只给公开客户端, 见 Client.portFreeHost。
func isLocalHost(host string) bool {
	return host == "localhost" || isLoopbackHost(host)
}

// VerifySecret 后信道 client 认证的后半步: 核对交来的 client_secret (/token、/revoke 用)。
// 前半步是按 client_id 找到登记 (Directory.FindByClientID); 两步分开, 调用方可以在
// 找到登记之后、做哈希比对之前插入别的检查 (例如按 client_id 限流)。
//
// confidential: 校验 client_secret。
// public:       不校验 secret —— 它拿不出也不该拿出。这不是放松认证, 而是把
//
//	"证明我是这次登录的发起者"的责任移交给 PKCE: 兑换时必须出示
//	与 authorize 阶段 challenge 对应的 verifier, 而 verifier 从未
//	离开过发起方。截获 code 的人拿不出它。
//
// 反过来, public 客户端【携带】secret 会被拒绝: 那说明调用方对自己的类型有误解,
// 静默忽略只会让这种误解一直留到生产。
func (c *Client) VerifySecret(clientSecret string) error {
	if c.IsPublic() {
		if clientSecret != "" {
			return ErrSecretNotAllowed
		}
		return nil
	}
	if !secretMatches(c.SecretHash, clientSecret) {
		return ErrSecretMismatch
	}
	return nil
}

// Size 注册条目数 (validate 子命令的输出用)。
func (r *Registry) Size() int { return len(r.byID) }
