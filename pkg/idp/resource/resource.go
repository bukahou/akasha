// Package resource 资源登记: akasha 可以给哪些应用接口 (资源服务器) 签访问令牌。
//
// 外部程序 (例如 MCP 客户端) 代表用户调某个应用的接口时, 带着 resource 参数
// (RFC 8707, 值是那个接口的地址) 来要令牌; 只有登记过的地址才签, 签出的访问令牌
// aud 就是这个地址, 只能拿去那一个应用用。
//
// 与 clients.yaml 同一套: 随部署挂载的文件, 启动时一次性加载并校验, 坏文件起不来;
// 运行时没有写路径 (信任根不放运行时可写的存储)。没配文件 = 一个资源都没有。
package resource

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// Resource 一条资源登记。
type Resource struct {
	// URI 资源地址, 也是签给它的访问令牌的 aud。请求里的 resource 参数逐字比对。
	URI string `yaml:"resource"`
	// Name 展示名, 同意页上告诉用户「要访问哪个应用」。
	Name string `yaml:"name"`
	// Sector 算 sub 用的 sector: 填这个应用登录客户端的 client_id。
	// 于是外部程序代用户调接口时令牌里的 sub, 与这个人登录该应用时拿到的 sub 相同。
	Sector string `yaml:"sector"`
	// AccessTokenTTL 签给这个资源的访问令牌多久过期。不写 = DefaultAccessTokenTTL。
	AccessTokenTTL time.Duration `yaml:"access_token_ttl"`
	// Scopes 这个资源认的授权范围 (可以为空)。范围是「这次授权允许做什么」, 不是应用内的权限。
	Scopes []Scope `yaml:"scopes"`
	// DefaultScopes 请求里一个认得的范围都没有时给哪几种; 空 = 给全部。只由程序设置, 资源文件里写不了。
	DefaultScopes []string `yaml:"-"`
}

// Scope 资源登记的一个授权范围。
type Scope struct {
	Name string `yaml:"name"`
	// Description 同意页上的说明, 键是语言标签 (zh-CN / ja / en)。可以不写, 页面上显示名字。
	Description map[string]string `yaml:"description"`
}

const (
	// DefaultAccessTokenTTL 资源登记里没写时长时的访问令牌时长。
	DefaultAccessTokenTTL = time.Hour
	// MaxAccessTokenTTL 访问令牌时长的上限: 令牌签出去收不回, 撤销后要等它到期。
	MaxAccessTokenTTL = 24 * time.Hour
	// MinAccessTokenTTL 下限: 令牌里的时刻只到秒, 更短的签出来就是过期的。
	MinAccessTokenTTL = time.Second
)

// ErrNotRegistered 请求里的资源没有登记。
var ErrNotRegistered = errors.New("资源未登记")

// Registry 资源登记的查询门面, 启动后只读。
type Registry struct {
	byURI map[string]*Resource
}

// NewEmptyRegistry 一个资源都没有的登记 (没配资源文件时用)。
func NewEmptyRegistry() *Registry {
	return &Registry{byURI: map[string]*Resource{}}
}

func newRegistry(resources []Resource) *Registry {
	m := make(map[string]*Resource, len(resources))
	for i := range resources {
		m[resources[i].URI] = &resources[i]
	}
	return &Registry{byURI: m}
}

// FindResource 按地址取登记, 逐字比对 (不做大小写、结尾斜杠等归一)。查不到返回 ErrNotRegistered。
func (r *Registry) FindResource(uri string) (*Resource, error) {
	res, ok := r.byURI[uri]
	if !ok {
		return nil, ErrNotRegistered
	}
	return res, nil
}

// Size 登记条数。
func (r *Registry) Size() int { return len(r.byURI) }

// GrantScope 一次授权实际给的范围: 请求里认得的范围, 按登记的顺序, 空格分隔。
//
// 请求里登记以外的范围 (包括 openid 这类身份范围、offline_access) 一律忽略
// (RFC 6749 §3.3 允许授权服务器给的比请求的少); 请求里一个认得的都没有 (含没带
// scope) 时, 给 DefaultScopes, 没设就给这个资源登记的全部范围。资源没登记任何范围时结果为空。
func (res *Resource) GrantScope(requested string) string {
	want := map[string]bool{}
	for _, s := range strings.Fields(requested) {
		want[s] = true
	}
	var picked, byDefault []string
	for _, s := range res.Scopes {
		if len(res.DefaultScopes) == 0 || slices.Contains(res.DefaultScopes, s.Name) {
			byDefault = append(byDefault, s.Name)
		}
		if want[s.Name] {
			picked = append(picked, s.Name)
		}
	}
	if len(picked) == 0 {
		picked = byDefault
	}
	return strings.Join(picked, " ")
}

// RetainScope 一个已授出的范围里, 现在仍登记着的那些 (按登记顺序)。
//
// 刷新时用: 登记里删掉的范围不再签进新令牌; 与 GrantScope 不同, 一个都不剩时
// 结果为空, 不会补成全部 —— 刷新只能缩小授权, 不能扩大 (RFC 6749 §6)。
func (res *Resource) RetainScope(granted string) string {
	had := map[string]bool{}
	for _, s := range strings.Fields(granted) {
		had[s] = true
	}
	var kept []string
	for _, s := range res.Scopes {
		if had[s.Name] {
			kept = append(kept, s.Name)
		}
	}
	return strings.Join(kept, " ")
}

// FindScope 按名字取登记的范围。
func (res *Resource) FindScope(name string) (Scope, bool) {
	for _, s := range res.Scopes {
		if s.Name == name {
			return s, true
		}
	}
	return Scope{}, false
}
