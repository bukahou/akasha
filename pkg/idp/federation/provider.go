// Package federation 上游联邦 broker —— akasha 当 Relying Party 的那一侧。
//
// # 与 op 包的镜像关系
//
//	op/          发 code 给下游, 签 token           akasha 是 Provider
//	federation/  拿 code 找上游换, 验上游的 token    akasha 是 Relying Party
//	                    ↓ 两侧同为 account 裁决身份
//
// 同一组概念 (code / nonce / PKCE / state) 在两个角色里镜像出现, 但责任相反:
// 作为 OP, state 只需原样回传, 保管是下游的事; 作为 RP, state 得自己保管、
// 自己校验。RP 这一侧的协议 (状态 cookie、换票、验 id_token) 由 pkg/idp/rp 完成,
// 与各下游应用接 akasha 用的是同一个库。
//
// # 依赖方向
//
// federation → account (单向)。本包只负责"跟上游对话, 把结果翻译成
// account.UpstreamIdentity", 至于这个断言对应 akasha 的哪个用户、要不要建号,
// 全部由 account 裁决 —— 否则每加一个 provider 就要把建号逻辑复制一遍。
package federation

import (
	"errors"
	"fmt"
	"net/http"
	"sort"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// Provider 一个上游 IdP: 一次往返的两端。
//
// 往返状态 (state / nonce / PKCE verifier / next) 怎么保管、怎么换身份, 都关在实现里:
// Google 走标准 OIDC (有 id_token 可验签), 将来的 GitHub 走 OAuth2 + 调 /user API
// (根本没有 id_token), 内部实现天差地别, 但吐出来的都是同一个 UpstreamIdentity。
// 上层拿到的东西完全一致, 于是建号逻辑不需要任何 provider 分支。
type Provider interface {
	// Name 用于 URL 路径与 federated_identities.provider 列, 必须稳定不变 ——
	// 改了它等于把所有已建立的上游身份关联作废。
	Name() string

	// Begin 写入这次往返的状态 cookie, 返回上游授权页的地址。
	//
	// next 已由调用方校验过。上游暂不可用时返回 ErrUpstreamUnavailable, 什么都不写。
	Begin(w http.ResponseWriter, next string) (string, error)

	// Complete 处理上游回调: 校验状态、换取身份断言, 并交回发起时的 next。
	// 失败一律返回 *CallbackFailure。
	Complete(w http.ResponseWriter, r *http.Request) (identity account.UpstreamIdentity, next string, err error)

	// Ready 这个上游现在能不能用 (就绪检查用); 不能用时返回原因。
	Ready() error
}

// ErrUpstreamUnavailable 上游暂不可用 (例如还没取到它的发现文档)。
var ErrUpstreamUnavailable = errors.New("上游暂不可用")

// 联邦失败的原因码。它们原样作为登录页 ?error= 的值, 文案由 login 包按白名单映射
// (两边的取值由 cmd/akasha 的测试核对)。
const (
	// ReasonCancelled 上游回调带 error=access_denied: 用户取消, 或上游拒绝了这个用户
	ReasonCancelled = "cancelled"
	// ReasonState 往返状态校验失败 (cookie 缺失、签名不符、超时): 上下文丢了
	ReasonState = "state"
	// ReasonUpstream 与上游通信失败, 或它返回的东西不合法, 或它报告了别的错误。可重试
	ReasonUpstream = "upstream"
	// ReasonUnavailable 上游暂不可用 (见 ErrUpstreamUnavailable)。稍后可重试
	ReasonUnavailable = "unavailable"
	// ReasonBanned 账号被封禁, 且没有下游在等 (有的话按规范回投给下游)
	ReasonBanned = "banned"
	// ReasonNotAdmitted 账号策略不准这个新的上游身份建号 (account.Policy.Admit 返回 false)。
	// 托管形里与 ReasonBanned 同样处理 (回投或回登录页), 只有事件与内置形的应用能分开它们
	ReasonNotAdmitted = "not_admitted"
	// ReasonInternal 本服务内部错误
	ReasonInternal = "internal"

	// 以下只出现在带意图的往返 (UpstreamFailure.Intent 非空; 托管形没有)。

	// ReasonIdentityTaken 绑定: 这个上游身份已属于另一个账号 (不合并)
	//
	// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
	ReasonIdentityTaken = "identity_taken"
	// ReasonSessionMismatch 回来时浏览器没有应用的会话, 或登录的不是发起时的那个用户, 或往返的意图核对不上
	//
	// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
	ReasonSessionMismatch = "session_mismatch"
	// ReasonWrongIdentity 上游再认证: 回来的上游身份不属于这个账号
	//
	// Deprecated: 内置签发形的一部分 (只为 akasha 服务以后的账号功能保留)。
	ReasonWrongIdentity = "wrong_identity"
)

// CallbackFailure 回调没换到身份。
type CallbackFailure struct {
	// Reason Reason* 之一
	Reason string
	// Next 发起时的 next; 上下文丢失时为空串
	Next string
	// Err 具体原因, 只供日志
	Err error
}

func (f *CallbackFailure) Error() string {
	return fmt.Sprintf("联邦回调失败 (%s): %v", f.Reason, f.Err)
}

func (f *CallbackFailure) Unwrap() error { return f.Err }

// Registry provider 注册表: URL 里的 {provider} → 具体实现。
//
// 加一个上游 = 新写一个实现 Provider 的文件 + 在装配处注册一行,
// 本包其余代码与 handler 一律不动 (开闭原则的实际形状)。
type Registry struct {
	providers map[string]Provider
}

func NewRegistry(providers ...Provider) *Registry {
	m := make(map[string]Provider, len(providers))
	for _, p := range providers {
		m[p.Name()] = p
	}
	return &Registry{providers: m}
}

// Lookup 按名字取 provider; 未注册返回 error (而非 nil), 让调用方无法忘记判断。
func (r *Registry) Lookup(name string) (Provider, error) {
	p, ok := r.providers[name]
	if !ok {
		return nil, fmt.Errorf("未注册的上游 provider: %q", name)
	}
	return p, nil
}

// Names 已注册的上游名列表 (登录页据此渲染按钮)。
//
// 排序不是可有可无的: map 迭代顺序在 Go 里是随机的, 不排的话登录页上的按钮
// 每次进程重启都可能换位置。只有一个上游时看不出来, 接第二个就会显现。
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.providers))
	for name := range r.providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
