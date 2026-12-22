package op

import (
	"context"
	"slices"
	"strings"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/client"
	"github.com/bukahou/akasha/pkg/idp/consent"
)

// 同意页需要协议核心提供的东西 (经 main 注入给 consent 包, 它不依赖本包):
// 把停车的请求整理成要给用户看的内容, 以及「已授权的应用」页上的名字。

// DescribeAuthorize 整理停车的请求给同意页显示。请求已失效 (客户端、白名单、资源登记
// 变了) 或用户不可用时返回错误。
func (h *Handler) DescribeAuthorize(ctx context.Context, next string, userID account.UserID) (*consent.Prompt, error) {
	a, _, err := h.parkedAuthorization(ctx, next)
	if err != nil {
		return nil, err
	}
	u, err := h.svc.users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !u.Usable() {
		return nil, ErrUserUnavailable
	}
	return h.describe(a, u), nil
}

// describe 把一次校验通过的授权整理成要给用户看的内容 (u 是可用的用户)。
func (h *Handler) describe(a *authorization, u *account.User) *consent.Prompt {
	req := a.req
	p := &consent.Prompt{
		ClientID:      req.ClientID,
		ClientName:    a.client.Name,
		ClientByURL:   a.client.FromMetadataDocument,
		ClaimedName:   a.client.ClaimedName,
		Resource:      req.Resource,
		Scope:         req.Scope,
		RedirectURI:   req.RedirectURI,
		LocalRedirect: client.IsLocalRedirect(req.RedirectURI),
		AccountLabel:  accountLabel(u),
		UILocales:     req.UILocales,
	}
	// 留痕用的 sub: 这次授权之后应用会看到的那个 (登录时 sector 是客户端, 资源时是资源的 sector)
	sector := req.ClientID
	if a.res != nil {
		sector = a.res.Sector
		p.ResourceName = a.res.Name
	}
	if u.InternalID != "" {
		p.Subject = PairwiseSub(sector, u.InternalID, h.svc.pairwiseSalt)
	}
	for _, name := range strings.Fields(req.Scope) {
		if a.res != nil {
			if s, ok := a.res.FindScope(name); ok {
				p.Scopes = append(p.Scopes, consent.ScopeInfo{Name: s.Name, Description: s.Description})
			}
			continue
		}
		// 登录请求: 只列身份类范围 (别的范围对令牌内容没有影响)
		if identityScopes[name] {
			p.Scopes = append(p.Scopes, consent.ScopeInfo{Name: name})
		}
	}
	return p
}

// identityScopes 登录请求里有意义的范围 (决定 id_token 与 /userinfo 给哪些资料, 以及签不签 refresh)。
var identityScopes = map[string]bool{"openid": true, "email": true, "profile": true, scopeOfflineAccess: true}

// retainLoginScopes 登录请求的范围里认得的那些 (去掉重复的, 先后不变)。
func retainLoginScopes(scope string) string {
	return joinScopes(scope, func(name string) bool { return identityScopes[name] })
}

// joinScopes scope 里 keep 认的那些, 去掉重复的, 用空格连起来 (先后不变)。
func joinScopes(scope string, keep func(name string) bool) string {
	var kept []string
	for _, name := range strings.Fields(scope) {
		if keep(name) && !slices.Contains(kept, name) {
			kept = append(kept, name)
		}
	}
	return strings.Join(kept, " ")
}

// narrowScope 续期时带的范围 (RFC 6749 §6): 不带就是原来授权的全部; 带了只留原来授权过的那几项, 一项都没有才 ErrScopeExceeded。
//
// 与授权请求同一条规则 (认不得的忽略, 给的可以比要的少, §3.3), 实际给了什么写在响应里: 客户端续期时把当初要的范围
// 原样再带一遍, 里面有授权时就忽略了的, 不能因此续不了。授权时就不分范围的 (granted 为空), 带什么都忽略。
func narrowScope(granted, requested string) (string, error) {
	allowed := strings.Fields(granted)
	if len(allowed) == 0 || strings.TrimSpace(requested) == "" {
		return granted, nil
	}
	kept := joinScopes(requested, func(name string) bool { return slices.Contains(allowed, name) })
	if kept == "" {
		return "", ErrScopeExceeded
	}
	return kept, nil
}

// accountLabel 同意页与「已授权的应用」页上「当前账号」那一行: 名字与邮箱。
// 不用用户名与任何内部标识。
func accountLabel(u *account.User) string {
	switch {
	case u.Name != "" && u.Email != "":
		return u.Name + " (" + u.Email + ")"
	case u.Name != "":
		return u.Name
	default:
		return u.Email
	}
}

// ClientName 客户端的展示名 (按网址认的是网址的主机); 没登记返回空串。不取说明文档。
func (h *Handler) ClientName(ctx context.Context, clientID string) string {
	c, err := h.backChannel.FindByClientID(ctx, clientID)
	if err != nil {
		return ""
	}
	return c.Name
}

// ResourceName 资源的展示名; 没登记返回空串。
func (h *Handler) ResourceName(uri string) string {
	res, err := h.resources.FindResource(uri)
	if err != nil {
		return ""
	}
	return res.Name
}

// AccountLabel 「当前账号」那一行; 查不到返回空串。
func (h *Handler) AccountLabel(ctx context.Context, userID account.UserID) string {
	u, err := h.svc.users.GetUserByID(ctx, userID)
	if err != nil || u == nil {
		return ""
	}
	return accountLabel(u)
}

var _ consent.Lookup = (*Handler)(nil)
