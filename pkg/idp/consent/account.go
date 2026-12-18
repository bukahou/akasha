package consent

import (
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// # 「已授权的应用」页
//
// 用户自己查看并撤销授权过的应用。akasha 不保留登录态, 所以进这一页要先经上游登录
// 一次; 登录成功后发一个只管这一页的加密 cookie (10 分钟), 不是登录会话: 它只能看
// 与撤销自己的同意, 别的页面都不认它。
//
//	GET  /account/authorized-apps          没有凭证 → 去登录 (next 指回这一页)
//	POST /account/authorized-apps/revoke   撤销一个 (客户端, 资源) 的全部同意
//
// 撤销 = 同意记录写 revoked_at + 这个授权签出的 refresh 与未兑换的授权码立即过期。
// 已签出的访问令牌收不回 (应用离线验签), 到期后失效。

const (
	accountPagePath   = "/account/authorized-apps"
	accountRevokePath = "/account/authorized-apps/revoke"
	accountCookiePath = "/account/"
	accountCookieName = "akasha_account"
	// accountCookieInfo 这一页凭证的密钥派生用途 (与同意页的互相独立)
	accountCookieInfo = "akasha-account-cookie-v1"
	// accountTTL 登录一次后这一页可用多久
	accountTTL = 10 * time.Minute
)

// accountTicket 「已授权的应用」页的凭证 (加密 cookie 的内容)。
type accountTicket struct {
	UserID ticketUserID `json:"u"`
	CSRF   string       `json:"c"`
	Exp    int64        `json:"e"`
}

// IsAccountPageNext 上游登录之后要回到「已授权的应用」页 (联邦流程据此认出这类 next)。
func IsAccountPageNext(next string) bool { return next == accountPagePath }

// AccountPageNext 「已授权的应用」页的 next 值 (登录页链接用)。
const AccountPageNext = accountPagePath

// CompleteSignIn 上游登录成功、要去「已授权的应用」页: 发凭证 cookie, 跳到那一页。
func (h *Handler) CompleteSignIn(w http.ResponseWriter, r *http.Request, next string, userID account.UserID) {
	err := checkTicketUser(userID)
	var csrf string
	if err == nil {
		csrf, err = randomHex(csrfBytes)
	}
	if err == nil {
		err = h.account.set(w, accountCookieName, accountTicket{
			UserID: ticketUserID(userID), CSRF: csrf, Exp: time.Now().Add(accountTTL).Unix(),
		})
	}
	if err != nil {
		h.log().ErrorContext(r.Context(), "签发已授权应用页的凭证失败", "err", err)
		http.Redirect(w, r, h.deps.Login.InternalError, http.StatusFound)
		return
	}
	http.Redirect(w, r, accountPagePath, http.StatusFound)
}

// DenySignIn 上游登录成功但账号不可用 (封禁): 回登录页显示原因。
func (h *Handler) DenySignIn(w http.ResponseWriter, r *http.Request, next, errCode, desc string) {
	http.Redirect(w, r, h.deps.Login.Banned, http.StatusFound)
}

// AccountPageURL 「已授权的应用」页的本站地址。别的页面要链到这里时, 由装配方把它注入过去
// (它们不依赖本包), 路径只在本包写一次。
func AccountPageURL() string { return accountPagePath }

// appRow 页面上的一行: 一个 (客户端, 资源) 的全部仍有效的同意合在一起。
type appRow struct {
	ClientID     string
	ClientName   string
	Resource     string
	ResourceName string // 空 = 只是登录
	Scopes       string
	Since        string // 最早一次同意的时刻 (UTC)
}

type appsPageData struct {
	CSRF         string
	AccountLabel string
	Rows         []appRow
	Revoked      bool
}

func (h *Handler) showApps(w http.ResponseWriter, r *http.Request) {
	var t accountTicket
	if err := h.account.read(r, accountCookieName, &t, func() int64 { return t.Exp }); err != nil {
		http.Redirect(w, r, h.deps.Login.Resume(accountPagePath), http.StatusFound)
		return
	}
	recs, err := h.store.ListActive(r.Context(), account.UserID(t.UserID))
	if err != nil {
		h.log().ErrorContext(r.Context(), "读取同意记录失败", "event", eventFailed, "err", err)
		h.renderMessage(w, r, http.StatusInternalServerError, "common.server_error")
		return
	}
	lang := h.deps.Bundle.Negotiate("", r.Header.Get("Accept-Language"))
	noStore(w)
	h.pages.Render(w, http.StatusOK, lang, "apps.html", appsPageData{
		CSRF:         t.CSRF,
		AccountLabel: h.deps.Lookup.AccountLabel(r.Context(), account.UserID(t.UserID)),
		Rows:         h.appRows(r, recs),
		Revoked:      r.URL.Query().Get("revoked") == "1",
	})
}

// appRows 按 (客户端, 资源) 合并: 同一个授权多次同意 (每次都问的客户端) 只占一行。
func (h *Handler) appRows(r *http.Request, recs []Record) []appRow {
	type key struct{ client, resource string }
	rows := map[key]*appRow{}
	scopes := map[key]map[string]bool{}
	var order []key
	for _, rec := range recs {
		k := key{rec.ClientID, rec.Resource}
		row, ok := rows[k]
		if !ok {
			row = &appRow{
				ClientID: rec.ClientID, ClientName: h.deps.Lookup.ClientName(r.Context(), rec.ClientID),
				Resource: rec.Resource, Since: rec.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
			}
			if rec.Resource != "" {
				row.ResourceName = h.deps.Lookup.ResourceName(rec.Resource)
				if row.ResourceName == "" {
					row.ResourceName = rec.Resource // 登记已删掉: 显示地址, 仍可撤销
				}
			}
			if row.ClientName == "" {
				row.ClientName = rec.ClientID
			}
			rows[k], scopes[k] = row, map[string]bool{}
			order = append(order, k)
		}
		for _, s := range strings.Fields(rec.Scope) {
			scopes[k][s] = true
		}
	}
	out := make([]appRow, 0, len(order))
	for _, k := range order {
		names := make([]string, 0, len(scopes[k]))
		for s := range scopes[k] {
			names = append(names, s)
		}
		sort.Strings(names)
		rows[k].Scopes = strings.Join(names, " ")
		out = append(out, *rows[k])
	}
	return out
}

func (h *Handler) revokeApp(w http.ResponseWriter, r *http.Request) {
	var t accountTicket
	if err := h.account.read(r, accountCookieName, &t, func() int64 { return t.Exp }); err != nil {
		http.Redirect(w, r, h.deps.Login.Resume(accountPagePath), http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil || !sameToken(r.PostForm.Get("csrf"), t.CSRF) {
		h.log().WarnContext(r.Context(), "撤销请求的防跨站令牌不对", "event", eventRejected, "reason", "csrf")
		h.renderMessage(w, r, http.StatusBadRequest, "apps.expired")
		return
	}
	clientID, resource := r.PostForm.Get("client_id"), r.PostForm.Get("resource")
	now := time.Now().UTC().Truncate(time.Second)
	// 顺序: 先作废凭证, 再撤销同意, 再作废一次。
	//   - 撤销同意这一步失败时, 这一行还在页面上, 用户可以再点 (先撤销同意的话, 行没了,
	//     凭证却可能没作废, 用户再也点不到)
	//   - 两步之间, 仍有效的同意可能让一次新的授权自动通过并签出 refresh; 最后再作废一次收掉它
	expired, err := h.deps.Grants.ExpireGrant(r.Context(), account.UserID(t.UserID), clientID, resource, now)
	var ids []int64
	if err == nil {
		ids, err = h.store.RevokeActive(r.Context(), account.UserID(t.UserID), clientID, resource, now)
	}
	if err == nil {
		var more int64
		more, err = h.deps.Grants.ExpireGrant(r.Context(), account.UserID(t.UserID), clientID, resource, now)
		expired += more
	}
	if err != nil {
		h.log().ErrorContext(r.Context(), "撤销授权失败", "event", eventFailed, "err", err, "client_id", clientID, "resource", resource)
		h.renderMessage(w, r, http.StatusInternalServerError, "common.server_error")
		return
	}
	h.log().InfoContext(r.Context(), "用户撤销授权", "event", eventRevoked, "consent_ids", ids, "client_id", clientID,
		"resource", resource, "tokens_expired", expired)
	http.Redirect(w, r, accountPagePath+"?revoked=1", http.StatusSeeOther)
}
