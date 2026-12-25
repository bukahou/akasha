package mcpaccess_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/clientmeta"
	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
	"github.com/bukahou/akasha/pkg/idp/op"
)

// 只经 HTTP 与门面走完: 连接 → 续期 → 断开 → 停用 → 注销。

func TestFlow_连接续期断开停用注销(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)

	p := w.prompt(authorizeQuery(programURL, webCallback), "alice")
	if p.Program.ID != programURL || p.Program.Name != "client.example.test" || p.Program.ClaimedName != "Claude 助手" || p.ServerName != "示例应用" ||
		p.LocalRedirect || len(p.Scopes) != 1 || p.Scopes[0].Name != "read" || p.Scopes[0].Description["zh-CN"] != "读取" {
		t.Fatalf("给用户看的内容不对: %+v", p)
	}
	target, err := redirectOf(w.m.Allow(ctx, p.Ticket, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	status, first := w.post("/connect/token", codeForm(programURL, webCallback, w.callbackParams(target, webCallback).Get("code")))
	if status != http.StatusOK || first.ExpiresIn != 3600 || first.Scope != "read" || first.IDToken != "" {
		t.Fatalf("兑换: %d %+v", status, first.Error)
	}
	if c := w.mustCaller(first.AccessToken); c.UserID != "alice" || c.Program.ID != programURL || c.Program.Name != "client.example.test" ||
		!slices.Equal(c.Scopes, []string{"read"}) || !c.HasScope("read") || c.HasScope("write") {
		t.Fatalf("调用方不对: %+v", c)
	}

	status, second := w.refresh(programURL, first.RefreshToken)
	if status != http.StatusOK || second.AccessToken == first.AccessToken {
		t.Fatalf("续期: %d %s", status, second.Error)
	}
	w.mustCaller(first.AccessToken) // 续期不作废还没到期的上一张
	w.mustCaller(second.AccessToken)

	list, err := w.m.Connections(ctx, "alice")
	if err != nil || len(list) != 1 || list[0].Program != (mcpaccess.Program{ID: programURL, Name: "client.example.test", ClaimedName: "Claude 助手"}) ||
		len(list[0].Scopes) != 1 || list[0].Scopes[0].Description["en"] != "Read" || time.Since(list[0].ConnectedAt) > time.Minute || time.Since(list[0].LastUsedAt) > time.Minute {
		t.Fatalf("已连接的程序: %+v (%v)", list, err)
	}

	// 断开: 下一次核对就被拒, 上一张没到期的也一样
	if err := w.m.Disconnect(ctx, "alice", list[0].Program.ID); err != nil {
		t.Fatal(err)
	}
	w.mustReject(second.AccessToken, mcpaccess.ErrInvalidToken, "断开之后")
	w.mustReject(first.AccessToken, mcpaccess.ErrInvalidToken, "断开之后, 续期之前签的那一张")
	if status, ts := w.refresh(programURL, second.RefreshToken); status != http.StatusBadRequest || ts.Error != "invalid_grant" {
		t.Errorf("断开之后续期: %d %q", status, ts.Error)
	}
	if list, err := w.m.Connections(ctx, "alice"); err != nil || len(list) != 0 {
		t.Errorf("断开之后还列着: %+v (%v)", list, err)
	}
	if err := w.m.Disconnect(ctx, "alice", programURL); err != nil {
		t.Errorf("再断开一次: %v", err)
	}

	// 停用: 当场拒绝, 续期也不行; 重新启用后令牌照常
	third := w.connect("alice", programURL, webCallback)
	w.acc.set("alice", false, nil)
	w.mustReject(third.AccessToken, mcpaccess.ErrAccountUnavailable, "停用之后")
	if status, ts := w.refresh(programURL, third.RefreshToken); status != http.StatusBadRequest || ts.Error != "invalid_grant" {
		t.Errorf("停用之后续期: %d %q", status, ts.Error)
	}
	w.acc.set("alice", true, nil)
	w.mustCaller(third.AccessToken)

	// 注销: 只清这个人的
	other := w.connect("bob", programURL, webCallback)
	for range 2 {
		if err := w.m.EraseUser(ctx, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	w.mustReject(third.AccessToken, mcpaccess.ErrInvalidToken, "注销之后")
	w.mustCaller(other.AccessToken)

	for _, k := range []audit.Kind{audit.ConsentGranted, audit.TokenIssued, audit.ConsentRevoked} {
		if !slices.Contains(w.kinds(), k) {
			t.Errorf("没有事件 %s: %v", k, w.kinds())
		}
	}
	// 凭证不进日志; 阳性对照: 日志里有这个程序
	logs := w.logs.String()
	for _, secret := range []string{first.AccessToken, first.RefreshToken, second.AccessToken, second.RefreshToken, third.AccessToken, p.Ticket, p.Handle} {
		if strings.Contains(logs, secret) || strings.Contains(logs, op.HashOpaque(secret)) {
			t.Error("日志里有凭证")
		}
	}
	if !strings.Contains(logs, programURL) {
		t.Error("日志是空的, 上面的检查没有意义")
	}
}

func TestAuthenticate_核对不了不当成无效(t *testing.T) {
	w := newWorld(t)
	ts := w.connect("alice", programURL, webCallback)
	broken := errors.New("库暂时不可用")
	w.acc.set("alice", true, broken)
	_, err := w.m.Authenticate(context.Background(), ts.AccessToken)
	if !errors.Is(err, broken) || errors.Is(err, mcpaccess.ErrInvalidToken) || errors.Is(err, mcpaccess.ErrAccountUnavailable) {
		t.Errorf("查账号失败: %v", err)
	}
	// 续期也一样: 5xx, 手里的那张没有烧掉
	if status, _ := w.refresh(programURL, ts.RefreshToken); status != http.StatusInternalServerError {
		t.Errorf("查账号失败时续期: %d", status)
	}
	w.acc.set("alice", true, nil)
	if status, _ := w.refresh(programURL, ts.RefreshToken); status != http.StatusOK {
		t.Errorf("恢复之后续期: %d", status)
	}
	w.cfg.Records = flakyRecords{MCPRecords: w.records, err: broken}
	w.rebuild()
	if _, err := w.m.Authenticate(context.Background(), ts.AccessToken); !errors.Is(err, broken) || errors.Is(err, mcpaccess.ErrInvalidToken) {
		t.Errorf("存储出错: %v", err)
	}
	if err := w.m.Readiness()[0].Probe(context.Background()); !errors.Is(err, broken) || !w.m.Readiness()[0].Optional {
		t.Errorf("就绪检查: %v", err)
	}
}

func (f flakyRecords) FindAccessToken(context.Context, string) (*op.IssuedAccessToken, error) {
	return nil, f.err
}
func (f flakyRecords) FindCode(context.Context, string) (*op.AuthCode, error) { return nil, f.err }

func TestAuthenticate_不认的令牌(t *testing.T) {
	w := newWorld(t)
	ts := w.connect("alice", programURL, webCallback)
	for name, token := range map[string]string{"空": "", "随便一串": "abc", "没登记过": strings.Repeat("0", 64), "refresh": ts.RefreshToken,
		"大写": strings.ToUpper(ts.AccessToken), "多一个空格": ts.AccessToken + " "} {
		w.mustReject(token, mcpaccess.ErrInvalidToken, name)
	}
	// 同一套表里, 给别的 MCP 地址签的不认
	other := w.sharing(func(c *mcpaccess.Config) { c.Server.URL = "https://app.example.test/other" })
	other.mustReject(ts.AccessToken, mcpaccess.ErrInvalidToken, "给别的地址签的")
	if list, err := other.m.Connections(context.Background(), "alice"); err != nil || len(list) != 0 {
		t.Errorf("别的地址的连接列出来了: %+v (%v)", list, err)
	}
	// 从信任之列删掉的程序, 不等令牌到期
	gone := w.sharing(func(c *mcpaccess.Config) { c.TrustedPrograms = clientmeta.TrustedPrefixes{} })
	gone.mustReject(ts.AccessToken, mcpaccess.ErrInvalidToken, "不再信任的程序")
	w.mustCaller(ts.AccessToken)
}

func TestFlow_权限(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	first := w.connect("alice", programURL, webCallback)

	// 同意过、权限没扩大: 不再问
	if c := w.continueAs(w.parkedHandle(authorizeQuery(programURL, webCallback, "scope", "read")), "alice"); c.Prompt != nil || c.RedirectURL == "" {
		t.Fatalf("应直接签: %+v", c)
	}
	// 别人没同意过: 要问
	if p := w.prompt(authorizeQuery(programURL, webCallback), "bob"); p.Ticket == "" {
		t.Fatal("没有允许凭证")
	}
	// 用到「修改」时再来要: 问, 允许之后两种都有, 原来那张不变
	p := w.prompt(authorizeQuery(programURL, webCallback, "scope", "read write openid offline_access"), "alice")
	if len(p.Scopes) != 2 {
		t.Fatalf("应列出两种: %+v", p.Scopes)
	}
	wide := w.connect("alice", programURL, webCallback, "scope", "read write")
	if c := w.mustCaller(wide.AccessToken); !slices.Equal(c.Scopes, []string{"read", "write"}) {
		t.Errorf("补要之后: %v", c.Scopes)
	}
	if c := w.mustCaller(first.AccessToken); c.HasScope("write") {
		t.Error("原来那张令牌的权限变大了")
	}
	if list, _ := w.m.Connections(ctx, "alice"); len(list) != 1 || len(list[0].Scopes) != 2 {
		t.Errorf("同一个程序合成一项: %+v", list)
	}
	// 用户看过之后登记改了: 不签, 要重新问
	p = w.prompt(authorizeQuery(programURL, webCallback, "scope", "read write"), "bob")
	w.cfg.Server.Scopes = w.cfg.Server.Scopes[:1]
	w.rebuild()
	if _, err := w.m.Allow(ctx, p.Ticket, "bob"); !errors.Is(err, mcpaccess.ErrPromptChanged) {
		t.Errorf("内容变了: %v", err)
	}
	// 登记里删掉的权限, 已签出的令牌也不再有
	if c := w.mustCaller(wide.AccessToken); c.HasScope("write") {
		t.Error("删掉的权限还在")
	}
}

func TestFlow_回调到本机的每次都问(t *testing.T) {
	w := newWorld(t)
	const callback = "http://localhost:51234/callback"
	w.connect("alice", desktopURL, callback)
	p := w.prompt(authorizeQuery(desktopURL, "http://localhost:51999/callback"), "alice")
	if !p.LocalRedirect || p.RedirectURI != "http://localhost:51999/callback" {
		t.Errorf("应标明回调到本机: %+v", p)
	}
}

func TestFlow_允许凭证只对那个账号那一次有效(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	p := w.prompt(authorizeQuery(programURL, webCallback), "alice")
	for name, call := range map[string]func() (string, error){
		"换个账号点允许": func() (string, error) { return redirectOf(w.m.Allow(ctx, p.Ticket, "bob")) },
		"换个账号点拒绝": func() (string, error) { return redirectOf(w.m.Deny(ctx, p.Ticket, "bob")) },
		"改过的凭证":   func() (string, error) { return redirectOf(w.m.Allow(ctx, "x"+p.Ticket, "alice")) },
		"拿句柄当凭证":  func() (string, error) { return redirectOf(w.m.Allow(ctx, p.Handle, "alice")) },
		"编出来的句柄": func() (string, error) {
			_, err := w.m.ContinueRequest(ctx, strings.Repeat("a", 64), "alice")
			return "", err
		},
		"换个密钥签的凭证": func() (string, error) {
			return redirectOf(w.sharing(func(c *mcpaccess.Config) { c.Secret = strings.Repeat("o", 32) }).m.Allow(ctx, p.Ticket, "alice"))
		},
	} {
		if target, err := call(); !errors.Is(err, mcpaccess.ErrInvalidHandle) || target != "" {
			t.Errorf("%s: %q (%v)", name, target, err)
		}
	}
	if list, _ := w.m.Connections(ctx, "bob"); len(list) != 0 {
		t.Errorf("bob 名下多了连接: %+v", list)
	}
	// 拒绝: 回程序, 什么都没记下
	target, err := redirectOf(w.m.Deny(ctx, p.Ticket, "alice"))
	if err != nil || w.callbackParams(target, webCallback).Get("error") != "access_denied" {
		t.Fatalf("拒绝: %q (%v)", target, err)
	}
	if list, _ := w.m.Connections(ctx, "alice"); len(list) != 0 || !slices.Contains(w.kinds(), audit.ConsentDenied) {
		t.Errorf("拒绝之后: %+v %v", list, w.kinds())
	}
	// 账号停用: 送回程序, 不签
	w.acc.set("alice", false, nil)
	if c := w.continueAs(p.Handle, "alice"); w.callbackParams(c.RedirectURL, webCallback).Get("error") != "access_denied" {
		t.Errorf("停用的账号: %+v", c)
	}
	if target, err := redirectOf(w.m.Allow(ctx, p.Ticket, "alice")); err != nil || w.callbackParams(target, webCallback).Get("error") != "access_denied" {
		t.Errorf("停用的账号点允许: %q (%v)", target, err)
	}
	if _, err := w.m.ContinueRequest(ctx, p.Handle, ""); err == nil {
		t.Error("空的用户编号应拒绝")
	}
}

func TestFlow_重放整组作废_宽限内交回同一组(t *testing.T) {
	w := newWorld(t)
	first := w.connect("alice", programURL, webCallback)
	_, second := w.refresh(programURL, first.RefreshToken)
	status, again := w.refresh(programURL, first.RefreshToken) // 默认开着 10 秒的宽限
	if status != http.StatusOK || again.AccessToken != second.AccessToken || again.RefreshToken != second.RefreshToken {
		t.Fatalf("宽限内再来应交回同一组: %d", status)
	}
	w.mustCaller(again.AccessToken)
	_, third := w.refresh(programURL, second.RefreshToken)
	// 下一张已经用过了: 再拿第一张来就是重放
	if status, ts := w.refresh(programURL, first.RefreshToken); status != http.StatusBadRequest || ts.Error != "invalid_grant" {
		t.Fatalf("重放: %d %q", status, ts.Error)
	}
	for _, token := range []string{first.AccessToken, second.AccessToken, third.AccessToken} {
		w.mustReject(token, mcpaccess.ErrInvalidToken, "重放之后, 整组的访问令牌")
	}
	if status, _ := w.refresh(programURL, third.RefreshToken); status != http.StatusBadRequest {
		t.Errorf("重放之后还能续: %d", status)
	}
	if !slices.Contains(w.kinds(), audit.TokenRefreshReplayDetected) {
		t.Error("重放没有事件")
	}

	strict := newWorld(t, func(c *mcpaccess.Config) { c.Lifetimes.NoRefreshReuse = true })
	one := strict.connect("alice", programURL, webCallback)
	_, two := strict.refresh(programURL, one.RefreshToken)
	if status, _ := strict.refresh(programURL, one.RefreshToken); status != http.StatusBadRequest {
		t.Errorf("关掉宽限之后, 同一张再来: %d", status)
	}
	strict.mustReject(two.AccessToken, mcpaccess.ErrInvalidToken, "关掉宽限之后的重放")
}

func TestFlow_授权码重放作废访问令牌(t *testing.T) {
	w := newWorld(t)
	p := w.prompt(authorizeQuery(programURL, webCallback), "alice")
	target, _ := redirectOf(w.m.Allow(context.Background(), p.Ticket, "alice"))
	form := codeForm(programURL, webCallback, w.callbackParams(target, webCallback).Get("code"))
	_, ts := w.post("/connect/token", form)
	w.mustCaller(ts.AccessToken)
	if status, _ := w.post("/connect/token", form); status != http.StatusBadRequest {
		t.Fatalf("授权码第二次: %d", status)
	}
	w.mustReject(ts.AccessToken, mcpaccess.ErrInvalidToken, "授权码重放之后")
}

func TestFlow_撤销接口认访问令牌(t *testing.T) {
	w := newWorld(t)
	for name, pick := range map[string]func(tokenResponse) string{
		"访问令牌":    func(ts tokenResponse) string { return ts.AccessToken },
		"refresh": func(ts tokenResponse) string { return ts.RefreshToken },
	} {
		t.Run(name, func(t *testing.T) {
			ts := w.connect("alice", programURL, webCallback, "prompt", "consent")
			if status, res := w.post("/connect/revoke", url.Values{"client_id": {desktopURL}, "token": {pick(ts)}}); status != http.StatusBadRequest || res.Error != "unauthorized_client" {
				t.Errorf("别的程序来撤销: %d %q", status, res.Error)
			}
			w.mustCaller(ts.AccessToken)
			if status, res := w.post("/connect/revoke", url.Values{"client_id": {programURL}, "token": {pick(ts)}}); status != http.StatusOK {
				t.Fatalf("撤销: %d %q", status, res.Error)
			}
			w.mustReject(ts.AccessToken, mcpaccess.ErrInvalidToken, "撤销之后")
			if status, _ := w.refresh(programURL, ts.RefreshToken); status != http.StatusBadRequest {
				t.Errorf("撤销之后还能续: %d", status)
			}
		})
	}
	if status, _ := w.post("/connect/revoke", url.Values{"client_id": {programURL}, "token": {"unknown"}}); status != http.StatusOK {
		t.Errorf("不认得的令牌照样回 200: %d", status)
	}
}
