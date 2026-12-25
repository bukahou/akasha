package mcpaccess_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/internal/sealed"
	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
	"github.com/bukahou/akasha/pkg/idp/store"
)

// staleTicket 同一个请求、同一个账号, 六分钟之前交给应用的允许凭证。
func (w *world) staleTicket(p *mcpaccess.Prompt, user account.UserID) string {
	return sealed.Seal(sealed.DeriveKey(w.cfg.Secret, "mcpaccess-allow-ticket-v1"), string(user),
		map[string]any{"h": p.Handle, "s": "read", "t": time.Now().Add(-6 * time.Minute).Unix()})
}

// 在允许页上停太久: 点允许要重新问 (不是从头来), 点拒绝照样算数。
func TestDecision_在允许页上停太久(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	p := w.prompt(authorizeQuery(programURL, webCallback), "alice")
	stale := w.staleTicket(p, "alice")
	if d, err := w.m.Allow(ctx, stale, "alice"); !errors.Is(err, mcpaccess.ErrPromptChanged) || d != nil {
		t.Fatalf("过了 5 分钟才点允许: %+v (%v), 期望 ErrPromptChanged", d, err)
	}
	if list, _ := w.m.Connections(ctx, "alice"); len(list) != 0 {
		t.Errorf("没算数的允许留下了连接: %+v", list)
	}
	// 用句柄重新问, 这次的凭证能用
	again := w.continueAs(p.Handle, "alice")
	if again.Prompt == nil {
		t.Fatalf("应重新问: %+v", again)
	}
	if target, err := redirectOf(w.m.Allow(ctx, again.Prompt.Ticket, "alice")); err != nil || w.callbackParams(target, webCallback).Get("code") == "" {
		t.Errorf("重新问之后点允许: %q (%v)", target, err)
	}

	p = w.prompt(authorizeQuery(programURL, webCallback, "scope", "write"), "bob")
	if target, err := redirectOf(w.m.Deny(ctx, w.staleTicket(p, "bob"), "bob")); err != nil || w.callbackParams(target, webCallback).Get("error") != "access_denied" {
		t.Errorf("过了 5 分钟才点拒绝: %q (%v)", target, err)
	}
	if _, err := w.m.Deny(ctx, w.staleTicket(p, "bob"), "alice"); !errors.Is(err, mcpaccess.ErrInvalidHandle) {
		t.Errorf("别人的旧凭证: %v", err)
	}
}

// leavingRecords 记下允许的前一刻, 账号注销了 (先停用, 再删干净)。
type leavingRecords struct {
	store.MCPRecords
	leave func()
}

func (r leavingRecords) InsertNamed(ctx context.Context, rec *consent.Record, name string) error {
	r.leave()
	return r.MCPRecords.InsertNamed(ctx, rec, name)
}

// 注销夹在「核对账号」与「记下允许」之间: 不签授权码, 记下的那一行也不能一直管用 —— 编号以后给了别人的话, 程序再来连接就不会问那个人。
func TestAllow_同时注销(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	leaving := w.sharing(func(c *mcpaccess.Config) {
		c.Records = leavingRecords{c.Records, func() {
			w.acc.set("alice", false, nil)
			if err := w.m.EraseUser(ctx, "alice"); err != nil {
				t.Error(err)
			}
		}}
	})
	p := leaving.prompt(authorizeQuery(programURL, webCallback), "alice")
	target, err := redirectOf(leaving.m.Allow(ctx, p.Ticket, "alice"))
	if err != nil || leaving.callbackParams(target, webCallback).Get("error") != "access_denied" {
		t.Fatalf("应把 access_denied 送回程序: %q (%v)", target, err)
	}
	w.acc.set("alice", true, nil) // 同一个编号给了新用户
	if list, _ := w.m.Connections(ctx, "alice"); len(list) != 0 {
		t.Errorf("新用户名下已经有连接: %+v", list)
	}
	if c := w.continueAs(w.parkedHandle(authorizeQuery(programURL, webCallback)), "alice"); c.Prompt == nil {
		t.Errorf("没有问新用户就放行了: %+v", c)
	}
}

// 记下允许之后查不出账号能不能用: 不签授权码, 不当成账号没了。
func TestAllow_记下之后查不出账号(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	down := errors.New("数据库断了")
	flaky := w.sharing(func(c *mcpaccess.Config) {
		c.Records = leavingRecords{c.Records, func() { w.acc.set("alice", false, down) }}
	})
	p := flaky.prompt(authorizeQuery(programURL, webCallback), "alice")
	if d, err := flaky.m.Allow(ctx, p.Ticket, "alice"); !errors.Is(err, down) || d != nil {
		t.Errorf("%+v (%v), 期望原样交回存储的错误", d, err)
	}
	if slices.Contains(w.kinds(), audit.ConsentRevoked) {
		t.Errorf("只是查不出来, 却把刚给的允许收回了: %v", w.kinds())
	}
}

// 断开一个没有的程序 (编号传错了, 或重复点了一次): 不是错误, 但什么都没发生, 不能留下一条「已撤销」。
func TestDisconnect_没有这个程序(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	ts := w.connect("alice", programURL, webCallback)
	revoked := func() (n int) {
		for _, k := range w.kinds() {
			if k == audit.ConsentRevoked {
				n++
			}
		}
		return n
	}
	for _, id := range []string{"client.example.test", "Claude 助手", "", programURL + "/"} {
		if err := w.m.Disconnect(ctx, "alice", id); err != nil || revoked() != 0 {
			t.Errorf("断开 %q: %v, 事件 %d 条", id, err, revoked())
		}
	}
	w.mustCaller(ts.AccessToken)
	for range 2 {
		if err := w.m.Disconnect(ctx, "alice", programURL); err != nil {
			t.Fatal(err)
		}
	}
	w.mustReject(ts.AccessToken, mcpaccess.ErrInvalidToken, "断开之后")
	if revoked() != 1 {
		t.Errorf("断开一次、重复点一次: 事件 %d 条, 期望 1", revoked())
	}
}

// lastStepFails 收回同意之后的那一次作废出错 (前一次照常)。
type lastStepFails struct {
	store.MCPRecords
	calls *int
}

func (r lastStepFails) ExpireGrant(ctx context.Context, u account.UserID, client, resource string, at time.Time) (int64, error) {
	if *r.calls++; *r.calls == 2 {
		return 0, errors.New("数据库断了")
	}
	return r.MCPRecords.ExpireGrant(ctx, u, client, resource, at)
}

// 断开的最后一步出错: 返回错误, 但同意已经收回了, 要有事件 (再来一次时没有同意可收, 那一次不会有)。
func TestDisconnect_最后一步出错(t *testing.T) {
	ctx := context.Background()
	calls := 0
	w := newWorld(t, func(c *mcpaccess.Config) { c.Records = lastStepFails{c.Records, &calls} })
	ts := w.connect("alice", programURL, webCallback)
	if err := w.m.Disconnect(ctx, "alice", programURL); err == nil {
		t.Fatal("最后一步没做成, 应返回错误")
	}
	if !slices.Contains(w.kinds(), audit.ConsentRevoked) {
		t.Errorf("同意已经收回, 却没有事件: %v", w.kinds())
	}
	w.mustReject(ts.AccessToken, mcpaccess.ErrInvalidToken, "断开之后")
	if err := w.m.Disconnect(ctx, "alice", programURL); err != nil {
		t.Errorf("对同一个编号再来一次: %v", err)
	}
	if status, _ := w.refresh(programURL, ts.RefreshToken); status != http.StatusBadRequest {
		t.Errorf("断开之后续期: %d", status)
	}
}

// issuingMeanwhile 收回同意的前一刻, 程序借着还有效的同意又换到了一张令牌。
type issuingMeanwhile struct {
	store.MCPRecords
	issue *func()
}

func (r issuingMeanwhile) RevokeActive(ctx context.Context, u account.UserID, client, resource string, at time.Time) ([]int64, error) {
	if issue := *r.issue; issue != nil {
		*r.issue = nil
		issue()
	}
	return r.MCPRecords.RevokeActive(ctx, u, client, resource, at)
}

// 断开全部的最后一步出错, 而那之前程序又换到了一张令牌: 再调一次时这个程序已经不在还管用的允许里, 也要把那一张收掉才能返回成功。
func TestDisconnectAll_最后一步出错再来一次(t *testing.T) {
	ctx := context.Background()
	calls, issue := 0, func() {}
	w := newWorld(t, func(c *mcpaccess.Config) {
		c.Records = issuingMeanwhile{lastStepFails{failingExpireUser{c.Records, &calls}, &calls}, &issue}
	})
	w.connect("alice", programURL, webCallback)
	var late tokenResponse
	issue = func() {
		c := w.continueAs(w.parkedHandle(authorizeQuery(programURL, webCallback)), "alice")
		if c.RedirectURL == "" {
			t.Fatal("同意还在, 不该再问")
		}
		_, late = w.post("/connect/token", codeForm(programURL, webCallback, w.callbackParams(c.RedirectURL, webCallback).Get("code")))
	}
	if err := w.m.DisconnectAll(ctx, "alice"); err == nil {
		t.Fatal("最后一步没做成, 应返回错误")
	}
	w.mustCaller(late.AccessToken) // 没断干净的正是这一张
	if err := w.m.DisconnectAll(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	w.mustReject(late.AccessToken, mcpaccess.ErrInvalidToken, "断开全部返回成功之后")
	if status, _ := w.refresh(programURL, late.RefreshToken); status != http.StatusBadRequest {
		t.Errorf("断开全部返回成功之后续期: %d", status)
	}
}

// failingExpireUser 同一回里数据库还没恢复: 作废整个用户的那一步也出错 (下一回照常)。
type failingExpireUser struct {
	store.MCPRecords
	calls *int
}

func (r failingExpireUser) ExpireUser(ctx context.Context, u account.UserID, at time.Time) (int64, error) {
	if *r.calls == 2 {
		*r.calls++
		return 0, errors.New("数据库断了")
	}
	return r.MCPRecords.ExpireUser(ctx, u, at)
}

// canceledAccounts 请求已经取消时查不出账号 (存在数据库里的账号就是这样)。
type canceledAccounts struct{ mcpaccess.Accounts }

func (a canceledAccounts) AccountUsable(ctx context.Context, id account.UserID) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return a.Accounts.AccountUsable(ctx, id)
}

// closingRecords 记下允许的那条语句做完了, 回话还没到, 用户就关掉了页面: 请求取消时数据库驱动交回错误, 那一行却在。
type closingRecords struct {
	store.MCPRecords
	closePage func()
}

func (r closingRecords) InsertNamed(ctx context.Context, rec *consent.Record, name string) error {
	if err := r.MCPRecords.InsertNamed(ctx, rec, name); err != nil {
		return err
	}
	r.closePage()
	return ctx.Err()
}

// 记下允许的同时账号注销, 用户又正好关掉了页面 (在记下之前或之后): 照样要把刚记下的收回。
func TestAllow_同时注销又关掉页面(t *testing.T) {
	for name, closeAfter := range map[string]bool{"记下之前关": false, "记下之后关": true} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			ctx, closePage := context.WithCancel(context.Background())
			defer closePage()
			leaving := w.sharing(func(c *mcpaccess.Config) {
				c.Accounts = canceledAccounts{c.Accounts}
				inner := c.Records
				if closeAfter {
					inner = closingRecords{inner, closePage}
				}
				c.Records = leavingRecords{inner, func() {
					w.acc.set("alice", false, nil)
					if err := w.m.EraseUser(ctx, "alice"); err != nil {
						t.Error(err)
					}
					if !closeAfter {
						closePage()
					}
				}}
			})
			p := leaving.prompt(authorizeQuery(programURL, webCallback), "alice")
			if d, err := leaving.m.Allow(ctx, p.Ticket, "alice"); err == nil && leaving.callbackParams(d.RedirectURL, webCallback).Get("code") != "" {
				t.Errorf("账号没了却签了授权码: %+v", d)
			}
			w.acc.set("alice", true, nil) // 同一个编号给了新用户
			if list, _ := w.m.Connections(context.Background(), "alice"); len(list) != 0 {
				t.Errorf("新用户名下已经有连接: %+v", list)
			}
		})
	}
}
