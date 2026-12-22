package localaccount_test

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

const linkPage = "https://app.example.com/recover?token="

func withLinks(c *localaccount.Config) {
	c.RecoveryLink = func(token localaccount.RecoveryLinkToken) string { return linkPage + string(token) }
}

func linkToken(t *testing.T, m messages.Message) localaccount.RecoveryLinkToken {
	t.Helper()
	token, ok := strings.CutPrefix(m.Link, linkPage)
	if !ok || len(token) < 22 || !strings.Contains(m.Text, m.Link) {
		t.Fatalf("信里没有链接: %q\n%s", m.Link, m.Text)
	}
	return localaccount.RecoveryLinkToken(token)
}

func (h *harness) recoverByLink(token localaccount.RecoveryLinkToken, password string) (*localaccount.Step, error) {
	return h.a.Recovery.Complete(context.Background(), localaccount.RecoveryCompletion{Link: token, NewPassword: password})
}

// lastRecovery 最近一封找回信 (之后可能还有别的通知)。
func (h *harness) lastRecovery() messages.Message {
	h.t.Helper()
	msgs := h.box.all()
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Purpose == messages.PurposeRecoverPassword {
			return msgs[i]
		}
	}
	h.t.Fatal("没有找回信")
	return messages.Message{}
}

// mailedLink 申请一次, 取信里的链接。
func (h *harness) mailedLink(address string) localaccount.RecoveryLinkToken {
	h.t.Helper()
	h.startRecovery(address)
	return linkToken(h.t, h.box.last(h.t, address))
}

// 新设备 (没有凭据): 账号被锁、名额被用光、码被试废, 凭信箱里的链接照样换得了口令、登得进去。
func TestRecoveryLink_别人堵不住(t *testing.T) {
	h := newHarness(t, withDevices, withLinks)
	id := h.user("alice", aliceMail, strongPassword)
	h.exhaustCodes(aliceMail)
	h.exhaustSends(aliceMail)
	h.lockAccount("alice")
	wantCode(t, h.startOn("", aliceMail), localaccount.CodeThrottled)
	step, err := h.recoverByLink(linkToken(t, h.box.last(t, aliceMail)), freshPassword)
	mustDone(t, step, err, id)
	if _, err := h.signInOn(step.Device, "alice", freshPassword); err != nil {
		t.Errorf("换完之后登录: %v", err)
	}
}

// 每封信的链接各自独立: 后发的不顶掉先发的。用掉一个 (口令换了), 别的连同它自己都作废。
func TestRecoveryLink_各自独立_用过就作废(t *testing.T) {
	h := newHarness(t, withLinks)
	id := h.user("alice", aliceMail, strongPassword)
	var links []localaccount.RecoveryLinkToken
	for range 3 {
		links = append(links, h.mailedLink(aliceMail))
		h.clk.advance(5 * time.Minute)
	}
	step, err := h.recoverByLink(links[0], freshPassword)
	mustDone(t, step, err, id)
	for i, link := range links {
		if _, err := h.recoverByLink(link, "yet another passphrase"); localaccount.CodeOf(err) != localaccount.CodeInvalidCode {
			t.Errorf("第 %d 个链接还能用: %v", i+1, err)
		}
	}
	if !h.ev.has(audit.PasswordStaleCredentialRejected) {
		t.Error("旧链接被拒应留痕")
	}
}

// 用掉的那一个靠认领作废, 不只靠口令换过: 认领之后写口令没成的, 再拿来也不认。
func TestRecoveryLink_认领过的不能再用(t *testing.T) {
	h := newHarness(t, withLinks)
	h.user("alice", aliceMail, strongPassword)
	link := h.mailedLink(aliceMail)
	h.dir.failSave = true
	_, err := h.recoverByLink(link, freshPassword)
	wantCode(t, err, localaccount.CodeLookupUnavailable)
	h.dir.failSave = false
	_, err = h.recoverByLink(link, freshPassword)
	wantCode(t, err, localaccount.CodeInvalidCode)
}

// 作废的几种: 过了 24 小时、口令在别处改了、邮箱换了; 停用的账号不给用, 但不把链接用掉。
func TestRecoveryLink_什么时候作废(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		change func(h *harness)
		want   localaccount.Code
	}{
		"差一分钟到 24 小时": {func(h *harness) { h.clk.advance(24*time.Hour - time.Minute) }, ""},
		"过了 24 小时":    {func(h *harness) { h.clk.advance(24 * time.Hour) }, localaccount.CodeInvalidCode},
		"口令改了": {func(h *harness) {
			if _, err := h.change("u-1", strongPassword, "changed elsewhere", ""); err != nil {
				t.Fatal(err)
			}
		}, localaccount.CodeInvalidCode},
		"邮箱换了": {func(h *harness) {
			_ = h.dir.SaveIdentifier(ctx, "u-1", localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "new@example.org", Verified: true})
		}, localaccount.CodeInvalidCode},
		"账号停用了": {func(h *harness) { h.dir.setEnabled("u-1", false) }, localaccount.CodeAccountDisabled},
	} {
		h := newHarness(t, withLinks)
		h.user("alice", aliceMail, strongPassword)
		link := h.mailedLink(aliceMail)
		c.change(h)
		if _, err := h.recoverByLink(link, freshPassword); localaccount.CodeOf(err) != c.want {
			t.Errorf("%s: %v, 期望 %q", name, err, c.want)
		}
		if c.want == localaccount.CodeAccountDisabled {
			h.dir.setEnabled("u-1", true)
			if _, err := h.recoverByLink(link, freshPassword); err != nil {
				t.Errorf("恢复之后链接应还能用: %v", err)
			}
		}
	}
}

// 不合格的新口令 (太短、泄露过、与自己的用户名相同) 不把链接用掉。
func TestRecoveryLink_不合格的新口令不消耗(t *testing.T) {
	h := newHarness(t, withLinks, func(c *localaccount.Config) {
		c.Policy.Password.Breach, c.Policy.Password.RejectBreached = &leakedPrefix{}, true
	})
	id := h.user("alice.the.builder", aliceMail, strongPassword)
	link := h.mailedLink(aliceMail)
	for _, bad := range []string{"short", "leaked passphrase", "alice.the.builder"} {
		_, err := h.recoverByLink(link, bad)
		wantCode(t, err, localaccount.CodePasswordRejected)
	}
	step, err := h.recoverByLink(link, freshPassword)
	mustDone(t, step, err, id)
}

// 来源被限时, 对的链接照样通过; 不对的回「码无效」并计进来源维度, 不像样的不去查库。
func TestRecoveryLink_来源维度(t *testing.T) {
	calls := &callCounter{}
	h := newHarness(t, withLinks, func(c *localaccount.Config) { c.Codes = countedCodes{c.Codes, calls} })
	id := h.user("alice", aliceMail, strongPassword)
	link := h.mailedLink(aliceMail)
	wrong := localaccount.RecoveryLinkToken(strings.Repeat("A", len(link)))
	calls.take()
	for i, bad := range []localaccount.RecoveryLinkToken{wrong, "junk", localaccount.RecoveryLinkToken(strings.Repeat("!", len(link)))} {
		_, err := h.recoverByLink(bad, freshPassword)
		wantCode(t, err, localaccount.CodeInvalidCode)
		if n := h.loginCount(localaccount.CounterLoginSource, h.source); n != i+1 {
			t.Errorf("第 %d 次: 来源维度计了 %d 次", i+1, n)
		}
	}
	if n := calls.take(); n != 1 {
		t.Errorf("三次里只有第一次像样: 查了 %d 次库", n)
	}
	for range h.a.ThrottleRules().SourceThreshold {
		_, err := h.recoverByLink(wrong, freshPassword)
		wantCode(t, err, localaccount.CodeInvalidCode)
	}
	_, err := h.signIn("alice", strongPassword)
	wantCode(t, err, localaccount.CodeThrottled)
	step, err := h.recoverByLink(link, freshPassword)
	mustDone(t, step, err, id)
}

// 应用拼出来的地址不合规则: 照常发信、只放码, 留一个不带随机串的事件。本机可以 http。
func TestRecoveryLink_拼出来的地址要合规则(t *testing.T) {
	var given string
	for page, ok := range map[string]bool{
		"https://app.example.com/r?t=": true, "https://app.example.com/r#t=": true, "http://localhost:8080/r?t=": true,
		"http://127.0.0.1/r?t=": true, "http://[::1]:8080/r?t=": true,
		"http://app.example.com/r?t=": false, "/r?t=": false, "app.example.com/r?t=": false, "ftp://app.example.com/": false,
		"https://user:pw@app.example.com/?t=": false, "https:///r?t=": false, "https://app.example.com/%zz?t=": false, "": false,
	} {
		h := newHarness(t, func(c *localaccount.Config) {
			c.RecoveryLink = func(token localaccount.RecoveryLinkToken) string { given = string(token); return page + given }
		})
		id := h.user("alice", aliceMail, strongPassword)
		code := h.startRecovery(aliceMail)
		m := h.box.last(t, aliceMail)
		ev, flagged := h.ev.find(audit.RecoveryLinkInvalid)
		if (m.Link != "") != ok || flagged == ok || (m.LinkValidFor != 0) != ok || strings.Contains(m.Text, given) != ok {
			t.Errorf("%q: 链接 %q, 事件 %v", page, m.Link, flagged)
		}
		if flagged && (ev.UserID != id || ev.Detail == "" || strings.Contains(fmt.Sprintf("%+v", ev), given)) {
			t.Errorf("%q: 事件 %+v", page, ev)
		}
		step, err := h.recover(aliceMail, code, freshPassword)
		mustDone(t, step, err, id)
	}
	h := newHarness(t, func(c *localaccount.Config) {
		c.RecoveryLink = func(localaccount.RecoveryLinkToken) string { return "https://app.example.com/recover" }
	})
	h.user("alice", aliceMail, strongPassword)
	h.startRecovery(aliceMail)
	if m := h.box.last(t, aliceMail); m.Link != "" || !h.ev.has(audit.RecoveryLinkInvalid) {
		t.Errorf("没有带上随机串的地址应当没有链接: %q", m.Link)
	}
}

// 没配 RecoveryLink: 与原来一样, 信里只有码, 也不多写一行。
func TestRecoveryLink_没配(t *testing.T) {
	saved := &savedCodes{}
	h := newHarness(t, func(c *localaccount.Config) { saved.CodeStore, c.Codes = c.Codes, saved })
	h.user("alice", aliceMail, strongPassword)
	h.startRecovery(aliceMail)
	if m := h.box.last(t, aliceMail); m.Link != "" || m.LinkValidFor != 0 || strings.Contains(m.Text, "http") || len(saved.recs) != 1 || h.ev.has(audit.RecoveryLinkInvalid) {
		t.Errorf("%+v, 写了 %d 行", m, len(saved.recs))
	}
}

// 三种语言的信: 链接在前、码在后, 各自写明多久有效。
func TestRecoveryLink_信的写法(t *testing.T) {
	for locale, want := range map[string][2]string{"zh-CN": {"24 小时", "10 分钟"}, "ja": {"24 時間", "10 分"}, "en": {"24 hours", "10 minutes"}} {
		h := newHarness(t, withLinks, func(c *localaccount.Config) { c.DefaultLocale = locale })
		h.user("alice", aliceMail, strongPassword)
		h.startRecovery(aliceMail)
		m := h.box.last(t, aliceMail)
		link, day, code, minutes := strings.Index(m.Text, m.Link), strings.Index(m.Text, want[0]), strings.Index(m.Text, m.Code), strings.LastIndex(m.Text, want[1])
		if link < 0 || link > day || day > code || code > minutes {
			t.Errorf("%s: 次序或有效期不对 (%d %d %d %d)\n%s", locale, link, day, code, minutes, m.Text)
		}
	}
}

// 随机串只在给本人的那封信里出现: 事件里没有, 请求打印出来是占位文字。
func TestRecoveryLink_不露在别处(t *testing.T) {
	h := newHarness(t, withLinks)
	h.user("alice", aliceMail, strongPassword)
	link := h.mailedLink(aliceMail)
	if _, err := h.recoverByLink(link, freshPassword); err != nil {
		t.Fatal(err)
	}
	_, reused := h.recoverByLink(link, freshPassword)
	req := localaccount.RecoveryCompletion{Link: link}
	var log strings.Builder
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "link", link)
	h.ev.mu.Lock()
	defer h.ev.mu.Unlock()
	printed := fmt.Sprintf("%v %+v %#v %q %s %+v %v", link, req, req, link, log.String(), h.ev.list, reused)
	if strings.Contains(printed, string(link)) || !strings.Contains(printed, "找回链接") {
		t.Error("随机串露在了打印、事件或错误里")
	}
}

// 链接有效期长, 与设定码同一个存储 (LongCodes); 6 位码照旧在 Codes。
func TestRecoveryLink_写进有效期长的存储(t *testing.T) {
	short, long := &savedCodes{}, &savedCodes{CodeStore: memstore.NewCodes()}
	h := newHarness(t, withLinks, func(c *localaccount.Config) { short.CodeStore, c.Codes, c.LongCodes = c.Codes, short, long })
	id := h.user("alice", aliceMail, strongPassword)
	link := h.mailedLink(aliceMail)
	if len(short.recs) != 1 || short.recs[0].Purpose != string(messages.PurposeRecoverPassword) || len(long.recs) != 1 || long.recs[0].Purpose == short.recs[0].Purpose {
		t.Errorf("Codes 里 %+v; LongCodes 里 %+v", short.recs, long.recs)
	}
	step, err := h.recoverByLink(link, freshPassword)
	mustDone(t, step, err, id)
}

// 随机串不对: 不去查泄露库 (可能是一次外部请求, 而这条路不因来源被限而拒绝)。
func TestRecoveryLink_不对的不查泄露库(t *testing.T) {
	leak := &leakedPrefix{}
	h := newHarness(t, withLinks, func(c *localaccount.Config) { c.Policy.Password.Breach = leak })
	h.user("alice", aliceMail, strongPassword)
	link := h.mailedLink(aliceMail)
	for _, bad := range []localaccount.RecoveryLinkToken{"junk", localaccount.RecoveryLinkToken(strings.Repeat("A", len(link)))} {
		_, err := h.recoverByLink(bad, freshPassword)
		wantCode(t, err, localaccount.CodeInvalidCode)
	}
	if n := leak.checks.Load(); n != 0 {
		t.Errorf("查了 %d 次", n)
	}
	if _, err := h.recoverByLink(link, freshPassword); err != nil || leak.checks.Load() != 1 {
		t.Errorf("对照: 对的链接查一次: %v, 共 %d 次", err, leak.checks.Load())
	}
}

// 拼地址的函数里顺手打日志, 打出来的是占位文字; 忘了取原文、直接拼进格式串时, 那封信只放码, 并有事件。
func TestRecoveryLink_拼地址时打印不出随机串(t *testing.T) {
	var log strings.Builder
	logger := slog.New(slog.NewJSONHandler(&log, nil))
	h := newHarness(t, func(c *localaccount.Config) {
		c.RecoveryLink = func(token localaccount.RecoveryLinkToken) string {
			logger.Info("x", "token", token)
			fmt.Fprintf(&log, "%v %s %q %#v %+v", token, token, token, token, struct {
				T localaccount.RecoveryLinkToken
			}{token})
			return linkPage + string(token)
		}
	})
	h.user("alice", aliceMail, strongPassword)
	if link := string(h.mailedLink(aliceMail)); strings.Contains(log.String(), link) || strings.Count(log.String(), "[找回链接]") < 5 {
		t.Errorf("打印出来的是 %s", log.String())
	}

	h = newHarness(t, func(c *localaccount.Config) {
		c.RecoveryLink = func(token localaccount.RecoveryLinkToken) string { return fmt.Sprintf("%s%s", linkPage, token) }
	})
	h.user("alice", aliceMail, strongPassword)
	h.startRecovery(aliceMail)
	if m := h.box.last(t, aliceMail); m.Link != "" || m.Code == "" || !h.ev.has(audit.RecoveryLinkInvalid) {
		t.Errorf("拼进去的是占位文字: 链接 %q", m.Link)
	}
}
