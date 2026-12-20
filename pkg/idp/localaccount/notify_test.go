package localaccount_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/i18n"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 通知矩阵 (本批涉及的几种): 策略能关的关得掉, 不可关的关不掉; 发不出去的 (没配发信、此刻不可用、账号没有已验证的邮箱)
// 发 notify.skipped; 投递失败发 email.notify_failed。
func TestNotify_能关的关得掉_不可关的关不掉(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) {
		c.Policy.Notify.Off = []messages.Notice{messages.NoticePasswordChanged}
	})
	id := h.user("alice", "alice@example.com", strongPassword)
	if _, err := h.change(id, strongPassword, "a brand new passphrase", ""); err != nil {
		t.Fatal(err)
	}
	h.wait()
	if n := len(h.box.all()); n != 0 {
		t.Fatalf("关掉的通知不该发, 发了 %d 封", n)
	}
	for _, n := range []messages.Notice{messages.NoticeRecoveryCompleted, messages.NoticeEmailChanged, messages.NoticeIdentityLinked, messages.NoticePasswordSet} {
		cfg := localaccount.Config{Users: newDirectory(), Policy: localaccount.Policy{Notify: localaccount.NotifyPolicy{Off: []messages.Notice{n}}}}
		if _, err := localaccount.NewAccounts(cfg); !errors.Is(err, localaccount.CodeMisconfigured) {
			t.Errorf("%s 不可关: %v", n, err)
		}
	}
}

func TestNotify_发不出去时留痕(t *testing.T) {
	// 账号没有已验证的邮箱
	h := newHarness(t)
	hash, _ := localaccount.HashPasswordForTest(context.Background(), h.a, strongPassword)
	id := h.dir.add("alice", "alice@example.com", false, hash)
	if _, err := h.change(id, strongPassword, "a brand new passphrase", ""); err != nil {
		t.Fatal(err)
	}
	h.wait()
	if ev, ok := h.ev.find(audit.NotifySkipped); !ok || ev.Reason != string(messages.NoticePasswordChanged) || len(h.box.all()) != 0 {
		t.Fatalf("没有已验证的邮箱: %+v (发了 %d 封)", ev, len(h.box.all()))
	}
	// 没配发信: 改口令照样成功, 通知留痕
	none := newHarness(t, func(c *localaccount.Config) { c.Messages = nil })
	nid := none.user("alice", "alice@example.com", strongPassword)
	if _, err := none.change(nid, strongPassword, "a brand new passphrase", ""); err != nil {
		t.Fatal(err)
	}
	if !none.ev.has(audit.NotifySkipped) {
		t.Fatal("没配发信: 应发 notify.skipped")
	}
	// 发信此刻不可用
	down := newHarness(t)
	did := down.user("alice", "alice@example.com", strongPassword)
	down.box.down = true
	if _, err := down.change(did, strongPassword, "a brand new passphrase", ""); err != nil {
		t.Fatal(err)
	}
	if !down.ev.has(audit.NotifySkipped) {
		t.Fatal("发信不可用: 应发 notify.skipped")
	}
	// 投递失败
	fail := newHarness(t)
	fid := fail.user("alice", "alice@example.com", strongPassword)
	fail.box.fail = true
	if _, err := fail.change(fid, strongPassword, "a brand new passphrase", ""); err != nil {
		t.Fatal(err)
	}
	fail.wait()
	if ev, ok := fail.ev.find(audit.EmailNotifyFailed); !ok || ev.Reason != string(messages.NoticePasswordChanged) || ev.UserID != fid {
		t.Fatalf("投递失败: %+v", ev)
	}
}

// 语言: 应用给的语言协商成支持的一种 (zh → zh-CN); 没给时用 DefaultLocale; 模板可以带部署者信息。
func TestNotify_语言与模板(t *testing.T) {
	cat, err := messages.DefaultCatalog(messages.CatalogOptions{Operator: i18n.Operator{Name: "Example"}})
	if err != nil {
		t.Fatal(err)
	}
	var lang string
	h := newHarness(t, func(c *localaccount.Config) {
		c.Templates, c.DefaultLocale = cat, "ja"
		c.Locale = func(context.Context) string { return lang }
	})
	ctx := context.Background()
	lang = "zh"
	if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "bob", Email: "bob@example.com"}); err != nil {
		t.Fatal(err)
	}
	h.wait()
	m := h.box.last(t, "bob@example.com")
	if m.Locale != "zh-CN" || !strings.HasPrefix(m.Subject, "[Example] ") || !strings.Contains(m.Text, "验证码") || m.Channel != messages.ChannelEmail {
		t.Fatalf("zh 应协商成 zh-CN、带部署者名称: %+v", m)
	}
	lang = ""
	h.clk.advance(61 * time.Second)
	if err := h.a.Registration.Start(ctx, localaccount.RegistrationStart{Username: "bob", Email: "bob@example.com"}); err != nil {
		t.Fatal(err)
	}
	h.wait()
	if m := h.box.last(t, "bob@example.com"); m.Locale != "ja" {
		t.Fatalf("没给语言时用 DefaultLocale: %+v", m)
	}
	cfg := localaccount.Config{Users: newDirectory(), Messages: &inbox{}, DefaultLocale: "fr"}
	if _, err := localaccount.NewAccounts(cfg); !errors.Is(err, localaccount.CodeMisconfigured) {
		t.Fatalf("不支持的 DefaultLocale: %v", err)
	}
}
