package localaccount_test

import (
	"context"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// looseEmails 应用的表按忽略大小写与重音的排序规则找人 (MySQL 8 的默认)。echo 为 true 时交回的是查询的写法, 不是存着的值
// (应用只查出编号, 把查询的值填回去)。
type looseEmails struct {
	*directory
	echo bool
}

var looseFold = strings.NewReplacer("à", "a", "á", "a", "é", "e")

func (s looseEmails) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (account.UserID, localaccount.IdentifierInfo, bool, error) {
	fold := func(v string) string { return looseFold.Replace(strings.ToLower(v)) }
	for _, stored := range s.directory.allIdentifiers() {
		if stored.Kind != id.Kind || fold(stored.Value) != fold(id.Value) {
			continue
		}
		uid, info, found, err := s.directory.FindByIdentifier(ctx, localaccount.Identifier{Kind: id.Kind, Value: stored.Value})
		if found && s.echo {
			info.Value = id.Value
		}
		return uid, info, found, err
	}
	return s.directory.FindByIdentifier(ctx, id)
}

func looseHarness(t *testing.T, echo bool) *harness {
	return newHarness(t, func(c *localaccount.Config) {
		c.Identifiers = looseEmails{directory: c.Identifiers.(*directory), echo: echo}
	})
}

// 申请找回时邮箱的大小写与存的不同: 码寄到存的地址, 照样用得上 (手机键盘常把首字母变成大写)。
func TestRecovery_换大小写申请也能完成(t *testing.T) {
	const fresh = "the owner's new passphrase"
	for _, c := range []struct{ stored, asked, completed string }{
		{"alice@example.com", "Alice@example.com", "Alice@example.com"},
		{"alice@example.com", "ALICE@example.com", "alice@example.com"},
		{"Alice@example.com", "alice@example.com", "alice@example.com"},
	} {
		for _, echo := range []bool{false, true} {
			h := looseHarness(t, echo)
			id := h.user("alice", c.stored, strongPassword)
			if err := h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: c.asked}); err != nil {
				t.Fatal(err)
			}
			h.wait()
			sent := h.box.last(t, c.stored) // 寄给存着的地址
			step, err := h.recover(c.completed, sent.Code, fresh)
			if err != nil {
				t.Errorf("存 %s、申请 %s、完成 %s (echo=%v): %v", c.stored, c.asked, c.completed, echo, err)
				continue
			}
			mustDone(t, step, err, id)
		}
	}
}

// 形近的邮箱 (重音不同, 是另一个人的信箱) 找得到人: 码不寄到申请的写法那里, 只寄到账号存着的地址 ——
// 不论应用交回的是存着的值, 还是把查询的写法原样填了回来。
func TestRecovery_形近的邮箱收不到别人的找回码(t *testing.T) {
	ctx := context.Background()
	const lookalike = "àlice@example.com"
	for _, echo := range []bool{false, true} {
		h := looseHarness(t, echo)
		id := h.user("alice", "alice@example.com", strongPassword)
		if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: lookalike}); err != nil {
			t.Fatal(err)
		}
		h.wait()
		for _, m := range h.box.all() {
			if m.To != "alice@example.com" {
				t.Fatalf("echo=%v: 找回码寄到了 %s", echo, m.To)
			}
		}
		// 码记着的地址与账号此刻存着的比, 不与交回的比: 地址换了之后, 之前寄出去的码作废
		code := h.box.last(t, "alice@example.com").Code
		if err := h.dir.SaveIdentifier(ctx, id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "Alice@example.com", Verified: true}); err != nil {
			t.Fatal(err)
		}
		_, err := h.recover("alice@example.com", code, "the owner's new passphrase")
		wantCode(t, err, localaccount.CodeInvalidCode)
		if !h.ev.has(audit.RecoveryAddressChanged) {
			t.Errorf("echo=%v: 没有留下「地址换了」的事件", echo)
		}
	}
}

// 应用交回「已验证」、而账号其实没有已验证的邮箱: 什么都不寄, 也完成不了。
func TestRecovery_账号没有已验证的邮箱时不寄(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Identifiers = claimsVerified{c.Identifiers.(*directory)} })
	id := h.dir.add("alice", "alice@example.com", false, "")
	h.dir.setPassword(id, localaccount.PasswordRecord{Hash: "$2a$04$abcdefghijklmnopqrstuuWv0m9lJ7s0m9lJ7s0m9lJ7s0m9lJ7sO"})
	if err := h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: "alice@example.com"}); err != nil {
		t.Fatal(err)
	}
	h.wait()
	if msgs := h.box.all(); len(msgs) != 0 {
		t.Fatalf("寄到了没验证过的地址: %d 封", len(msgs))
	}
}

// claimsVerified 按没验证过的邮箱也找得到人, 还说它验证过了。
type claimsVerified struct{ *directory }

func (s claimsVerified) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (account.UserID, localaccount.IdentifierInfo, bool, error) {
	ids, err := s.directory.FindUsersByUnverifiedEmail(ctx, id.Value)
	if err != nil || len(ids) != 1 {
		return "", localaccount.IdentifierInfo{}, false, err
	}
	return ids[0], localaccount.IdentifierInfo{Kind: id.Kind, Value: id.Value, Verified: true}, true, nil
}
