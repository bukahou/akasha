package localaccount_test

import (
	"context"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// looseEmails 应用的表按忽略大小写与重音的排序规则找人 (MySQL 8 的默认)。
type looseEmails struct{ *directory }

var looseFold = strings.NewReplacer("à", "a", "á", "a", "é", "e")

func (s looseEmails) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (localaccount.IdentifierOwner, bool, error) {
	fold := func(v string) string { return looseFold.Replace(strings.ToLower(v)) }
	for _, stored := range s.directory.allIdentifiers() {
		if stored.Kind != id.Kind || fold(stored.Value) != fold(id.Value) {
			continue
		}
		return s.directory.FindByIdentifier(ctx, localaccount.Identifier{Kind: id.Kind, Value: stored.Value})
	}
	return s.directory.FindByIdentifier(ctx, id)
}

func looseHarness(t *testing.T) *harness {
	return newHarness(t, func(c *localaccount.Config) {
		c.Identifiers = looseEmails{c.Identifiers.(*directory)}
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
		h := looseHarness(t)
		id := h.user("alice", c.stored, strongPassword)
		if err := h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: c.asked}); err != nil {
			t.Fatal(err)
		}
		h.wait()
		sent := h.box.last(t, c.stored) // 寄给存着的地址
		step, err := h.recover(c.completed, sent.Code, fresh)
		if err != nil {
			t.Errorf("存 %s、申请 %s、完成 %s: %v", c.stored, c.asked, c.completed, err)
			continue
		}
		mustDone(t, step, err, id)
	}
}

// 形近的邮箱 (重音不同, 是另一个人的信箱) 找得到人: 码不寄到申请的写法那里, 只寄到账号存着的地址。
func TestRecovery_形近的邮箱收不到别人的找回码(t *testing.T) {
	ctx := context.Background()
	const lookalike = "àlice@example.com"
	h := looseHarness(t)
	id := h.user("alice", "alice@example.com", strongPassword)
	if err := h.a.Recovery.Start(ctx, localaccount.RecoveryStart{Address: lookalike}); err != nil {
		t.Fatal(err)
	}
	h.wait()
	for _, m := range h.box.all() {
		if m.To != "alice@example.com" {
			t.Fatalf("找回码寄到了 %s", m.To)
		}
	}
	// 码记着的地址与账号此刻存着的比: 地址换了之后, 之前寄出去的码作废
	code := h.box.last(t, "alice@example.com").Code
	if err := h.dir.SaveIdentifier(ctx, id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "Alice@example.com", Verified: true}); err != nil {
		t.Fatal(err)
	}
	_, err := h.recover("alice@example.com", code, "the owner's new passphrase")
	wantCode(t, err, localaccount.CodeInvalidCode)
	if !h.ev.has(audit.RecoveryAddressChanged) {
		t.Error("没有留下「地址换了」的事件")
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

func (s claimsVerified) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (localaccount.IdentifierOwner, bool, error) {
	ids, err := s.directory.FindUsersByUnverifiedEmail(ctx, id.Value)
	if err != nil || len(ids) != 1 {
		return localaccount.IdentifierOwner{}, false, err
	}
	return localaccount.IdentifierOwner{UserID: ids[0], Verified: true}, true, nil
}

// anyEmail 按账号的任何一个邮箱都找得到人, 如实说明验证过没有。
type anyEmail struct{ *directory }

func (s anyEmail) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (localaccount.IdentifierOwner, bool, error) {
	owner, found, err := s.directory.FindByIdentifier(ctx, id)
	if err != nil || found {
		return owner, found, err
	}
	ids, err := s.directory.FindUsersByUnverifiedEmail(ctx, id.Value)
	if err != nil || len(ids) != 1 {
		return localaccount.IdentifierOwner{}, false, err
	}
	return localaccount.IdentifierOwner{UserID: ids[0]}, true, nil
}

// 找到人靠的是一个没验证过的邮箱 (账号另有验证过的): 不当成这个账号的找回, 也不给它完成。
func TestRecovery_没验证过的邮箱不算找到(t *testing.T) {
	h := newHarness(t, func(c *localaccount.Config) { c.Identifiers = anyEmail{c.Identifiers.(*directory)} })
	id := h.user("alice", "alice@example.com", strongPassword)
	h.dir.addIdentifier(id, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: "pending@example.com"})
	start := func(address string) int {
		if err := h.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: address}); err != nil {
			t.Fatal(err)
		}
		h.wait()
		return len(h.box.all())
	}
	if n := start("pending@example.com"); n != 0 {
		t.Fatalf("凭没验证过的邮箱寄出了 %d 封找回信", n)
	}
	if n := start("alice@example.com"); n != 1 {
		t.Fatalf("对照: 验证过的邮箱应寄出 1 封, 得到 %d", n)
	}
	_, err := h.recover("pending@example.com", h.box.last(t, "alice@example.com").Code, "the owner's new passphrase")
	wantCode(t, err, localaccount.CodeInvalidCode)
}
