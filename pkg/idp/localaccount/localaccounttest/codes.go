package localaccounttest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// RunCodeStore 码存储的契约。哈希用 32 字节 (与 HMAC-SHA256 同长: 定长的二进制列会补零, 短串比较会误报)。
func RunCodeStore(t *testing.T, factory func(t *testing.T) localaccount.CodeStore) {
	t.Helper()
	run(t, codeCases, func(t *testing.T, _ *Clock) localaccount.CodeStore { return factory(t) })
}

func codeHash(s string) []byte { sum := sha256.Sum256([]byte("localaccounttest:" + s)); return sum[:] }

func codeRec(purpose, subject string) localaccount.CodeRecord {
	return localaccount.CodeRecord{Purpose: purpose, Subject: subject, Payload: "payload", ExpiresAt: Base.Add(10 * time.Minute)}
}

const reg = "register"

var codeCases = []storeCase[localaccount.CodeStore]{
	{"没有时 found 为 false 且无错", func(ctx context.Context, s localaccount.CodeStore, _ *Clock) error {
		if _, _, found, err := s.FindPendingCode(ctx, reg, "a@example.com"); found || err != nil {
			return failf("得到 found=%v err=%v", found, err)
		}
		return nil
	}},
	{"Issue 之后 FindPending 原样返回记录与哈希", func(ctx context.Context, s localaccount.CodeStore, _ *Clock) error {
		want := codeRec(reg, "a@example.com")
		id, err := s.IssueCode(ctx, want, codeHash("1"))
		if err != nil || id == "" {
			return failf("Issue 应返回非空编号: (%q, %v)", id, err)
		}
		got, hash, found, err := s.FindPendingCode(ctx, reg, "a@example.com")
		if err != nil || !found || got.ID != id || got.Purpose != reg || got.Subject != want.Subject || got.Payload != want.Payload || got.Attempts != 0 {
			return failf("记录不一致: %+v (found=%v, %v)", got, found, err)
		}
		if !sameSecond(got.ExpiresAt, want.ExpiresAt) || !bytes.Equal(hash, codeHash("1")) {
			return failf("过期时刻或哈希不一致: %v / %x", got.ExpiresAt, hash)
		}
		return nil
	}},
	{"附带数据原样存取: 最长 305 字节, 不截断、不去空白", func(ctx context.Context, s localaccount.CodeStore, _ *Clock) error {
		want := codeRec("setup_password", "u1")
		// 与最长的设定码同样长, 开头有连着的空格、结尾有一个空格
		want.Payload = "invite  " + strings.Repeat("a", localaccount.MaxCodePayloadBytes-len("invite  ")-len("@example.com ")) + "@example.com "
		if _, err := s.IssueCode(ctx, want, codeHash("1")); err != nil {
			return failf("写入 %d 字节的附带数据: %v (列宽至少留 512)", len(want.Payload), err)
		}
		got, _, found, err := s.FindPendingCode(ctx, want.Purpose, want.Subject)
		if err != nil || !found || got.Payload != want.Payload {
			return failf("附带数据变了: 写入 %d 字节, 读回 %d 字节 (found=%v, %v): 找回码、设定码会用不了", len(want.Payload), len(got.Payload), found, err)
		}
		return nil
	}},
	{"一人一码: 同 (主体, 用途) 再 Issue 作废旧行", func(ctx context.Context, s localaccount.CodeStore, _ *Clock) error {
		if _, err := s.IssueCode(ctx, codeRec(reg, "a@example.com"), codeHash("old")); err != nil {
			return err
		}
		newID, err := s.IssueCode(ctx, codeRec(reg, "a@example.com"), codeHash("new"))
		if err != nil {
			return err
		}
		got, hash, found, _ := s.FindPendingCode(ctx, reg, "a@example.com")
		if !found || got.ID != newID || !bytes.Equal(hash, codeHash("new")) {
			return failf("重发后应只剩新行: found=%v id=%q: 用户手里同时有效的码会越来越多", found, got.ID)
		}
		return nil
	}},
	{"不同用途、不同主体互不影响", func(ctx context.Context, s localaccount.CodeStore, _ *Clock) error {
		for _, c := range []struct{ p, sub, h string }{{reg, "a", "r"}, {"recover_password", "a", "p"}, {reg, "b", "b"}} {
			if _, err := s.IssueCode(ctx, codeRec(c.p, c.sub), codeHash(c.h)); err != nil {
				return err
			}
		}
		for _, c := range []struct{ p, sub, h string }{{reg, "a", "r"}, {"recover_password", "a", "p"}, {reg, "b", "b"}} {
			if _, hash, found, _ := s.FindPendingCode(ctx, c.p, c.sub); !found || !bytes.Equal(hash, codeHash(c.h)) {
				return failf("%s/%s 应仍有效", c.p, c.sub)
			}
		}
		return nil
	}},
	{"BumpAttempts 原子递增 (并发不丢)", func(ctx context.Context, s localaccount.CodeStore, _ *Clock) error {
		id, err := s.IssueCode(ctx, codeRec(reg, "a"), codeHash("x"))
		if err != nil {
			return err
		}
		if n, err := s.BumpCodeAttempts(ctx, id); err != nil || n != 1 {
			return failf("第一次应返回 1: (%d, %v)", n, err)
		}
		const n = 32
		if err := parallel(n, func(int) error { _, err := s.BumpCodeAttempts(ctx, id); return err }); err != nil {
			return err
		}
		got, _, _, _ := s.FindPendingCode(ctx, reg, "a")
		if got.Attempts != 1+n {
			return failf("并发计次丢了: %d, 期望 %d (猜码次数上限可被并发绕开)", got.Attempts, 1+n)
		}
		return nil
	}},
	{"Consume 一次性; 之后 FindPending 不再命中", func(ctx context.Context, s localaccount.CodeStore, _ *Clock) error {
		id, err := s.IssueCode(ctx, codeRec(reg, "a"), codeHash("x"))
		if err != nil {
			return err
		}
		if ok, err := s.ConsumeCode(ctx, id, Base); err != nil || !ok {
			return failf("首次 Consume 应成功: (%v, %v)", ok, err)
		}
		if ok, err := s.ConsumeCode(ctx, id, Base); err != nil || ok {
			return failf("第二次 Consume 应为 false: (%v, %v) —— 一个码能用两次", ok, err)
		}
		if _, _, found, _ := s.FindPendingCode(ctx, reg, "a"); found {
			return failf("消费后不应再命中")
		}
		return nil
	}},
	{"并发 Consume 同一个只成功一次", func(ctx context.Context, s localaccount.CodeStore, _ *Clock) error {
		id, err := s.IssueCode(ctx, codeRec(reg, "a"), codeHash("x"))
		if err != nil {
			return err
		}
		wins := make(chan struct{}, 32)
		if err := parallel(32, func(int) error {
			ok, err := s.ConsumeCode(ctx, id, Base)
			if ok {
				wins <- struct{}{}
			}
			return err
		}); err != nil {
			return err
		}
		if len(wins) != 1 {
			return failf("并发 32 次 Consume 成功了 %d 次", len(wins))
		}
		return nil
	}},
	{"DeleteCodesBySubject 只删这个主体的", func(ctx context.Context, s localaccount.CodeStore, _ *Clock) error {
		if err := issueAll(ctx, s, codeRec(reg, "u1"), codeRec("recover_password", "u1"), codeRec(reg, "u2")); err != nil {
			return err
		}
		n, err := s.DeleteCodesBySubject(ctx, "u1")
		if err != nil || n != 2 {
			return failf("应删 2 条, 得到 (%d, %v)", n, err)
		}
		if _, _, found, _ := s.FindPendingCode(ctx, reg, "u2"); !found {
			return failf("别的主体被波及")
		}
		return nil
	}},
	{"Purge 删掉过期的, 幂等", func(ctx context.Context, s localaccount.CodeStore, _ *Clock) error {
		old := codeRec(reg, "old")
		old.ExpiresAt = Base.Add(-time.Hour)
		if err := issueAll(ctx, s, old, codeRec(reg, "new")); err != nil {
			return err
		}
		if n, err := s.PurgeCodes(ctx, Base); err != nil || n != 1 {
			return failf("应删 1 条, 得到 (%d, %v)", n, err)
		}
		if n, err := s.PurgeCodes(ctx, Base); err != nil || n != 0 {
			return failf("再删一次应为 0, 得到 (%d, %v)", n, err)
		}
		if _, _, found, _ := s.FindPendingCode(ctx, reg, "new"); !found {
			return failf("没过期的被删了")
		}
		return nil
	}},
}

func issueAll(ctx context.Context, s localaccount.CodeStore, recs ...localaccount.CodeRecord) error {
	for i, r := range recs {
		if _, err := s.IssueCode(ctx, r, codeHash(r.Subject+r.Purpose+string(rune('a'+i)))); err != nil {
			return err
		}
	}
	return nil
}
