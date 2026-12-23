package localaccount_test

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// twoNodes 两个副本共用同一套存储: h 是时钟准的那个 (做吊销), 交回的是时钟快 ahead 的那个 (签发)。
func twoNodes(t *testing.T, ahead time.Duration) (h *harness, fast *localaccount.Accounts) {
	t.Helper()
	var cfg localaccount.Config
	h, _ = newSessionHarness(t, func(c *localaccount.Config) { cfg = *c })
	now := cfg.Clock
	cfg.Clock = func() time.Time { return now().Add(ahead) }
	fast, err := localaccount.NewAccounts(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h, fast
}

// 做吊销的那台机器时钟偏慢: 吊销之前别的机器签出的 access 令牌照样失效, 之后签的照样能用。
func TestRevocation_时钟偏慢的机器吊销之前签的令牌也失效(t *testing.T) {
	ctx := context.Background()
	const fresh = "the owner's new passphrase"
	for name, revoke := range map[string]func(h *harness, id account.UserID) error{
		"改口令": func(h *harness, id account.UserID) error {
			_, err := h.change(id, strongPassword, fresh, "")
			return err
		},
		"踢一个人": func(h *harness, id account.UserID) error {
			_, err := h.a.Admin.RevokeSessions(ctx, id, "banned")
			return err
		},
		"登出所有人": func(h *harness, _ account.UserID) error {
			_, err := h.a.Admin.RevokeEveryone(ctx, "key leaked")
			return err
		},
	} {
		for _, ahead := range []time.Duration{0, time.Second, 2500 * time.Millisecond, localaccount.ClockSkewAllowance} {
			t.Run(name+"/快"+ahead.String(), func(t *testing.T) {
				h, fast := twoNodes(t, ahead)
				h.clk.advance(300 * time.Millisecond)
				id := h.user("alice", "alice@example.com", strongPassword)
				before, err := fast.Sessions.Start(ctx, localaccount.SessionStart{Auth: h.proof(id)})
				if err != nil {
					t.Fatal(err)
				}
				if err := revoke(h, id); err != nil {
					t.Fatal(err)
				}
				checker := h.a.RevocationChecker()
				if !checker.IsRevoked(ctx, id, before.IssuedAt) {
					t.Errorf("吊销之前签的令牌 (iat %v) 还认得", before.IssuedAt)
				}
				// 吊销之后马上重新登录, 不论在哪一台: 令牌能用, 会话也续得了
				for _, node := range []*localaccount.Accounts{h.a, fast} {
					after, err := node.Sessions.Start(ctx, localaccount.SessionStart{Auth: h.proof(id)})
					if err != nil {
						t.Fatal(err)
					}
					if checker.IsRevoked(ctx, id, after.IssuedAt) {
						t.Errorf("吊销之后新签的令牌 (iat %v) 当场失效", after.IssuedAt)
					}
					if ahead := after.IssuedAt.Sub(h.clk.now()); ahead > time.Second {
						t.Errorf("新令牌的签发时刻比现在晚 %v: 核对 iat 的一方会不认", ahead)
					}
					if _, err := node.Sessions.Refresh(ctx, localaccount.SessionRefresh{RefreshToken: after.RefreshToken}); err != nil {
						t.Errorf("吊销之后新建的会话续不了: %v", err)
					}
				}
			})
		}
	}
}

// 「登出所有人」之前在时钟偏快的机器上建的会话: 纪元还在时续不了, 会话行也被吊销了。
func TestRevokeEveryone_时钟偏快的机器建的会话也登出(t *testing.T) {
	ctx := context.Background()
	h, fast := twoNodes(t, localaccount.ClockSkewAllowance)
	id := h.user("alice", "alice@example.com", strongPassword)
	tok, err := fast.Sessions.Start(ctx, localaccount.SessionStart{Auth: h.proof(id)})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := h.a.Admin.RevokeEveryone(ctx, "key leaked"); err != nil || out.Sessions != 1 {
		t.Fatalf("登出所有人: %+v (%v), 期望吊销 1 条", out, err)
	}
	if _, err := h.refresh(tok.RefreshToken); err == nil {
		t.Fatal("登出所有人之前建的会话还能续")
	}
}
