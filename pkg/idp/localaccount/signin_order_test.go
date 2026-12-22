package localaccount_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// gatedIdentifiers 包一层 IdentifierStore: FindByIdentifier 等到 n 个调用都到了才放行 (同一时刻到达的一批请求,
// 计数在这之前都已读过); 带 holdKey 的 ctx 放行后还要等 release 关上 (排在这一批之后才判定)。
type gatedIdentifiers struct {
	localaccount.IdentifierStore
	n       int
	mu      sync.Mutex
	arrived int
	open    chan struct{}
	release chan struct{}
}

type holdKey struct{}

func newGated(inner localaccount.IdentifierStore, n int) *gatedIdentifiers {
	return &gatedIdentifiers{IdentifierStore: inner, n: n, open: make(chan struct{}), release: make(chan struct{})}
}

func (g *gatedIdentifiers) FindByIdentifier(ctx context.Context, id localaccount.Identifier) (account.UserID, localaccount.IdentifierInfo, bool, error) {
	g.mu.Lock()
	g.arrived++
	if g.arrived == g.n {
		close(g.open)
	}
	g.mu.Unlock()
	for _, ch := range []chan struct{}{g.open, g.release} {
		if ch == g.release && ctx.Value(holdKey{}) == nil {
			break
		}
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			return "", localaccount.IdentifierInfo{}, false, errors.New("等齐超时")
		}
	}
	return g.IdentifierStore.FindByIdentifier(ctx, id)
}

// 同一时刻到达的一批猜测 (计数都在校验之前读过): 得到「凭据无效」的评估不超过阈值; 同一批里的正确口令在
// 这些失败都计上之后才判定 ⇒ 被限 (退避期间口令对也拒绝)。阈值是上限而不是定数: 一次登录计两个键 (提交的写法、存值),
// 各自自增、结论取严的那个, 交错时两个键上排第几不一样, 得到评估的就少于阈值。
func TestSignIn_一批并发的猜测(t *testing.T) {
	const wrong = 30
	var gate *gatedIdentifiers
	h := newHarness(t, func(c *localaccount.Config) {
		gate = newGated(c.Identifiers, wrong+1)
		c.Identifiers = gate
		c.Policy.Login.SourceDimension = localaccount.SourceDimensionOff
	})
	h.user("alice", "alice@example.com", strongPassword)
	results := make(chan localaccount.Code, wrong)
	var wrongDone sync.WaitGroup
	for i := range wrong {
		wrongDone.Add(1)
		go func() {
			defer wrongDone.Done()
			_, err := h.signIn("alice", fmt.Sprintf("wrong guess %02d", i))
			results <- localaccount.CodeOf(err)
		}()
	}
	correct := make(chan error, 1)
	go func() {
		ctx := context.WithValue(context.Background(), holdKey{}, true)
		_, err := h.a.SignIn.WithPassword(ctx, localaccount.PasswordSignIn{Identifier: "alice", Password: strongPassword})
		correct <- err
	}()
	wrongDone.Wait()
	close(gate.release)
	close(results)
	got := map[localaccount.Code]int{}
	for c := range results {
		got[c]++
	}
	threshold := h.a.ThrottleRules().Threshold
	evaluated := got[localaccount.CodeInvalidCredentials]
	if evaluated == 0 || evaluated > threshold || evaluated+got[localaccount.CodeThrottled] != wrong {
		t.Fatalf("阈值 %d, %d 次并发的猜测得到 %v, 期望得到评估的在 1 与阈值之间、其余被限", threshold, wrong, got)
	}
	if err := <-correct; !errors.Is(err, localaccount.CodeThrottled) {
		t.Fatalf("同一批里的正确口令在失败都计上之后才判定, 应被限, 得到 %v", err)
	}
}

// 成功登录不清零来源维度: 攻击方每喷洒几次就插一次自己账号的成功登录, 同一来源的计数照样累积到门槛。
func TestSignIn_自己账号的成功不清零来源维度(t *testing.T) {
	h := newHarness(t)
	h.user("mallory", "m@example.com", strongPassword)
	threshold := h.a.ThrottleRules().SourceThreshold
	sprays := threshold + 10
	for i := range sprays {
		h.user(fmt.Sprintf("victim%02d", i), fmt.Sprintf("v%02d@example.com", i), strongPassword+"!")
	}
	got := map[localaccount.Code]int{}
	for i := range sprays {
		_, err := h.signIn(fmt.Sprintf("victim%02d", i), "Summer2030!")
		got[localaccount.CodeOf(err)]++
		if (i+1)%9 == 0 {
			if _, err := h.signIn("mallory", strongPassword); err != nil && !errors.Is(err, localaccount.CodeThrottled) {
				t.Fatalf("攻击方自己的账号: %v", err)
			}
		}
	}
	if got[localaccount.CodeInvalidCredentials] != threshold || got[localaccount.CodeThrottled] != sprays-threshold {
		t.Fatalf("来源门槛 %d, 同一来源 %d 次喷洒 (中间插着自己账号的成功) 得到 %v", threshold, sprays, got)
	}
}
