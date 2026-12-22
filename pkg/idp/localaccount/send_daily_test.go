package localaccount_test

import (
	"context"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 找回信每天的名额单独算: 别人拿这个邮箱去注册, 用光的是别的用途合计的那一份, 本人照样申请得到、信里有链接。反过来也不占。
func TestSend_找回的每日名额单独算(t *testing.T) {
	h := newHarness(t, withLinks)
	id := h.user("alice", aliceMail, strongPassword)
	limit := h.a.Policy().Send.PerAddressDaily.Limit
	flood := func(send func() error) (sent int) {
		for range 3 * limit {
			if send() == nil {
				sent++
			}
			h.clk.advance(5 * time.Minute)
		}
		h.wait()
		return sent
	}
	h.from(attacker, func() {
		if n := flood(func() error { return h.register("zed", aliceMail) }); n != limit {
			t.Fatalf("对照: 注册的信应在每天 %d 封处被限, 放行了 %d 封", limit, n)
		}
		wantCode(t, h.register("zed", aliceMail), localaccount.CodeThrottled)
	})
	if err := h.startOn("", aliceMail); err != nil {
		t.Fatalf("申请找回: %v", err)
	}
	h.wait()
	step, err := h.recoverByLink(linkToken(t, h.lastRecovery()), freshPassword)
	mustDone(t, step, err, id)

	// 找回自己的那一份同样有上限, 用光了也不占别的用途的
	h.clk.advance(48 * time.Hour)
	if n := flood(func() error { return h.startOn("", aliceMail) }); n != limit {
		t.Errorf("找回的信应在每天 %d 封处被限, 放行了 %d 封", limit, n)
	}
	if err := h.register("zed", aliceMail); err != nil {
		t.Errorf("找回用掉的不该占注册的: %v", err)
	}
}

// 别的用途照旧合计: 拿同一个地址去注册与改邮箱, 加起来每天到上限为止。
func TestSend_别的用途照旧合计(t *testing.T) {
	h := newHarness(t)
	bob := h.user("bob", "bob@example.com", strongPassword)
	sent := 0
	for i := range 40 {
		var err error
		if i%2 == 0 {
			err = h.register("zed", aliceMail)
		} else {
			err = h.a.Identifiers.StartEmailChange(context.Background(), h.proof(bob), aliceMail)
		}
		if err == nil {
			sent++
		}
		h.clk.advance(5 * time.Minute)
	}
	if limit := h.a.Policy().Send.PerAddressDaily.Limit; sent != limit {
		t.Errorf("两种用途合计放行了 %d 封, 上限 %d", sent, limit)
	}
}
