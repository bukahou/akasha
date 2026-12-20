package session

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"
)

var base = time.Date(2030, 1, 2, 12, 0, 0, 0, time.UTC)

func TestRefreshToken_格式(t *testing.T) {
	tok, err := NewRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(raw) != 32 {
		t.Fatalf("令牌应为 32 字节随机数的 base64url 无填充: %q (%v)", tok, err)
	}
	tok2, _ := NewRefreshToken()
	if tok == tok2 {
		t.Fatal("两次生成了同一个令牌")
	}
	h := HashRefreshToken(tok)
	if len(h) != 32 || !bytes.Equal(h, HashRefreshToken(tok)) || bytes.Equal(h, HashRefreshToken(tok2)) {
		t.Fatal("哈希应为确定的 32 字节 SHA-256")
	}
}

func TestRotateOutcome_零值是最保守的那一侧(t *testing.T) {
	var zero RotateOutcome
	if zero != RotateUnknown {
		t.Fatalf("零值必须是 RotateUnknown, 得到 %v", zero)
	}
	if OnRotate(zero) != ActionReject {
		t.Fatal("零值的处置必须是只拒绝这一次 (不是放行, 也不是吊销全部)")
	}
	var zeroAction Action
	if zeroAction != ActionReject {
		t.Fatal("Action 的零值必须是拒绝")
	}
}

func TestOnRotate_重放与已登出的处置相反(t *testing.T) {
	cases := map[RotateOutcome]Action{
		RotateRotated:  ActionProceed,
		RotateReplayed: ActionRevokeAll,
		RotateRevoked:  ActionReject,
		RotateUnknown:  ActionReject,
	}
	for o, want := range cases {
		if got := OnRotate(o); got != want {
			t.Errorf("OnRotate(%v) = %v, 期望 %v", o, got, want)
		}
	}
}

// 会话建立时刻与改口令时刻相等 (秒精度截断后的真实情形) 时会话必须存活; 真正早于的必须失效。
func TestStaleAfterPasswordChange_判据是Before(t *testing.T) {
	if StaleAfterPasswordChange(base, base) {
		t.Fatal("相等时被判失效: 改口令后重签的会话与改口令时刻总是落在同一秒, 这会让每次改口令都当场掉线")
	}
	if !StaleAfterPasswordChange(base, base.Add(time.Second)) {
		t.Fatal("建立于改口令之前的会话必须失效")
	}
	if StaleAfterPasswordChange(base, time.Time{}) {
		t.Fatal("从没改过口令时不算失效")
	}
}

func TestCheck_基本判定(t *testing.T) {
	store := newFakeEpochs()
	ctx := context.Background()
	revoked := func(key string, iat time.Time) bool {
		t.Helper()
		r, err := Check(ctx, store, key, iat)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if revoked("u1", base) {
		t.Error("从没吊销过的用户被拒了")
	}
	if err := store.AdvanceEpoch(ctx, "u1", base); err != nil {
		t.Fatal(err)
	}
	if !revoked("u1", base.Add(-time.Second)) {
		t.Error("纪元之前签发的令牌应被拒")
	}
	if revoked("u1", base) {
		t.Fatal("iat 与纪元相等时被判失效: 为当前设备重签的令牌总与纪元落在同一秒")
	}
	if revoked("u1", base.Add(time.Second)) {
		t.Error("纪元之后签发的令牌应放行")
	}
	if revoked("u2", base.Add(-time.Hour)) {
		t.Error("吊销 u1 影响到了 u2")
	}
}

func TestCheck_存储故障返回错误且不算吊销(t *testing.T) {
	store := newFakeEpochs()
	ctx := context.Background()
	if err := store.AdvanceEpoch(ctx, "u1", base); err != nil {
		t.Fatal(err)
	}
	store.fail = true
	r, err := Check(ctx, store, "u1", base.Add(-time.Hour))
	if r || err == nil {
		t.Fatalf("查不了时应返回 (false, err) 供调用方放行并留痕, 得到 (%v, %v)", r, err)
	}
}

func TestCheck_没有纪元不是错误(t *testing.T) {
	for range 100 {
		if _, err := Check(context.Background(), newFakeEpochs(), "u1", base); err != nil {
			t.Fatalf("没有纪元是绝大多数请求的正常状态, 不能当错误: %v", err)
		}
	}
}

func TestCheck_没接纪元时永远放行(t *testing.T) {
	r, err := Check(context.Background(), nil, "u1", time.Time{})
	if r || err != nil {
		t.Fatalf("没接纪元时应 (false, nil), 得到 (%v, %v)", r, err)
	}
}

// 封禁 / 改口令都写 EpochThrough(at): 同一秒签发的其它令牌必须失效; 按 ReissueAt(at) 重签的那张存活;
// 下一秒签发的放行。若把纪元写成 at 本身, 第一条断言会红。
func TestEpochThrough_同一秒签发的令牌必须失效(t *testing.T) {
	store := newFakeEpochs()
	ctx := context.Background()
	sec := time.Date(2030, 1, 2, 13, 0, 14, 0, time.UTC)
	otherIAT := sec                       // JWT 的 iat 是整秒
	at := sec.Add(700 * time.Millisecond) // 吊销发生在同一秒的 .7
	if err := store.AdvanceEpoch(ctx, "u1", EpochThrough(at)); err != nil {
		t.Fatal(err)
	}
	if r, _ := Check(ctx, store, "u1", otherIAT); !r {
		t.Fatal("与吊销同一秒签发的令牌幸存了: 它会活满整个 access 有效期")
	}
	if r, _ := Check(ctx, store, "u1", ReissueAt(at)); r {
		t.Fatal("为当前设备重签的令牌被自己的纪元作废了: 改完口令立刻掉线")
	}
	if r, _ := Check(ctx, store, "u1", sec.Add(time.Second)); r {
		t.Error("下一秒签发的令牌被误杀")
	}

	// 对照: 纪元写成 at 本身时, 同一秒签发的令牌会幸存 —— 上面第一条断言防的就是这个
	mutant := newFakeEpochs()
	if err := mutant.AdvanceEpoch(ctx, "u1", at); err != nil {
		t.Fatal(err)
	}
	if r, _ := Check(ctx, mutant, "u1", otherIAT); r {
		t.Fatal("对照失效: 纪元写成 at 本身时同一秒的令牌本应幸存")
	}
}
