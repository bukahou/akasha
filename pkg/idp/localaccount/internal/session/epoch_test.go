package session

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestIssuedAt(t *testing.T) {
	now := base.Add(300 * time.Millisecond)
	for name, c := range map[string]struct {
		epochs []time.Time
		want   time.Time
	}{
		"没有纪元: 往前放一个容许的时钟差": {[]time.Time{{}, {}}, now.Add(-ClockSkewAllowance)},
		"很早的纪元不影响":          {[]time.Time{base.Add(-time.Hour), {}}, now.Add(-ClockSkewAllowance)},
		"刚推进过的纪元: 取纪元":      {[]time.Time{{}, EpochThrough(now)}, EpochThrough(now)},
		"两个纪元取较晚的":          {[]time.Time{base.Add(time.Second), base}, base.Add(time.Second)},
	} {
		if got := IssuedAt(now, c.epochs...); !got.Equal(c.want) {
			t.Errorf("%s: %v, 期望 %v", name, got, c.want)
		}
	}
}

// 吊销的那台慢 skew、签发的那台准时: 吊销之前那一刻签的令牌都要失效, 直到容许的差为止。
func TestIssuedAt_时钟差之内吊销都挡得住(t *testing.T) {
	for skew := time.Duration(0); skew <= ClockSkewAllowance; skew += 100 * time.Millisecond {
		for frac := time.Duration(0); frac < time.Second; frac += 50 * time.Millisecond {
			real := base.Add(frac)
			// iat 进令牌时截到整秒
			iat := IssuedAt(real.Add(skew)).Truncate(time.Second)
			if !IsRevoked(iat, EpochThrough(real)) {
				t.Fatalf("快 %v 的机器在 %v 签的令牌 (iat %v) 没被同一刻的吊销挡住", skew, real, iat)
			}
		}
	}
}

func TestEstablishedAt_登出所有人的前后(t *testing.T) {
	global := EpochThrough(base)
	for _, ahead := range []time.Duration{0, ClockSkewAllowance} {
		if before := EstablishedAt(base.Add(ahead), time.Time{}); !RevokedWithEveryone(before, global) {
			t.Errorf("之前建的 (那台快 %v) 没被登出", ahead)
		}
		if after := EstablishedAt(base.Add(ahead), global); RevokedWithEveryone(after, global) {
			t.Errorf("之后马上建的 (那台快 %v) 被登出了", ahead)
		}
	}
	if at := base.Add(time.Minute); !EstablishedAt(at, global).Equal(at) || RevokedWithEveryone(at, time.Time{}) {
		t.Error("过了几秒的、没有全站纪元的不该受影响")
	}
}

// unreadableEpochs 读不出已有的纪元, 写得进去。
type unreadableEpochs struct{ *fakeEpochs }

func (unreadableEpochs) LoadEpoch(context.Context, string) (time.Time, bool, error) {
	return time.Time{}, false, errors.New("存储不可用 (测试注入)")
}

// 同一秒里再吊销一次: 纪元再晚一秒 (上一次之后签的令牌定在上一次的纪元上)。读不到已有的: 照样推进, 再报错。
func TestRevokeUser_已有的纪元(t *testing.T) {
	ctx, at := context.Background(), time.Unix(1700000000, 300_000_000)
	store := newFakeEpochs()
	for i := range 3 {
		epoch, err := RevokeUser(ctx, store, "u1", at)
		if want := time.Unix(1700000001+int64(i), 0); err != nil || !epoch.Equal(want) {
			t.Fatalf("第 %d 次: %v (%v), 期望 %v", i+1, epoch, err, want)
		}
		if got, _, _ := store.LoadEpoch(ctx, "u1"); !got.Equal(epoch) {
			t.Fatalf("第 %d 次: 存的是 %v", i+1, got)
		}
	}
	if epoch, err := RevokeUser(ctx, store, "u1", at.Add(time.Minute)); err != nil || !epoch.Equal(EpochThrough(at.Add(time.Minute))) {
		t.Fatalf("已有的更早: %v (%v)", epoch, err)
	}
	blind := unreadableEpochs{newFakeEpochs()}
	if _, err := RevokeUser(ctx, blind, "u1", at); err == nil {
		t.Error("读不到已有的纪元应报错")
	}
	if got, ok, _ := blind.fakeEpochs.LoadEpoch(ctx, "u1"); !ok || !got.Equal(EpochThrough(at)) {
		t.Errorf("读不到已有的也要推进: %v, %v", got, ok)
	}
}
