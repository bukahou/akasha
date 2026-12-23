package device

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

var (
	at   = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	keyA = bytes.Repeat([]byte{'a'}, MinKeyBytes)
	keyB = bytes.Repeat([]byte{'b'}, MinKeyBytes)
)

func TestCredential_只对签给的账号有效(t *testing.T) {
	k := Keys{Current: keyA}
	text := k.Renew("", "u-1", at)
	if _, ok := k.Find(text, "u-1", time.Time{}, at); !ok {
		t.Fatal("本人的应有效")
	}
	for _, other := range []string{"u-2", "", "u-", "u-11"} {
		if _, ok := k.Find(text, other, time.Time{}, at); ok {
			t.Errorf("对 %q 也有效", other)
		}
	}
	if strings.Contains(text, "u-1") || len(text) != encodedBytes || len(text) > MaxTextBytes {
		t.Errorf("长度 %d", len(text))
	}
	raw, err := encoding.DecodeString(text)
	if err != nil || bytes.Contains(raw, []byte("u-1")) {
		t.Errorf("里面有用户编号 (%v)", err)
	}
}

func TestCredential_有效期(t *testing.T) {
	k := Keys{Current: keyA}
	text := k.Renew("", "u-1", at)
	for _, c := range []struct {
		now  time.Time
		want bool
	}{{at.Add(TTL - time.Second), true}, {at.Add(TTL), false}, {at.Add(-30 * time.Second), true}, {at.Add(-2 * time.Minute), false}} {
		if _, ok := k.Find(text, "u-1", time.Time{}, c.now); ok != c.want {
			t.Errorf("%s 之后: 有效 = %v", c.now.Sub(at), ok)
		}
	}
}

// 每一个字节都在 HMAC 的保护之下: 改哪一个都不认 (包括把签发时刻往后改来续命)。
func TestCredential_改过的不认(t *testing.T) {
	k := Keys{Current: keyA}
	raw, _ := encoding.DecodeString(k.Renew("", "u-1", at))
	for i := range raw {
		changed := bytes.Clone(raw)
		changed[i] ^= 1
		if _, ok := k.Find(encoding.EncodeToString(changed), "u-1", time.Time{}, at.Add(time.Hour)); ok {
			t.Errorf("改了第 %d 个字节仍然认", i)
		}
	}
	late := bytes.Clone(raw)
	binary.BigEndian.PutUint64(late[1+nonceBytes:], uint64(at.Add(TTL).Unix()))
	if _, ok := k.Find(encoding.EncodeToString(late), "u-1", time.Time{}, at.Add(TTL+time.Hour)); ok {
		t.Error("把签发时刻往后改就续了命")
	}
}

func TestCredential_换密钥(t *testing.T) {
	old := Keys{Current: keyA}
	text := old.Renew("", "u-1", at)
	rotated := Keys{Current: keyB, Previous: [][]byte{keyA}}
	if _, ok := rotated.Find(text, "u-1", time.Time{}, at); !ok {
		t.Error("旧密钥签的在轮换期间应照认")
	}
	fresh := rotated.Renew(text, "u-1", at)
	if len(fresh) != encodedBytes {
		t.Errorf("旧密钥签的那一份是本人自己的, 应被换掉: %d 份", strings.Count(fresh, separator)+1)
	}
	if _, ok := old.Find(fresh, "u-1", time.Time{}, at); ok {
		t.Error("签发应用新密钥")
	}
	if _, ok := (Keys{Current: keyB}).Find(text, "u-1", time.Time{}, at); ok {
		t.Error("旧密钥拿掉之后不该再认")
	}
}

// 一台设备上几个账号: 各换各的, 装满 5 份之后丢最旧的; 过期的、不像样的不占位置。
func TestRenew_几个账号共用一台设备(t *testing.T) {
	k := Keys{Current: keyA}
	text := k.Renew("", "expired", at.Add(-TTL)) + separator + "garbage"
	users := []string{"u-1", "u-2", "u-3", "u-4", "u-5", "u-6"}
	held := func() (out []string) {
		for _, u := range users {
			if _, ok := k.Find(text, u, time.Time{}, at.Add(time.Hour)); ok {
				out = append(out, u)
			}
		}
		return out
	}
	for i, u := range users[:5] {
		text = k.Renew(text, u, at.Add(time.Duration(i)*time.Minute))
		if n := strings.Count(text, separator) + 1; n != i+1 {
			t.Fatalf("第 %d 个账号登录之后有 %d 份", i+1, n)
		}
	}
	text = k.Renew(text, "u-1", at.Add(10*time.Minute)) // u-1 换新, 不多占一份; 最旧的成了 u-2
	if got := held(); len(got) != 5 || len(text) != MaxTextBytes {
		t.Fatalf("应还是 5 份: %v (%d 字节)", got, len(text))
	}
	text = k.Renew(text, "u-6", at.Add(11*time.Minute))
	if got := strings.Join(held(), " "); got != "u-1 u-3 u-4 u-5 u-6" || len(text) != MaxTextBytes {
		t.Errorf("装满之后应丢最旧的 u-2: %s (%d 字节)", got, len(text))
	}
	if _, ok := k.Find(text+separator, "u-1", time.Time{}, at); ok {
		t.Error("超过总长上限的整段应当没有")
	}
}

// 几份都是同一个账号的: 取最新的 (编号决定次数记在哪)。
func TestFind_取最新的(t *testing.T) {
	k := Keys{Current: keyA}
	older, newer := k.Renew("", "u-1", at), k.Renew("", "u-1", at.Add(time.Minute))
	want, _ := k.Find(newer, "u-1", time.Time{}, at.Add(time.Hour))
	for _, text := range []string{older + separator + newer, newer + separator + older} {
		if got, ok := k.Find(text, "u-1", time.Time{}, at.Add(time.Hour)); !ok || got.ID() != want.ID() {
			t.Error("没有取最新的那一份")
		}
	}
}

func TestCredential_编号与绑定(t *testing.T) {
	k := Keys{Current: keyA}
	a, _ := k.Find(k.Renew("", "u-1", at), "u-1", time.Time{}, at)
	b, _ := k.Find(k.Renew("", "u-1", at), "u-1", time.Time{}, at)
	if a.ID() == b.ID() || a.Bind("x@example.com") == b.Bind("x@example.com") || a.Bind("x@example.com") == a.Bind("y@example.com") {
		t.Error("两份凭据的编号、绑定都不该相同")
	}
	if strings.Contains(a.ID(), base64.RawURLEncoding.EncodeToString(a.nonce())) {
		t.Error("编号里露出了随机数")
	}
}

func TestKeys_没开(t *testing.T) {
	var off Keys
	text := Keys{Current: keyA}.Renew("", "u-1", at)
	if _, ok := off.Find(text, "u-1", time.Time{}, at); ok || off.Plausible(text, at) || off.Renew(text, "u-1", at) != "" {
		t.Error("没给密钥时什么都不做")
	}
	on := Keys{Current: keyA}
	if on.Plausible("", at) || on.Plausible("x", at) || on.Plausible(text, at.Add(TTL)) || !on.Plausible(text, at) {
		t.Error("Plausible 只看形状与有效期")
	}
}

// 早于「最近一次设口令的时刻」签的不认; 同一秒里签的认, 不论那个时刻存成什么精度。
func TestFind_设口令之前签的不认(t *testing.T) {
	k := Keys{Current: keyA}
	changed := at.Add(700 * time.Millisecond)
	before, after := k.Renew("", "u-1", at.Add(-time.Second)), k.Renew("", "u-1", changed)
	for name, since := range map[string]time.Time{"原样": changed, "往早里截": at, "进位": at.Add(time.Second)} {
		if _, ok := k.Find(before, "u-1", since, at.Add(time.Hour)); ok {
			t.Errorf("%s: 设口令之前签的还认", name)
		}
		if _, ok := k.Find(after, "u-1", since, at.Add(time.Hour)); !ok {
			t.Errorf("%s: 设口令时签的不认", name)
		}
	}
	if _, ok := k.Find(before, "u-1", time.Time{}, at.Add(time.Hour)); !ok {
		t.Error("没有记着设口令的时刻时不比")
	}
}
