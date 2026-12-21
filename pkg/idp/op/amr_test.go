package op

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/pkg/idp/account"
)

func TestJoinAMR(t *testing.T) {
	for name, c := range map[string]struct {
		in   []string
		want string
		ok   bool
	}{
		"空":        {nil, "", true},
		"一个":       {[]string{"pwd"}, "pwd", true},
		"几个按顺序":    {[]string{"pwd", "otp", "mfa"}, "pwd otp mfa", true},
		"32 字节":    {[]string{strings.Repeat("a", 32)}, strings.Repeat("a", 32), true},
		"33 字节":    {[]string{strings.Repeat("a", 33)}, "", false},
		"空值":       {[]string{"pwd", ""}, "", false},
		"重复":       {[]string{"pwd", "pwd"}, "", false},
		"含空格":      {[]string{"pwd otp"}, "", false},
		"含引号":      {[]string{`pwd"`}, "", false},
		"非 ASCII":  {[]string{"口令"}, "", false},
		"9 个":      {[]string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, "", false},
		"8 个合起来超长": {[]string{strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32), strings.Repeat("e", 32), strings.Repeat("f", 32), strings.Repeat("g", 32), strings.Repeat("h", 32)}, "", false},
	} {
		got, err := JoinAMR(c.in)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%s: (%q, %v), 期望 (%q, 成功 = %v)", name, got, err, c.want, c.ok)
		}
		if err != nil && !errors.Is(err, ErrBadAMR) {
			t.Errorf("%s: 错误 %v 不是 ErrBadAMR", name, err)
		}
	}
}

// amr 非空才进 id_token。
func TestAMR_进id_token(t *testing.T) {
	u := &account.User{InternalID: "k", Enabled: true}
	exp := time.Now().Add(time.Minute)
	at := time.Unix(1700000000, 0)
	g := grantFromCode(&AuthCode{ClientID: "c", Scope: "openid", AuthTime: &at}, at)
	g.AMR = "pwd otp"
	with := idTokenClaims(jwt.MapClaims{}, u, g, exp)
	if got, ok := with["amr"].([]string); !ok || !slices.Equal(got, []string{"pwd", "otp"}) {
		t.Errorf("带 amr 签出的 amr = %#v, 期望 [pwd otp]", with["amr"])
	}
	g.AMR = ""
	if v, ok := idTokenClaims(jwt.MapClaims{}, u, g, exp)["amr"]; ok {
		t.Errorf("没有 amr 却签出了 amr = %#v", v)
	}
}

// amr 写在授权码与 refresh 的值里: 没有 amr 时值就是随机串本身 (托管形不变); 有的话后缀取得回来。
func TestAMR_跟着值走(t *testing.T) {
	random, err := randomOpaque()
	if err != nil {
		t.Fatal(err)
	}
	if got := withAMR(random, ""); got != random {
		t.Errorf("没有 amr 时值变了: %q", got)
	}
	if got := amrOf(random); got != "" {
		t.Errorf("没有后缀的值取出了 amr %q", got)
	}
	code := withAMR(random, "pwd otp")
	if code != random+"~pwd~otp" {
		t.Errorf("值 = %q", code)
	}
	if got := amrOf(code); got != "pwd otp" {
		t.Errorf("取回的 amr = %q, 期望 %q", got, "pwd otp")
	}
	if got := amrOf(random + "~pwd~pwd"); got != "" {
		t.Errorf("不合法的后缀取出了 %q", got)
	}
}
