package localaccount

import (
	"reflect"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
)

func TestMethodTraits_覆盖全部方式(t *testing.T) {
	for _, k := range AllMethodKinds() {
		if _, ok := methodTraits[k]; !ok {
			t.Errorf("%s 没有登记它算哪一类因素", k)
		}
	}
	if len(methodTraits) != len(AllMethodKinds()) {
		t.Error("methodTraits 里有不在 AllMethodKinds 的方式")
	}
}

func TestAuthenticationOf(t *testing.T) {
	at := time.Date(2030, 1, 2, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		factors []flow.Factor
		level   AssuranceLevel
		amr     []string
		methods []MethodKind
	}{
		{"口令", []flow.Factor{factorOf(MethodPassword, at)}, AssuranceAAL1, []string{"pwd"}, []MethodKind{MethodPassword}},
		{"邮箱验证码: 一级、不进 amr", []flow.Factor{factorOf(MethodEmailCode, at)}, AssuranceAAL1, nil, []MethodKind{MethodEmailCode}},
		{"上游没说多因素", []flow.Factor{upstreamFactor([]string{"pwd"}, at)}, AssuranceAAL1, []string{"pwd"}, []MethodKind{MethodUpstream}},
		{"上游声明了多因素", []flow.Factor{upstreamFactor([]string{"pwd", "otp", "mfa"}, at)}, AssuranceAAL2, []string{"pwd", "otp", "mfa"}, []MethodKind{MethodUpstream}},
		{"口令 + TOTP", []flow.Factor{factorOf(MethodPassword, at), factorOf(MethodTOTP, at.Add(time.Minute))}, AssuranceAAL2, []string{"pwd", "otp", "mfa"}, []MethodKind{MethodPassword, MethodTOTP}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := flow.Complete(flow.State{Kind: flow.KindSignIn, UserID: "u1", Factors: c.factors})
			if err != nil {
				t.Fatal(err)
			}
			got := authenticationOf(r)
			if got.UserID != "u1" || got.Level != c.level || !reflect.DeepEqual(got.AMR, c.amr) || !reflect.DeepEqual(got.Methods, c.methods) {
				t.Fatalf("得到 %+v", got)
			}
		})
	}
	// 共享的 amr 切片不能被调用方改坏 (每次给一份拷贝)
	f := factorOf(MethodPassword, at)
	f.AMR[0] = "x"
	if factorOf(MethodPassword, at).AMR[0] != "pwd" {
		t.Fatal("methodTraits 的 amr 被改坏了")
	}
}
