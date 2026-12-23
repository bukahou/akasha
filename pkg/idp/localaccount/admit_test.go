package localaccount_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

func TestAdmit_与注册共用一份准入(t *testing.T) {
	adm, err := localaccount.AdmitEmailDomains("example.com")
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *localaccount.Config) { c.Admission = adm })
	ctx := context.Background()
	if err := h.a.Admit(ctx, localaccount.AdmitRequest{Provider: "example", Email: "a@example.com"}); err != nil {
		t.Fatalf("名单里的域名: %v", err)
	}
	err = h.a.Admit(ctx, localaccount.AdmitRequest{Provider: "example", Email: "a@example.org"})
	if !errors.Is(err, localaccount.CodeAdmissionDenied) {
		t.Fatalf("名单外的域名: %v", err)
	}
	none := newHarness(t, func(c *localaccount.Config) { c.Admission = localaccount.AdmitNone() })
	if err := none.a.Admit(ctx, localaccount.AdmitRequest{Email: "a@example.com"}); !errors.Is(err, localaccount.CodeAdmissionDenied) {
		t.Fatalf("AdmitNone: %v", err)
	}
	if err := newHarness(t).a.Admit(ctx, localaccount.AdmitRequest{}); err != nil {
		t.Fatalf("没给准入 = AdmitAll: %v", err)
	}
}

func TestThrottleRules(t *testing.T) {
	r := newHarness(t).a.ThrottleRules()
	want := localaccount.ThrottleRules{Threshold: 10, SourceThreshold: 50, Ceiling: 20, DecayInterval: 5 * time.Minute, MaxLockout: 55 * time.Minute, SourceDimension: true}
	if r != want {
		t.Fatalf("默认规则: %+v", r)
	}
	off := newHarness(t, func(c *localaccount.Config) {
		c.Policy.Login.SourceDimension = localaccount.SourceDimensionOff
		c.Policy.Login.CorrectPasswordBypassesLockout = true
	}).a.ThrottleRules()
	if off.SourceDimension || !off.CorrectPasswordBypassesLockout {
		t.Fatalf("开关: %+v", off)
	}
}
