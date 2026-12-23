package admission

import (
	"context"
	"errors"
	"testing"
)

func TestAdmission(t *testing.T) {
	ctx := context.Background()
	t.Run("All 放行", func(t *testing.T) {
		if err := All().Admit(ctx, Request{Email: "a@example.com"}); err != nil {
			t.Error(err)
		}
	})
	t.Run("None 拒绝", func(t *testing.T) {
		if !errors.Is(None().Admit(ctx, Request{}), ErrDenied) {
			t.Error("None 应当拒绝")
		}
	})
	t.Run("空名单 = 拒绝所有, 而不是放行所有", func(t *testing.T) {
		if !errors.Is(EmailDomains().Admit(ctx, Request{Email: "a@example.com"}), ErrDenied) {
			t.Error("空名单必须拒绝")
		}
	})
	t.Run("域名命中放行, 未命中拒绝", func(t *testing.T) {
		a := EmailDomains("example.com", " @Example.org ")
		if err := a.Admit(ctx, Request{Email: "u@Example.COM"}); err != nil {
			t.Errorf("大小写不同的同一域名应当放行: %v", err)
		}
		if err := a.Admit(ctx, Request{Email: "u@example.org"}); err != nil {
			t.Errorf("名单里带 @ 与空白的写法应当认得: %v", err)
		}
		if !errors.Is(a.Admit(ctx, Request{Email: "u@example.net"}), ErrDenied) {
			t.Error("未命中的域名应当拒绝")
		}
		if !errors.Is(a.Admit(ctx, Request{Email: "no-at-sign"}), ErrDenied) {
			t.Error("没有 @ 的地址应当拒绝")
		}
		if !errors.Is(a.Admit(ctx, Request{Email: "u@sub.example.com"}), ErrDenied) {
			t.Error("子域名不是精确匹配, 应当拒绝")
		}
	})
}
