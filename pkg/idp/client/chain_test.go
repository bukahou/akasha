package client

import (
	"context"
	"errors"
	"testing"
)

type stubDirectory struct {
	c   *Client
	err error
	n   int
}

func (s *stubDirectory) FindByClientID(context.Context, string) (*Client, error) {
	s.n++
	return s.c, s.err
}

// TestChain 依次查, 第一个认得的为准; 「没登记」之外的错误原样返回, 不再往后查。
func TestChain(t *testing.T) {
	ctx := t.Context()
	a := &Client{ClientID: "a"}
	found := &stubDirectory{c: a}
	missing := &stubDirectory{err: ErrClientNotFound}
	broken := &stubDirectory{err: &MetadataError{Reason: "status"}}

	if c, err := (Chain{missing, found}).FindByClientID(ctx, "x"); err != nil || c != a {
		t.Errorf("后一个认得时: %v %v", c, err)
	}
	if c, err := (Chain{found, broken}).FindByClientID(ctx, "x"); err != nil || c != a || broken.n != 0 {
		t.Errorf("前一个认得时不该再查后一个: %v %v (后一个被查 %d 次)", c, err, broken.n)
	}
	var me *MetadataError
	if _, err := (Chain{missing, broken, found}).FindByClientID(ctx, "x"); !errors.As(err, &me) {
		t.Errorf("中间一个出错时应原样返回: %v", err)
	}
	if _, err := (Chain{missing, missing}).FindByClientID(ctx, "x"); !errors.Is(err, ErrClientNotFound) {
		t.Errorf("都不认得时: %v", err)
	}
	if _, err := (Chain{}).FindByClientID(ctx, "x"); !errors.Is(err, ErrClientNotFound) {
		t.Errorf("空链: %v", err)
	}
}
