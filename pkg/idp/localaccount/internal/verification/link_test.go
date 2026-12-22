package verification

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func linkCodes(t *testing.T, st Store, now *time.Time) *Codes {
	t.Helper()
	c, err := NewCodes(Options{Store: st, Current: []byte("0123456789abcdef"), Format: FormatLink, TTL: time.Hour, Now: func() time.Time { return *now }})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// 各自一行、互不顶替; 不限次; 过期与用过的不认; 存储里没有随机串本身。
func TestLink_各自一行(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	st := newFakeStore()
	c := linkCodes(t, st, &now)
	tokens := []string{GenerateLinkToken(), GenerateLinkToken()}
	for _, token := range tokens {
		if len(token) < 22 || strings.ContainsAny(token, "+/=") {
			t.Fatalf("随机串不够长, 或放进网址要转义: %q", token)
		}
		if err := c.IssueLink(ctx, "link", token, "for "+token[:4]); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range st.rows {
		if strings.Contains(r.rec.Subject+string(r.hash), tokens[0]) || !strings.HasPrefix(r.rec.Subject, "\x00") {
			t.Errorf("存储里有随机串, 或主体会与用户编号撞: %q", r.rec.Subject)
		}
	}
	for range 20 {
		if _, err := c.Verify(ctx, "link", LinkSubject(tokens[1]), tokens[0]); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("别的随机串的那一行: %v", err)
		}
	}
	for _, token := range tokens {
		p, err := c.Verify(ctx, "link", LinkSubject(token), token)
		if err != nil || p.Payload != "for "+token[:4] {
			t.Fatalf("%+v, %v", p, err)
		}
	}
	p, _ := c.Verify(ctx, "link", LinkSubject(tokens[0]), tokens[0])
	if _, err := c.Consume(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verify(ctx, "link", LinkSubject(tokens[0]), tokens[0]); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("用过的还认: %v", err)
	}
	now = now.Add(time.Hour)
	if _, err := c.Verify(ctx, "link", LinkSubject(tokens[1]), tokens[1]); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("过期的还认: %v", err)
	}
	if _, err := c.Issue(ctx, "link", "u-1", ""); !errors.Is(err, ErrConfig) {
		t.Errorf("链接要用 IssueLink 写入: %v", err)
	}
}

func TestPending(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	c, err := NewCodes(Options{Store: newFakeStore(), Current: []byte("0123456789abcdef"), TTL: time.Minute, MaxAttempts: 5, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Issue(ctx, "p", "u-1", ""); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		subject string
		after   time.Duration
		want    bool
	}{{"u-1", 0, true}, {"u-2", 0, false}, {"u-1", time.Minute, false}} {
		now = now.Add(x.after)
		if got, err := c.Pending(ctx, "p", x.subject); err != nil || got != x.want {
			t.Errorf("%s %s 之后: %v, %v", x.subject, x.after, got, err)
		}
	}
}
