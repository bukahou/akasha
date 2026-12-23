package deadlock

import (
	"errors"
	"fmt"
	"testing"
)

// serverError 与 go-sql-driver/mysql 的 MySQLError 同样的形状 (真的驱动在 examples 里另测)。
type serverError struct {
	Number  uint16
	Message string
}

func (e *serverError) Error() string { return e.Message }

func TestIs(t *testing.T) {
	victim := &serverError{Number: 1213, Message: "deadlock"}
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"没有错误":        {nil, false},
		"死锁":          {victim, true},
		"包了两层":        {fmt.Errorf("外: %w", fmt.Errorf("内: %w", victim)), true},
		"合并的错误里有一个":   {errors.Join(errors.New("别的"), victim), true},
		"别的错误号":       {&serverError{Number: 1205}, false},
		"文字里有 1213":   {errors.New("Error 1213 (40001): Deadlock found"), false},
		"空指针":         {(*serverError)(nil), false},
		"没有 Number 的": {&wrapped{errors.New("x")}, false},
	} {
		if got := Is(c.err); got != c.want {
			t.Errorf("%s: %v, 期望 %v", name, got, c.want)
		}
	}
}

type wrapped struct{ error }

func TestRetryOnce(t *testing.T) {
	victim, other := &serverError{Number: 1213}, errors.New("别的错误")
	for name, c := range map[string]struct {
		results []error
		calls   int
		want    error
	}{
		"一次就成":     {[]error{nil}, 1, nil},
		"死锁后重来成了":  {[]error{victim, nil}, 2, nil},
		"第二次还是死锁":  {[]error{victim, victim, nil}, 2, victim},
		"重来时是别的错误": {[]error{victim, other}, 2, other},
		"不是死锁的不重来": {[]error{other, nil}, 1, other},
	} {
		calls := 0
		err := RetryOnce(func() error { calls++; return c.results[calls-1] })
		if calls != c.calls || !errors.Is(err, c.want) {
			t.Errorf("%s: 跑了 %d 次得到 %v, 期望 %d 次与 %v", name, calls, err, c.calls, c.want)
		}
	}
}
