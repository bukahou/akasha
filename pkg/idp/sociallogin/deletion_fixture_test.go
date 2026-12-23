package sociallogin

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/conformance"
)

// 注销测试的替身与小工具: 会在某一步失败一次的停用与删除、记下调用的应用钩子。

// flakyEraser 内存账号存储的停用与删除; failOnce 里的那一步失败一次。
type flakyEraser struct {
	store *countingStore
	mu    sync.Mutex
	fail  map[account.DeletionStep]bool
}

var errFlaky = errors.New("存储暂时不可用")

func (e *flakyEraser) failing(step account.DeletionStep) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fail[step] {
		delete(e.fail, step)
		return true
	}
	return false
}

func (e *flakyEraser) MarkDeleting(ctx context.Context, id account.UserID) error {
	if e.failing(account.DeletionDisable) {
		return errFlaky
	}
	return e.store.MarkDeleting(ctx, id)
}

func (e *flakyEraser) DeleteUser(ctx context.Context, id account.UserID) error {
	if e.failing(account.DeletionDeleteUser) {
		return errFlaky
	}
	return e.store.DeleteUser(ctx, id)
}

// withFlakyEraser 注销用 flakyEraser (账号存储还是那一份)。
func withFlakyEraser(e *flakyEraser) func(h *harness, c *Config) {
	return func(h *harness, c *Config) {
		e.store = h.accounts
		e.fail = map[account.DeletionStep]bool{}
		c.Deletion.Eraser = e
	}
}

// hookLog 应用的注销钩子被调到的次数与用户。
type hookLog struct {
	mu            sync.Mutex
	before, after []account.UserID
	veto          error
	afterFails    int
}

func (l *hookLog) hooks() account.DeleteHooks {
	return account.DeleteHooks{
		Before: func(_ context.Context, id account.UserID) error {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.before = append(l.before, id)
			return l.veto
		},
		After: func(_ context.Context, id account.UserID) error {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.after = append(l.after, id)
			if l.afterFails > 0 {
				l.afterFails--
				return errFlaky
			}
			return nil
		},
	}
}

// signedIn 经上游登录一次, 返回应用会话里该记的。
func (h *harness) signedIn(t *testing.T, user conformance.TestUser) SignedIn {
	t.Helper()
	h.signIn(t, conformance.NewBrowser(t, nil), user, "")
	s := h.lastSignIn(t)
	return SignedIn{UserID: s.User.ID, At: s.At}
}

// gone 用户行与上游身份关联都没了。
func (h *harness) gone(t *testing.T, id account.UserID, user conformance.TestUser) bool {
	t.Helper()
	u, err := h.accounts.GetUserByID(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := h.accounts.GetIdentity(t.Context(), h.up.URL, user.Key)
	if err != nil {
		t.Fatal(err)
	}
	return u == nil && fi == nil
}

func (h *harness) deletionEvents() []string {
	var out []string
	for _, k := range h.eventKinds() {
		if strings.HasPrefix(k, "account.") {
			out = append(out, k)
		}
	}
	return out
}
