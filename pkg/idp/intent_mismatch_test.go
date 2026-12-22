package idp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// lookalikeStore 不管问哪个上游身份都交回同一行 (排序规则不按字节比较的表, 问只差大小写的编号时就是这样)。
type lookalikeStore struct {
	*account.MemoryStore
	row account.FederatedIdentity
}

func (s lookalikeStore) GetIdentity(context.Context, string, string) (*account.FederatedIdentity, error) {
	row := s.row
	return &row, nil
}

// 上游再认证: 回来的编号与账号绑着的只差大小写, 是另一个人, 不算数; 逐字节相同的才算。
func TestCompleteReauth_编号逐字节相同才算(t *testing.T) {
	owner := account.UserID("user-1")
	passed := 0
	a := &accountSide{
		store:  lookalikeStore{account.NewMemoryStore(), account.FederatedIdentity{UserID: owner, Provider: "idp", Subject: "alice"}},
		signIn: SignIn{AfterReauth: func(http.ResponseWriter, *http.Request, ReauthResult) { passed++ }},
		now:    time.Now,
	}
	reauth := func(subject string) (reason string) {
		a.completeReauth(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), "idp",
			account.UpstreamIdentity{Provider: "idp", Subject: subject}, "", owner,
			func(_, why string, _ account.UserID, _ string) bool { reason = why; return true })
		return reason
	}
	if why := reauth("Alice"); why != federation.ReasonInternal || passed != 0 {
		t.Errorf("只差大小写的编号: 原因 %q, 通过 %d 次", why, passed)
	}
	if why := reauth("alice"); why != "" || passed != 1 {
		t.Errorf("本人的编号: 原因 %q, 通过 %d 次", why, passed)
	}
}
