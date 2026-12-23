package readiness

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// fakeProvider 上游的测试替身: Ready 返回 ready。
type fakeProvider struct {
	name  string
	ready error
}

func (p fakeProvider) Name() string { return p.name }
func (p fakeProvider) Begin(http.ResponseWriter, string) (string, error) {
	return "", nil
}
func (p fakeProvider) Complete(http.ResponseWriter, *http.Request) (account.UpstreamIdentity, string, error) {
	return account.UpstreamIdentity{}, "", nil
}
func (p fakeProvider) Ready() error { return p.ready }

var errDown = errors.New("还没取到发现文档")

// 每个上游一项, 顺序与上游相同, 名字 upstream-<上游名>, 都是非必需项; 探测的结果就是上游的 Ready。
func TestUpstreamChecks(t *testing.T) {
	checks := UpstreamChecks([]federation.Provider{fakeProvider{name: "zeta", ready: errDown}, fakeProvider{name: "alpha"}})
	if len(checks) != 2 || checks[0].Name != "upstream-zeta" || checks[1].Name != "upstream-alpha" {
		t.Fatalf("检查项 %+v", checks)
	}
	for _, c := range checks {
		if !c.Optional {
			t.Errorf("%s 应是非必需项", c.Name)
		}
	}
	if err := checks[0].Probe(context.Background()); !errors.Is(err, errDown) {
		t.Errorf("没就绪的上游: %v", err)
	}
	if err := checks[1].Probe(context.Background()); err != nil {
		t.Errorf("就绪的上游: %v", err)
	}
	if got := UpstreamChecks(nil); len(got) != 0 {
		t.Errorf("没有上游: %+v", got)
	}
}
