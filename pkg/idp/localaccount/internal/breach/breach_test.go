package breach

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestNoop_返回Skipped而不是Clean(t *testing.T) {
	res, err := Noop().Check(context.Background(), "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != Skipped {
		t.Fatalf("不检查的实现应返回 Skipped, 得到 %v (Clean 等于断言没泄露过, 而它根本没查)", res.Verdict)
	}
}

func TestVerdict_零值是Unknown(t *testing.T) {
	var zero Verdict
	if zero != Unknown {
		t.Fatalf("零值应为 Unknown, 得到 %v", zero)
	}
}

// SHA-1("password") = 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
const passwordSuffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"

func TestPwned_只发前5位(t *testing.T) {
	var mu sync.Mutex
	var gotPath, gotPadding, gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotPath, gotPadding, gotUA = r.URL.Path, r.Header.Get("Add-Padding"), r.Header.Get("User-Agent")
		mu.Unlock()
		_, _ = w.Write([]byte("0000000000000000000000000000000000A:1\n"))
	}))
	defer srv.Close()

	c := Pwned(WithPwnedBaseURL(srv.URL), WithPwnedHTTPClient(srv.Client()))
	if _, err := c.Check(context.Background(), "password"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/range/5BAA6" {
		t.Errorf("请求路径 = %q, 期望 /range/5BAA6: 只有前 5 位可以出网", gotPath)
	}
	if strings.Contains(gotPath, "61E4C9B93F3F") {
		t.Error("完整哈希出现在了网址里")
	}
	if gotPadding != "true" {
		t.Error("缺 Add-Padding 头: 响应体大小本身是可观测的前缀指纹")
	}
	if gotUA == "" {
		t.Error("缺 User-Agent")
	}
}

func TestPwned_命中与未命中(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("0000000000000000000000000000000000A:5\r\n" +
			passwordSuffix + ":9659365\r\n" +
			"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n"))
	}))
	defer srv.Close()
	c := Pwned(WithPwnedBaseURL(srv.URL), WithPwnedHTTPClient(srv.Client()))

	res, err := c.Check(context.Background(), "password")
	if err != nil || res.Verdict != Found || res.Count != 9659365 {
		t.Fatalf("应命中且带出次数, 得到 %+v (%v)", res, err)
	}
	res, err = c.Check(context.Background(), "这个口令的前缀不同所以不会命中")
	if err != nil || res.Verdict != Clean {
		t.Fatalf("未命中应为 Clean, 得到 %+v (%v)", res, err)
	}
}

func TestPwned_填充的假行不算命中(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(passwordSuffix + ":0\n"))
	}))
	defer srv.Close()
	c := Pwned(WithPwnedBaseURL(srv.URL), WithPwnedHTTPClient(srv.Client()))
	if res, _ := c.Check(context.Background(), "password"); res.Verdict == Found {
		t.Fatal("把填充的假行 (次数 0) 当成了命中: 那会让每个口令都被判为泄露")
	}
}

func TestPwned_失败返回Unknown而不是Clean(t *testing.T) {
	t.Run("上游 5xx", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		c := Pwned(WithPwnedBaseURL(srv.URL), WithPwnedHTTPClient(srv.Client()))
		res, err := c.Check(context.Background(), "password")
		if res.Verdict != Unknown || err == nil {
			t.Errorf("上游 5xx 应为 Unknown 并带错误, 得到 %v (%v)", res.Verdict, err)
		}
	})
	t.Run("连不上", func(t *testing.T) {
		c := Pwned(WithPwnedBaseURL("http://127.0.0.1:1"))
		if res, _ := c.Check(context.Background(), "password"); res.Verdict != Unknown {
			t.Errorf("连不上应为 Unknown, 得到 %v", res.Verdict)
		}
	})
}

func TestLocal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "top.txt")
	content := "# 注释行\n\n5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\n不是哈希的行\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LocalFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := c.Check(context.Background(), "password"); res.Verdict != Found || res.Count != 9659365 {
		t.Errorf("应命中, 得到 %+v", res)
	}
	if res, _ := c.Check(context.Background(), "一个不在集合里的口令"); res.Verdict != Clean {
		t.Errorf("未命中应为 Clean, 得到 %+v", res)
	}
}

func TestLocal_空集合必须拒绝构造(t *testing.T) {
	if _, err := Local(strings.NewReader("# 只有注释\n\n"), "empty"); !errors.Is(err, ErrEmptyDataset) {
		t.Fatalf("空数据集应以 ErrEmptyDataset 拒绝构造, 得到 %v", err)
	}
}

func TestLocal_装不上必须报错而不是降级(t *testing.T) {
	if _, err := LocalFile(filepath.Join(t.TempDir(), "不存在.txt")); err == nil {
		t.Fatal("文件不存在却构造成功: 配了离线实现却装不上是部署错误, 应在启动时失败")
	}
}

type stubChecker struct {
	res Result
	err error
}

func (s stubChecker) Check(context.Context, string) (Result, error) { return s.res, s.err }
func (s stubChecker) Kind() string                                  { return "stub" }

func TestEvaluate_四种结论的处置(t *testing.T) {
	errStub := errors.New("上游不可用")
	cases := []struct {
		name    string
		checker Checker
		want    Evaluation
	}{
		{"命中: 带出次数", stubChecker{res: Result{Verdict: Found, Count: 42}}, Evaluation{Outcome: OutcomeBreached, Count: 42, Checked: true}},
		{"查不成: 放行但标出不可用 (门面据此发降级事件)", stubChecker{res: Result{Verdict: Unknown}, err: errStub}, Evaluation{Outcome: OutcomeUnavailable, Err: errStub}},
		{"没启用: 放行, 不发事件", Noop(), Evaluation{Outcome: OutcomeNotChecked}},
		{"干净", stubChecker{res: Result{Verdict: Clean}}, Evaluation{Outcome: OutcomeClean, Checked: true}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Evaluate(context.Background(), c.checker, "x"); got != c.want {
				t.Errorf("得到 %+v, 期望 %+v", got, c.want)
			}
		})
	}
}

func TestEvaluate_默认实现下没有检查(t *testing.T) {
	c := Noop()
	if c.Kind() != "noop" {
		t.Errorf("默认实现的名字是 %q", c.Kind())
	}
	if ev := Evaluate(context.Background(), c, "x"); ev.Checked {
		t.Error("不检查的实现下 Checked 应为 false: 前端不能把它显示成「检查过且安全」")
	}
}
