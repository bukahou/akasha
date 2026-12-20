package localaccount

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestAllCodes_不重复且都有HTTP状态(t *testing.T) {
	seen := map[Code]bool{}
	for _, c := range AllCodes() {
		if c == "" || seen[c] {
			t.Errorf("码重复或为空: %q", c)
		}
		seen[c] = true
		if _, ok := httpStatus[c]; !ok {
			t.Errorf("%s 没有 HTTP 状态", c)
		}
	}
	if len(httpStatus) != len(AllCodes()) {
		t.Errorf("HTTP 状态表 %d 项, 码 %d 个: 有不在 AllCodes 里的码", len(httpStatus), len(AllCodes()))
	}
	if HTTPStatus("nope") != http.StatusInternalServerError {
		t.Error("认不出的码给 500")
	}
	if HTTPStatus(CodeThrottled) != http.StatusTooManyRequests || HTTPStatus(CodeInvalidCredentials) != http.StatusUnauthorized {
		t.Error("常用的几个码的状态不对")
	}
}

func TestError_可以按码判断并取出结构化字段(t *testing.T) {
	inner := &Error{Code: CodeThrottled, RetryAfter: 2 * time.Minute, Dimension: DimensionAccount}
	err := fmt.Errorf("登录: %w", inner)
	if !errors.Is(err, CodeThrottled) || errors.Is(err, CodeInvalidCredentials) {
		t.Fatal("errors.Is 应按码判断")
	}
	var e *Error
	if !errors.As(err, &e) || e.RetryAfter != 2*time.Minute || e.Dimension != DimensionAccount {
		t.Fatalf("取不出结构化字段: %+v", e)
	}
	if CodeOf(err) != CodeThrottled || CodeOf(errors.New("x")) != "" || CodeOf(CodeEmailTaken) != CodeEmailTaken {
		t.Fatal("CodeOf 不对")
	}
	cause := errors.New("连接断了")
	w := wrapError(CodeLookupUnavailable, "查用户", cause)
	if !errors.Is(w, cause) || !errors.Is(w, CodeLookupUnavailable) {
		t.Fatal("包着的原因要能取出")
	}
	if !errors.Is(NewError(CodeUsernameTaken, "撞唯一"), CodeUsernameTaken) {
		t.Fatal("存储实现用 NewError 报的码要能认出")
	}
}

func TestProblems_不重复(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range AllProblems() {
		if p == "" || seen[p] {
			t.Errorf("问题重复或为空: %q", p)
		}
		seen[p] = true
	}
}
