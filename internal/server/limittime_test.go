package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"
)

// TestLimitTime_卡住的请求被叫停 数据库卡住 (不断开、也不回话) 时语句会一直等 ctx: 时限到了要返回, 而且要早于写响应的时限,
// 出错的响应才写得出去。
func TestLimitTime_卡住的请求被叫停(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mux := http.NewServeMux()
		var stopped error
		mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
			stopped = r.Context().Err()
			w.WriteHeader(http.StatusInternalServerError)
		})
		begin := time.Now()
		w := httptest.NewRecorder()
		Wrap(mux, Options{}).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/token", nil))
		if took := time.Since(begin); took != requestTimeout || !errors.Is(stopped, context.DeadlineExceeded) || w.Code != http.StatusInternalServerError {
			t.Errorf("用了 %v (%v), 回 %d", took, stopped, w.Code)
		}
	})
	if requestTimeout >= writeTimeout {
		t.Errorf("请求的时限 %v 不短于写响应的时限 %v: 到时限时响应已经写不出去了", requestTimeout, writeTimeout)
	}
}
