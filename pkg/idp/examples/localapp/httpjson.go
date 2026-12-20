package localapp

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// maxBodyBytes 请求体的上限 (先限量, 再做事)。
const maxBodyBytes = 16 << 10

// decodeJSON 读请求体: 有上限、不认识的字段报错。
func (a *App) decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		a.writeJSON(w, r, http.StatusBadRequest, errorBody{Error: string(localaccount.CodeInvalidRequest)})
		return false
	}
	return true
}

// writeJSON 响应里可能有令牌与码: 一律不缓存。
func (a *App) writeJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		// 状态行已经写出, 只能留痕 (多半是客户端已断开)
		a.logger.DebugContext(r.Context(), "写响应失败", "path", r.URL.Path, "err", err)
	}
}

// errorBody 错误的响应: 只有稳定的码与结构化字段, 不带内部的错误文字 (文案由前端按码选)。
type errorBody struct {
	Error string `json:"error"`
	// Problems 新口令的问题 (password_rejected)
	Problems []problemBody `json:"problems,omitempty"`
	// RetryAfterSeconds、Dimension 被限时还要等多久、哪一维 (throttled)
	RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
	Dimension         string `json:"dimension,omitempty"`
	// Flow、Offered 要近期认证时 (reauth_required) 已经开好的那条近期认证的句柄与能用的方式: 前端直接 /session/elevate
	Flow    string                    `json:"flow,omitempty"`
	Offered []localaccount.MethodKind `json:"offered,omitempty"`
}

// problemBody 新口令的一个问题 (localaccount.PasswordProblem 的 JSON 形状)。
type problemBody struct {
	Field   string         `json:"field"`
	Problem string         `json:"problem"`
	Params  map[string]int `json:"params,omitempty"`
}

// 应用自己的错误码 (库的码之外)。
const (
	errCodeUnauthorized = "unauthorized" // 没带、或带了无效的 access 令牌 / refresh cookie
	errCodeForbidden    = "forbidden"    // 不是管理员, 或管理员也不许做这件事
	errCodeLastAdmin    = "last_admin"   // 至少留一个管理员
	errCodeInternal     = "internal"
)

// writeError 库的错误按码映射成状态与响应体 (localaccount.HTTPStatus 是便利的默认映射); 码以外的错误一律 500,
// 原因只进日志。
func (a *App) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, ErrLastAdmin) {
		a.writeJSON(w, r, http.StatusConflict, errorBody{Error: errCodeLastAdmin})
		return
	}
	var e *localaccount.Error
	code := localaccount.CodeOf(err)
	if code == "" || code == localaccount.CodeLookupUnavailable || code == localaccount.CodeMisconfigured {
		a.logger.ErrorContext(r.Context(), "请求失败", "path", r.URL.Path, "err", err)
	}
	if code == "" {
		a.writeJSON(w, r, http.StatusInternalServerError, errorBody{Error: errCodeInternal})
		return
	}
	body := errorBody{Error: string(code)}
	if errors.As(err, &e) {
		body.Dimension = string(e.Dimension)
		for _, p := range e.Problems {
			body.Problems = append(body.Problems, problemBody{Field: p.Field, Problem: p.Problem, Params: p.Params})
		}
		if e.RetryAfter > 0 {
			body.RetryAfterSeconds = int(math.Ceil(e.RetryAfter.Seconds()))
			w.Header().Set("Retry-After", strconv.Itoa(body.RetryAfterSeconds))
		}
	}
	a.writeJSON(w, r, localaccount.HTTPStatus(code), body)
}
