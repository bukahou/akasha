package idp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// # 内置形交给应用的两种句柄
//
//   - 请求句柄: 停车的授权请求。ResumeURL 拿到它, 应用原样交回 ContinueAuthorize
//   - 同意凭证: 一次要问的授权。ContinueAuthorize 交给应用, 用户决定后应用原样交回 ApproveConsent / DenyConsent
//
// 都是「内容 + HMAC」: 内容是停车的请求本身 (客户端发来的查询串, 本来就不是秘密) 与签出时刻, 应用与浏览器
// 看得到、改不了; 过期即无效 (时刻在签名里, 服务端自己判)。同意凭证另把「给谁看的」(应用的用户编号) 算进
// 签名, 却不写进内容 —— 拿去给别的用户允许, 或拿到别的请求上, 签名都对不上; 编号也不会出现在网址里。
//
// 不绑定浏览器: 认人是应用的事 (它的登录状态); 有效期内同一个句柄可以用不止一次, 每次签出的授权码
// 都只能兑换一次。密钥由 Secret 经 HKDF 派生, 两种用途各一个, 互相独立。

// 句柄的错误: 应用据此告诉用户「这个授权链接失效了, 请回到应用重新发起」。
var (
	// ErrInvalidHandle 请求句柄或同意凭证不是本服务签的、被改过、已过期, 或同意凭证不是给这个用户的
	//
	// Deprecated: 内置签发形不再提供 (给别的应用当登录服务只在 akasha 服务)。应用给外部程序 (MCP 客户端) 签令牌的入口以后另给。
	// 应用的登录改用 pkg/idp/sociallogin (第三方登录) 与 pkg/idp/localaccount (本地注册)。
	ErrInvalidHandle = errors.New("授权请求的句柄无效或已过期")
)

const (
	parkedHandleInfo  = "idp-parked-request-v1"
	consentTicketInfo = "idp-consent-ticket-v1"
	// refreshReuseInfo 续期重用宽限: 由交来的 refresh 算下一张的密钥 (不是句柄, 与上面两种一样由 Secret 派生)
	refreshReuseInfo = "idp-refresh-reuse-v1"
	// consentTicketTTL 同意凭证从交给应用到用户决定的时限 (与库的同意页相同)
	consentTicketTTL = 5 * time.Minute
)

// handleSealer 签发与核对两种句柄。
type handleSealer struct {
	parkedKey, consentKey []byte
	requestTTL            time.Duration
	now                   func() time.Time
}

func newHandleSealer(secret string, requestTTL time.Duration) *handleSealer {
	if requestTTL <= 0 {
		requestTTL = DefaultRequestTTL
	}
	return &handleSealer{
		parkedKey:  deriveKey(secret, parkedHandleInfo),
		consentKey: deriveKey(secret, consentTicketInfo),
		requestTTL: requestTTL,
		now:        time.Now,
	}
}

func deriveKey(secret, info string) []byte {
	key := make([]byte, 32)
	// HKDF 的输出长度远低于上限, 读不满只可能是实现错误
	if _, err := io.ReadFull(hkdf.New(sha256.New, []byte(secret), nil, []byte(info)), key); err != nil {
		panic("派生句柄密钥失败: " + err.Error())
	}
	return key
}

// handleBody 句柄的内容。
type handleBody struct {
	Next  string `json:"n"`
	Scope string `json:"s,omitempty"`
	At    int64  `json:"t"`
	// Parked 同意凭证里: 这次请求停车的时刻 (Unix 秒)。max_age 的判据要它 (见 op.Handler.ApproveParked)
	Parked int64 `json:"p,omitempty"`
}

// sealParked 停车的请求 next 的句柄。
func (s *handleSealer) sealParked(next string) string {
	return s.seal(s.parkedKey, "", handleBody{Next: next, At: s.now().Unix()})
}

// openParked 核对请求句柄, 返回停车的请求。
func (s *handleSealer) openParked(handle string) (string, error) {
	next, _, err := s.openParkedAt(handle)
	return next, err
}

// openParkedAt 同 openParked, 另返回停车的时刻 (整秒)。
func (s *handleSealer) openParkedAt(handle string) (string, time.Time, error) {
	b, err := s.open(s.parkedKey, "", handle, s.requestTTL)
	if err != nil {
		return "", time.Time{}, err
	}
	return b.Next, time.Unix(b.At, 0), nil
}

// sealConsent 给 userID 看的一次授权 (停车的请求 next、停车的时刻 parkedAt、给用户看的范围 scope) 的同意凭证。
func (s *handleSealer) sealConsent(next string, userID account.UserID, scope string, parkedAt time.Time) string {
	return s.seal(s.consentKey, string(userID), handleBody{Next: next, Scope: scope, At: s.now().Unix(), Parked: parkedAt.Unix()})
}

// openConsent 核对同意凭证是给 userID 的, 返回停车的请求、给用户看过的范围与停车的时刻。
func (s *handleSealer) openConsent(ticket string, userID account.UserID) (next, scope string, parkedAt time.Time, err error) {
	b, err := s.open(s.consentKey, string(userID), ticket, consentTicketTTL)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return b.Next, b.Scope, time.Unix(b.Parked, 0), nil
}

// seal base64url(内容) "." base64url(HMAC(key, bound \0 内容的 base64url))。
func (s *handleSealer) seal(key []byte, bound string, body handleBody) string {
	raw, err := json.Marshal(body)
	if err != nil {
		// 只有字符串与整数, 编码不会失败
		panic("编码句柄失败: " + err.Error())
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + base64.RawURLEncoding.EncodeToString(mac(key, bound, payload))
}

func (s *handleSealer) open(key []byte, bound, handle string, ttl time.Duration) (handleBody, error) {
	var b handleBody
	payload, sig, ok := strings.Cut(handle, ".")
	if !ok {
		return b, ErrInvalidHandle
	}
	// 严格解码: 末位多余的比特不为零的写法不认, 一个句柄只有一种写法
	got, err := strictBase64.DecodeString(sig)
	if err != nil || !hmac.Equal(got, mac(key, bound, payload)) {
		return b, ErrInvalidHandle
	}
	raw, err := strictBase64.DecodeString(payload)
	if err != nil || json.Unmarshal(raw, &b) != nil || b.Next == "" {
		return b, ErrInvalidHandle
	}
	issued := time.Unix(b.At, 0)
	if now := s.now(); now.Before(issued.Add(-time.Minute)) || !now.Before(issued.Add(ttl)) {
		return b, ErrInvalidHandle
	}
	return b, nil
}

var strictBase64 = base64.RawURLEncoding.Strict()

func mac(key []byte, bound, payload string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(bound))
	m.Write([]byte{0})
	m.Write([]byte(payload))
	return m.Sum(nil)
}
