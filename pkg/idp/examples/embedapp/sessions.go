package embedapp

import (
	"crypto/rand"
	"crypto/subtle"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp"
	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 应用自己的登录会话: 浏览器拿一个随机的会话号 (cookie), 服务端记着是谁、什么时候登录的、
// 这个会话挡跨站提交用的令牌。示例放在进程内存里 (重启即全部登出); 真实的应用按自己的方式存。

const (
	sessionCookie = "app_session"
	sessionTTL    = 12 * time.Hour
)

type session struct {
	member account.UserID
	// signedInAt 登录 (口令或上游) 的时刻: 交给身份内核当 auth_time, 也用来判断 max_age 与近期认证
	signedInAt time.Time
	// amr 这次登录用了哪些认证方式 (本地账号模块给的; 交给身份内核写进 id_token)
	amr []string
	// csrf 这个会话的表单都带它; 提交时比对 (cookie 是 SameSite=Lax, 再加一道)
	csrf string
}

type sessions struct {
	mu   sync.Mutex
	byID map[string]*session
}

func newSessions() *sessions { return &sessions{byID: map[string]*session{}} }

// start 按一次认证结果 (本地账号模块的 Authentication) 新开一个会话, 写 cookie。
func (s *sessions) start(w http.ResponseWriter, auth localaccount.Authentication, secure bool) {
	id := rand.Text()
	s.mu.Lock()
	s.byID[id] = &session{member: auth.UserID, signedInAt: auth.At, amr: slices.Clone(auth.AMR), csrf: rand.Text()}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", MaxAge: int(sessionTTL / time.Second),
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
}

// current 请求带的会话; 没有或已过期返回 nil。
func (s *sessions) current(r *http.Request) *session {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.byID[c.Value]
	if sess == nil || time.Since(sess.signedInAt) > sessionTTL {
		delete(s.byID, c.Value)
		return nil
	}
	copied := *sess
	return &copied
}

// endFor 请求带的会话属于 member 时结束它 (删掉记录、清 cookie); 别人的会话不动。
func (s *sessions) endFor(w http.ResponseWriter, r *http.Request, member account.UserID, secure bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess := s.byID[c.Value]; sess != nil && sess.member == member {
		delete(s.byID, c.Value)
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
			HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	}
}

// endAll 结束这个成员的全部会话 (注销之后)。
func (s *sessions) endAll(member account.UserID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.byID {
		if sess.member == member {
			delete(s.byID, id)
		}
	}
}

// who 交给身份内核的身份 (是谁、什么时候、怎么登录的)。
func (sess *session) who() idp.Authenticated {
	return idp.Authenticated{UserID: sess.member, At: sess.signedInAt, AMR: slices.Clone(sess.amr)}
}

// checkCSRF 表单里的令牌与会话的相同。
func (sess *session) checkCSRF(r *http.Request) bool {
	return subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.csrf)) == 1
}
