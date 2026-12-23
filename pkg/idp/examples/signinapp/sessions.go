package signinapp

import (
	"context"
	"crypto/rand"
	"net/http"
	"sync"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 应用自己的登录会话 (两个入口都不管会话): 浏览器拿一个随机的会话号 (cookie), 服务端记着是谁、哪一种账号、
// 什么时候登录的。示例放在进程内存里 (重启即全部登出); 真实的应用按自己的方式存。
//
// cookie 是 SameSite=Lax: 从上游回来的那一跳是别的站点发起的顶级导航, Strict 的 cookie 在随后跳回本站时不会带上。
// 跨站提交由 http.CrossOriginProtection 挡 (routes.go)。

const (
	sessionCookie = "app_session"
	sessionTTL    = 12 * time.Hour
)

// appSession 一个登录会话。
type appSession struct {
	UserID account.UserID
	// Kind 账号的种类 (KindLocal / KindSocial): 注销走哪个入口由它定
	Kind string
	// Upstream 第三方账号经哪个上游登录的 (「再登录一次」的按钮用); 本地账号为空
	Upstream string
	// At 这次登录完成的时刻: 第三方账号是 UpstreamSignIn.At, 本地账号是 Authentication.At。注销要「刚登录过」时交回它
	At time.Time
	// Proof 本地账号这次登录的认证结果 (本地注册入口的注销要它); 第三方账号为零值
	Proof localaccount.Authentication

	created, expires time.Time
}

// sessionStore 会话表。它也是交给本地注册入口的 SessionRevoker: 找回口令、注销之后库调它踢掉这个账号的会话。
type sessionStore struct {
	now    func() time.Time
	secure bool

	mu   sync.Mutex
	byID map[string]*appSession
}

var _ localaccount.SessionRevoker = (*sessionStore)(nil)

func newSessionStore(now func() time.Time, secure bool) *sessionStore {
	return &sessionStore{now: now, secure: secure, byID: map[string]*appSession{}}
}

// start 新开一个会话、写 cookie。请求原来带的会话一并结束 (换了一个人登录时不留着前一个)。
func (s *sessionStore) start(w http.ResponseWriter, r *http.Request, sess appSession) {
	id := rand.Text()
	sess.created = s.now()
	sess.expires = sess.created.Add(sessionTTL)
	s.mu.Lock()
	if c, err := r.Cookie(sessionCookie); err == nil {
		delete(s.byID, c.Value)
	}
	s.byID[id] = &sess
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", MaxAge: int(sessionTTL / time.Second),
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode})
}

// current 请求带的会话; 没有或已过期时 ok 为 false。
func (s *sessionStore) current(r *http.Request) (appSession, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return appSession{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.byID[c.Value]
	if sess == nil {
		return appSession{}, false
	}
	if !s.now().Before(sess.expires) {
		delete(s.byID, c.Value)
		return appSession{}, false
	}
	return *sess, true
}

// end 结束请求带的会话、清 cookie。
func (s *sessionStore) end(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.byID, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode})
}

// endAllFor 结束这个账号的全部会话, 返回结束了几个。
func (s *sessionStore) endAllFor(userID account.UserID) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, sess := range s.byID {
		if sess.UserID == userID {
			delete(s.byID, id)
			n++
		}
	}
	return n
}

// RevokeUserSessions 本地注册入口在找回口令、改口令、注销之后调。
func (s *sessionStore) RevokeUserSessions(_ context.Context, userID account.UserID) (int, error) {
	return s.endAllFor(userID), nil
}

// RevokeSessionsCreatedBefore 登出所有人 (Admin.RevokeEveryone) 时调: 两种账号的会话都在这张表里, 一并结束。
func (s *sessionStore) RevokeSessionsCreatedBefore(_ context.Context, before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, sess := range s.byID {
		if sess.created.Before(before) {
			delete(s.byID, id)
			n++
		}
	}
	return n, nil
}

// RevokeOtherSessions 结束这个账号除 keepSessionID 之外的会话。
func (s *sessionStore) RevokeOtherSessions(_ context.Context, userID account.UserID, keepSessionID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, sess := range s.byID {
		if sess.UserID == userID && id != keepSessionID {
			delete(s.byID, id)
			n++
		}
	}
	return n, nil
}
