package idp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/federation"
)

// # 内置形里与账号有关的入口
//
// 绑定上游 (BeginLink)、上游再认证 (BeginReauth)、解绑 (UnlinkUpstream)、列出 (LinkedUpstreams)、注销
// (DeleteAccount、AdminDeleteAccount)。规则都在 account (一个上游身份只属于一个账号、最后一种登录方式不能去掉、
// 注销的顺序), 这里只走往返、核对近期认证、发事件。托管形没有这些入口 (返回 ErrNotEmbedded): akasha 服务
// 不开本地账号, 认证入口只有上游联邦。

// DefaultReauthWindow 绑定、解绑、注销默认要的近期认证: 登录 (或再认证) 到现在不超过 10 分钟。
const DefaultReauthWindow = 10 * time.Minute

// 账号这一侧入口的错误 (另见 ErrNotEmbedded、ErrReauthenticate)。
var (
	// ErrNotConfigured 这个入口要的配置没给 (错误里写着缺哪一样)
	ErrNotConfigured = errors.New("身份内核没有配置这个入口要的东西")
	// ErrAccountDisabled 账号不存在或现在不能用 (Enabled 为 false)
	ErrAccountDisabled = errors.New("账号不可用")
	// ErrUnknownUpstream 没有这个名字的上游
	ErrUnknownUpstream = errors.New("没有这个上游")
	// ErrUpstreamUnavailable 上游暂不可用 (还没取到它的发现文档), 稍后重试
	ErrUpstreamUnavailable = federation.ErrUpstreamUnavailable
	// ErrIdentityTaken 要绑的上游身份已属于另一个账号 (不合并)
	ErrIdentityTaken = account.ErrIdentityTaken
	// ErrLastSignInMethod 要去掉的是账号仅剩的一种登录方式
	ErrLastSignInMethod = account.ErrLastSignInMethod
	// ErrUpstreamNotLinked 要解绑的上游身份没有绑在这个账号上 (UnlinkUpstream 收的是身份键, 不是上游名)
	ErrUpstreamNotLinked = account.ErrIdentityNotLinked
	// errNotSignedIn 交来的 Authenticated 没有用户编号
	errNotSignedIn = errors.New("没有已登录的用户 (Authenticated.UserID 为空)")
)

// accountSide 这些入口要的东西 (只在内置形; 托管形为 nil)。
type accountSide struct {
	store      account.Store
	identities account.IdentityLinker
	local      account.LocalAccountHooks
	tombstones account.StableKeyTombstones
	deletion   DeletionConfig
	signIn     SignIn
	window     time.Duration
	intents    *intentCookies
	// failedPage 应用没给 UpstreamFailed 时 (发起之后配置换过) 显示的库的提示页
	failedPage func(w http.ResponseWriter, r *http.Request, reason string)
	providers  map[string]federation.Provider
	logger     *slog.Logger
	events     audit.Observer
	now        func() time.Time
}

func newAccountSide(cfg Config, providers []federation.Provider, failedPage func(http.ResponseWriter, *http.Request, string)) *accountSide {
	window := cfg.SignIn.ReauthWindow
	if window <= 0 {
		window = cfg.AccountPolicy.Local.ReauthWindow
	}
	if window <= 0 {
		window = DefaultReauthWindow
	}
	byName := make(map[string]federation.Provider, len(providers))
	for _, p := range providers {
		byName[p.Name()] = p
	}
	return &accountSide{
		store: cfg.Accounts, identities: cfg.Identities, local: cfg.AccountPolicy.Local, tombstones: cfg.Tombstones,
		deletion: cfg.Deletion, signIn: cfg.SignIn, window: window,
		intents:    newIntentCookies(cfg.Secret, cfg.Upstreams, cfg.Mount, IssuerIsHTTPS(cfg.Issuer)),
		failedPage: failedPage, providers: byName, logger: cfg.Logger, events: cfg.Events, now: time.Now,
	}
}

func (a *accountSide) log() *slog.Logger {
	if a.logger == nil {
		return slog.Default()
	}
	return a.logger
}

func (a *accountSide) emit(ctx context.Context, e audit.Event) {
	audit.Notify(ctx, a.logger, a.events, e)
}

// authTimeSkew 应用给的登录时刻最多可以比本机时钟晚多少 (与授权请求的判据相同)。
const authTimeSkew = time.Minute

// signedIn who 是一个已登录的用户, 登录时刻不是零值、不在将来。
func (a *accountSide) signedIn(who Authenticated) error {
	if who.UserID == "" {
		return errNotSignedIn
	}
	if who.At.IsZero() || who.At.After(a.now().Add(authTimeSkew)) {
		return fmt.Errorf("%w: 登录时刻为零值或在将来", ErrReauthenticate)
	}
	return nil
}

// recent 近期认证: 已登录, 且登录到现在不超过 ReauthWindow。
func (a *accountSide) recent(who Authenticated) error {
	if err := a.signedIn(who); err != nil {
		return err
	}
	if a.now().Sub(who.At) > a.window {
		return fmt.Errorf("%w: 这个操作要近期认证 (%s 之内)", ErrReauthenticate, a.window)
	}
	return nil
}

// usableUser 现在能用的用户; 不存在或停用 → ErrAccountDisabled。
func (a *accountSide) usableUser(ctx context.Context, id account.UserID) (*account.User, error) {
	u, err := a.store.GetUserByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("读取用户: %w", err)
	}
	if !u.Usable() {
		return nil, ErrAccountDisabled
	}
	return u, nil
}

// notifyMethods 绑定、解绑之后通知本人 (用法 ③ 由本地账号模块发信); 它 panic 时拦下并留痕。
func (a *accountSide) notifyMethods(ctx context.Context, userID account.UserID, change account.MethodChange) {
	if a.local.MethodsChanged == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			a.log().ErrorContext(ctx, "登录方式变化的通知 panic, 已忽略", "event", eventNotifyPanicked, "change", string(change))
		}
	}()
	a.local.MethodsChanged(ctx, userID, change)
}

// localMethods 解绑时数本地凭据的函数 (没有本地账号模块 = 0 条)。
func (a *accountSide) localMethods(userID account.UserID) account.LocalMethods {
	return func(ctx context.Context) (int, error) {
		if a.local.SignInMethods == nil {
			return 0, nil
		}
		return a.local.SignInMethods(ctx, userID)
	}
}

// failed 带意图的往返没成功: 发事件, 交给应用的 UpstreamFailed (Intent 已填)。
func (a *accountSide) failed(w http.ResponseWriter, r *http.Request, f federation.UpstreamFailure, userID account.UserID, detail string) {
	kind := audit.UpstreamFailed
	if f.Intent == federation.IntentLink && userID != "" {
		kind = audit.IdentityLinkFailed
	}
	a.emit(r.Context(), audit.Event{Kind: kind, UserID: userID, Provider: f.Provider, Reason: f.Reason, Detail: detail})
	if a.signIn.UpstreamFailed == nil {
		a.failedPage(w, r, f.Reason)
		return
	}
	a.signIn.UpstreamFailed(w, r, f)
}

// 留痕日志的事件名。
const (
	eventIntentStarted  = "federation.intent_started"
	eventIntentRejected = "federation.intent_rejected"
	eventNotifyPanicked = "account.methods_notify_panicked"
)
