package op

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// RFC 7636 §4.1: code_verifier 是 43-128 个字符的高熵随机串。
// 太短 = 熵不足, 截获 challenge 后可暴力反推; 太长 = 拒绝服务面。
// 字符集限定 [A-Za-z0-9-._~] 全 ASCII, 故字节数即字符数 (见 isValidVerifier)。
const (
	pkceVerifierMinLen = 43
	pkceVerifierMaxLen = 128
)

// isValidVerifier code_verifier 是否合 RFC 7636 §4.1: 43-128 个 unreserved 字符
// (ALPHA / DIGIT / "-" / "." / "_" / "~")。
func isValidVerifier(v string) bool {
	if len(v) < pkceVerifierMinLen || len(v) > pkceVerifierMaxLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		b := v[i]
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
			b == '-' || b == '.' || b == '_' || b == '~') {
			return false
		}
	}
	return true
}

// IssueCode 签发一次性授权码, 用户就是刚刚完成认证的 (auth_time 是现在)。
func (s *Service) IssueCode(ctx context.Context, req *AuthorizeRequest, userID account.UserID) (string, error) {
	return s.IssueCodeAt(ctx, req, userID, time.Now())
}

// IssueCodeAt 同 IssueCode, 用户完成认证的时刻 (auth_time) 由调用方给: 中间可能隔着同意页, 续跑时由应用给 (见 ResumeParked)。
func (s *Service) IssueCodeAt(ctx context.Context, req *AuthorizeRequest, userID account.UserID, authenticatedAt time.Time) (string, error) {
	code, err := randomOpaque()
	if err != nil {
		return "", err
	}
	// 截到秒: auth_time 以秒计 (OIDC Core §2), 库里的列也只存到秒
	authTime := authenticatedAt.Truncate(time.Second)
	ac := &AuthCode{
		AuthTime:      &authTime,
		CodeHash:      HashOpaque(code),
		ClientID:      req.ClientID,
		UserID:        userID,
		RedirectURI:   req.RedirectURI,
		Scope:         req.Scope,
		Nonce:         req.Nonce,
		PKCEChallenge: req.CodeChallenge,
		ExpiresAt:     time.Now().Add(s.ttl.AuthCode),
		Resource:      req.Resource,
	}
	if err := s.records.InsertCode(ctx, ac); err != nil {
		return "", err
	}
	return code, nil
}

// ExchangeCode 后信道兑换: code + PKCE verifier + redirect_uri 三重校验 → 三 token。
// client 认证由 handler 先行完成 (clientID 已可信)。
//
// res 是这次请求带的资源 (handler 已确认登记过), 没带为 nil。它必须与授权时的一致:
// 授权时带了而兑换时没带、或反过来, 都是 ErrResourceMismatch (RFC 8707 §2.2)。
//
// consented 在签发之前核对用户的同意还在 (nil = 这个客户端不用同意): 撤销同意时已让没兑换的授权码过期, 这里再看一次 ——
// 撤销正好夹在签码与兑换之间、没被作废掉的那张, 不能再换出令牌。
func (s *Service) ExchangeCode(ctx context.Context, clientID, code, verifier, redirectURI string, res *resource.Resource,
	consented ConsentCheck) (*TokenSet, error) {
	// 必填参数与 verifier 的形状先于一切: 不合规的请求不碰存储 (RFC 6749 §4.1.3, RFC 7636 §4.5)。
	// 授权请求一律带 redirect_uri 与 PKCE, 所以兑换时这两项都必填。
	for _, p := range []struct{ name, value string }{
		{"code", code}, {"redirect_uri", redirectURI}, {"code_verifier", verifier},
	} {
		if p.value == "" {
			return nil, &MissingParameterError{Name: p.name}
		}
	}
	if !isValidVerifier(verifier) {
		return nil, ErrPKCEMalformed
	}
	// 归属与 PKCE 在消费之前核对 (见 Grants.CheckCode): 核对没通过不消费授权码,
	// 合法客户端带对参数重试不会被当成重放。
	ac, err := s.grants.CheckCode(ctx, code, func(ac *AuthCode) error {
		// 必须是签发给这个 client 的 (不是的话不向它确认这张码存在)
		if ac.ClientID != clientID {
			return errCodeOfAnotherClient
		}
		if ac.RedirectURI != redirectURI {
			return ErrRedirectURIMismatch
		}
		// S256(verifier) == 签发时的 challenge (RFC 7636 §4.6)。
		//
		// 用常数时间比较而非 != : 联邦侧的 state 与 HMAC 比对已经用了
		// hmac.Equal 与 subtle.ConstantTimeCompare —— 同一个代码库里凭证比较
		// 两种写法并存, 迟早有人照抄那个不安全的。统一成一种更省心。
		if subtle.ConstantTimeCompare([]byte(oauth2.S256ChallengeFromVerifier(verifier)), []byte(ac.PKCEChallenge)) != 1 {
			return ErrPKCEMismatch
		}
		if ac.Resource != resourceURI(res) {
			return ErrResourceMismatch
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if consented != nil {
		ok, err := consented(ctx, ac.UserID, ac.ClientID, ac.Resource, ac.Scope)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, s.grants.codeConsentWithdrawn(ctx, ac)
		}
	}
	refresh, err := randomOpaque()
	if err != nil {
		return nil, err
	}
	ts, next, err := s.issueTokens(ctx, grantFromCode(ac, time.Now().Truncate(time.Second)), ac.Scope, res, refresh, "")
	if err != nil {
		return nil, err
	}
	// 最后一步才写库: 之前哪一步失败, 这张码都没动, 客户端拿它重试照样成
	if err := s.grants.settleCode(ctx, ac, next, ts.access); err != nil {
		return nil, err
	}
	return ts, nil
}

// resourceURI 资源的地址; 没有资源 (普通登录) 为空串, 与库里不带资源的记录一致。
func resourceURI(res *resource.Resource) string {
	if res == nil {
		return ""
	}
	return res.URI
}

// ConsentCheck 签令牌之前核对用户的同意还在不在 (兑换与续期同一个)。返回 false 时拒绝, 并让交来的凭证那一组作废。
type ConsentCheck func(ctx context.Context, userID account.UserID, clientID, resource, scope string) (bool, error)

// RefreshTokens 滚动刷新 (旧 refresh 作废, 全套新发)。
// res 与 ExchangeCode 同理: 必须与这条链授权时的资源一致。
//
// consented 在签发之前核对用户的同意还在 (nil = 这个客户端不用同意)。撤销同意时已让它签出的 refresh 过期, 这里再看一次:
// 撤销的那一刻正在途中、没被作废掉的, 用户在「已授权的应用」页上已经看不到、点不着了, 不能让它一直续下去。
//
// scope 是这次要的范围 (RFC 6749 §6): 空 = 原来授权的全部; 带了就只给其中原来授权过的那几项, 只影响这次签出的令牌,
// 续期令牌仍记着原来的全部。一项授权过的都没有时返回 ErrScopeExceeded; 给资源的, 要给的几项都不在登记里了时返回
// ErrScopeUnregistered。两种都没有动旧的那张 (宽限内再来的也一样, 不算重放)。
func (s *Service) RefreshTokens(ctx context.Context, clientID, refreshToken, scope string, res *resource.Resource, consented ConsentCheck) (*TokenSet, error) {
	if refreshToken == "" {
		return nil, &MissingParameterError{Name: "refresh_token"}
	}
	// 归属与总寿命在换掉它之前核对: 还没用过的一张, 别的 client 拿来只会被拒, 不会顺带烧掉主人手里这张。
	// 已经用过的一张不同: 不论谁拿来都算重放, 整组作废 (见 Grants.CheckRefresh)
	now := time.Now()
	rt, err := s.grants.CheckRefresh(ctx, refreshToken, func(rt *RefreshToken) error {
		if rt.ClientID != clientID {
			return errRefreshOfAnotherClient
		}
		// 总寿命从这条链第一次签发算起。起始时间未知的 (记录这项之前签发的)
		// 按已到期处理: 说不清它已经续了多久, 就不让它再续下去
		if rt.FamilyStartedAt == nil || !now.Before(rt.FamilyStartedAt.Add(s.ttl.RefreshMaxLifetime)) {
			return ErrRefreshExpired
		}
		if rt.Resource != resourceURI(res) {
			return ErrResourceMismatch
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	narrowed, err := narrowScope(rt.Scope, scope)
	if err != nil {
		return nil, err
	}
	if consented != nil {
		ok, err := consented(ctx, rt.UserID, rt.ClientID, rt.Resource, rt.Scope)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, s.grants.consentWithdrawn(ctx, rt)
		}
	}
	refresh, err := s.grants.NextRefreshToken(refreshToken)
	if err != nil {
		return nil, err
	}
	ts, next, err := s.issueTokens(ctx, grantFromRefresh(rt), narrowed, res, refresh, refreshToken)
	if errors.Is(err, ErrScopeUnregistered) && strings.TrimSpace(scope) != "" {
		return nil, errRequestedScopeUnregistered
	}
	if err != nil {
		return nil, err
	}
	// 同兑换: 最后一步才换掉旧的
	reused, err := s.grants.settleRefresh(ctx, rt, next, ts.access)
	if err != nil {
		return nil, err
	}
	if reused {
		if err := s.adoptRegistered(ctx, ts, next.TokenHash); err != nil {
			return nil, err
		}
	}
	return ts, nil
}

// grantFromCode / grantFromRefresh 把持久化的授权记录翻译成一次签发的依据。
//
// 单独抽出来是因为【字段漏传不会报错】—— 少写一行 Scope, 编译通过、
// 运行正常, 只是刷新之后 claims 悄悄变样。这两个函数是纯的, 可以直接断言。
//
// grantFromCode 的 now 是这次兑换的时刻: 若签出 refresh, 它就是这条链的起点。
func grantFromCode(ac *AuthCode, now time.Time) tokenGrant {
	return tokenGrant{
		UserID:   ac.UserID,
		ClientID: ac.ClientID,
		Nonce:    ac.Nonce,
		// 家族起点: 这张 code 的 hash。之后每次滚动都继承它, 使整条链可被连坐撤销
		FamilyID:        ac.CodeHash,
		FamilyStartedAt: &now,
		Scope:           ac.Scope,
		AuthTime:        ac.AuthTime,
		Resource:        ac.Resource,
	}
}

func grantFromRefresh(rt *RefreshToken) tokenGrant {
	return tokenGrant{
		UserID:   rt.UserID,
		ClientID: rt.ClientID,
		// 继承家族: 滚动出的新 token 与被它取代的旧 token 同属一条链,
		// 总寿命也接着这条链的起点算, 滚动不续
		FamilyID:        rt.FamilyID,
		FamilyStartedAt: rt.FamilyStartedAt,
		// scope 同样继承 —— 否则刷新一次 claims 就变样了
		// (RFC 6749 §6: 刷新出的 token 其范围不得超过原始授权)
		Scope: rt.Scope,
		// Nonce 【刻意不继承】: 它绑定的是那一次登录交互的防重放,
		// 刷新不是新的认证事件, 带上旧 nonce 反而会让 RP 误判
		//
		// auth_time 继承: 刷新签出的 id_token 里, 它仍是最初那次认证的时刻
		// (OIDC Core §12.2), 不是刷新的时刻 —— 否则下游据它判断"多久前认证过"会被误导
		AuthTime: rt.AuthTime,
		// 资源继承: 一条链始终只给同一个资源
		Resource: rt.Resource,
	}
}

// tokenGrant 一次签发所依据的授权事实。
//
// 用结构体而非五个位置参数: 其中四个都是 string, 位置传参写错顺序编译器不会拦
// (把 nonce 传成 familyID 的后果是家族撤销静默失效 —— 不报错, 只是防线没了)。
type tokenGrant struct {
	UserID   account.UserID
	ClientID string
	Nonce    string     // 仅 code 兑换时有值; 刷新不是新的认证事件
	FamilyID string     // refresh 链归属, 重放时按它连坐撤销
	Scope    string     // 决定发哪些身份 claims (OIDC Core §5.4); 含 offline_access 才签 refresh
	AuthTime *time.Time // 用户完成认证的时刻; nil = 未知, id_token 不带 auth_time
	// FamilyStartedAt refresh 链第一次签发的时刻, 总寿命从它算起
	FamilyStartedAt *time.Time
	// Resource 给哪个资源的授权 (RFC 8707); 空 = 普通登录
	Resource string
}
