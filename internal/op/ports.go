package op

import (
	"context"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/internal/account"
	"github.com/bukahou/akasha/internal/consent"
	"github.com/bukahou/akasha/internal/keys"
	"github.com/bukahou/akasha/internal/resource"
)

// 协议核心 (Service) 依赖的外部能力, 按用途各一个小接口。
//
// Service 与 Handler 只认这几个接口, 具体实现由 main 注入: 签名是 keys.Signer, 验签是 keys.Verifier,
// /jwks 的公钥集是 keys.ActiveKeySet, 两种存储是本包的 Repository, 读用户是 account.Repository。
// 测试注入内存实现, 不需要数据库与私钥文件就能走完整个签发流程。
// 存储的内存实现与 Repository 跑同一组契约测试 (grantstore_contract_test.go),
// 保证换掉的只是存放位置, 不是语义。

// ClaimsSigner 把组装好的 claims 签成 JWT, typ 写进头部 (RFC 7515 §4.1.9)。
// 私钥只在实现方手里, 协议核心拿不到。
type ClaimsSigner interface {
	SignClaims(typ string, claims jwt.MapClaims) (string, error)
}

// TokenVerifier 验证本服务签发的令牌, 返回头部与 claims。
//
// 签名、算法与 exp 由实现方固定校验; 随用途而定的校验 (iss、aud 等) 由调用方
// 经 opts 交给 golang-jwt 执行。VerifyTokenIgnoringExpiry 只验签名与算法。
// ctx 约束实现方为找公钥可能做的查询 (遇到没见过的 kid 时)。
type TokenVerifier interface {
	VerifyToken(ctx context.Context, token string, opts ...jwt.ParserOption) (*jwt.Token, error)
	VerifyTokenIgnoringExpiry(ctx context.Context, token string) (*jwt.Token, error)
}

// KeySetPublisher /jwks 的数据源: 在用公钥集 (RFC 7517)。
// 从进程内取, 不在请求路径上查库; 返回的是只读快照, 调用方不得修改。
type KeySetPublisher interface {
	PublishedKeySet() *keys.JWKSet
}

// GrantStore 授权记录: 一次性授权码与 refresh 令牌家族。
//
// 两个 Consume 先取出记录交给 verify 核对 (归属、PKCE 等), 核对通过才原子消费:
// 并发时恰好一个成功。verify 返回的错误原样返回, 凭证不被消费 —— 核对没通过的
// 请求之后带对参数重试, 不会被当成重放。
//
// 已消费的凭证再次出现 (不论是否已过期) 视为重放: 不调用 verify, 返回
// ErrCodeReplayed / ErrRefreshReplayed, 并撤销同一家族里所有仍有效的 refresh。
// 不存在或已过期返回 ErrCodeInvalid / ErrRefreshInvalid, 不撤销任何东西。
// 查询本身出错时返回那个错误, 不当成"不存在" (那会把故障报成请求方的错,
// 也会跳过重放判定)。
//
// 入参是凭证明文, 实现方只存它的哈希。
type GrantStore interface {
	InsertCode(ctx context.Context, ac *AuthCode) error
	ConsumeCode(ctx context.Context, code string, verify func(*AuthCode) error) (*AuthCode, error)
	InsertRefresh(ctx context.Context, rt *RefreshToken) error
	ConsumeRefresh(ctx context.Context, token string, verify func(*RefreshToken) error) (*RefreshToken, error)

	// ExpireGrant 撤销同意时用: (用户, client, 资源) 仍有效的 refresh 与未兑换的授权码
	// 立即过期, 返回 refresh 的条数。资源为空串时也认库里的 NULL (旧版本写的行)。
	//
	// 让它们过期而不是标成已吊销: 已吊销的 refresh 再出现会被当成重放, 用户撤销之后
	// 客户端来刷新是正常的事, 不该记成安全事件。
	ExpireGrant(ctx context.Context, userID int64, clientID, resource string, now time.Time) (int64, error)

	// RevokeRefreshFamily 撤销接口 (RFC 7009) 用: 找到这张 refresh (不论状态), 交给 verify
	// 核对归属, 通过后让它所在家族里仍有效的 refresh 立即过期, 返回这张的记录与过期条数。
	// 查不到返回 ErrRefreshInvalid; verify 的错误原样返回, 什么都不动。
	// 与 ExpireGrant 同理用过期而不是吊销: 撤销之后再出现不是重放。
	RevokeRefreshFamily(ctx context.Context, token string, verify func(*RefreshToken) error, now time.Time) (*RefreshToken, int64, error)
}

// PairwiseSubStore (client_id, pairwise sub) → 用户 的反查映射, /userinfo 靠它找回用户。
//
// 同一映射重复登记不报错; 查不到返回 0 与 nil。
type PairwiseSubStore interface {
	RecordPairwiseSub(ctx context.Context, clientID, sub string, userID int64) error
	LookupPairwiseSub(ctx context.Context, clientID, sub string) (int64, error)
}

// ResourceDirectory 资源登记: 可以给哪些应用接口签访问令牌 (RFC 8707)。
// 查不到返回 resource.ErrNotRegistered。
type ResourceDirectory interface {
	FindResource(uri string) (*resource.Resource, error)
}

// ConsentGate 同意: 这个人同意过没有、没有就去问。
//
// 问不问由协议核心决定 (客户端标了 skip_consent 且是登录或访问自己的资源时不问; 回调到本机、prompt=consent
// 每次都问; 其余看 Granted)。实现方负责同意页本身与同意记录。
type ConsentGate interface {
	// Granted 同一人、同一客户端、同一资源有仍有效的同意, 且范围包含 scope。
	Granted(ctx context.Context, userID int64, clientID, resource, scope string) (bool, error)
	// Ask 把人送去同意页; 用户允许后实现方调 Handler.ApproveAuthorize 续跑。
	// 返回错误时还没写响应。
	Ask(w http.ResponseWriter, r *http.Request, next string, userID int64) error
}

// NoticePages 只能在本站显示给人看的页面 (多语言)。uiLocales 是请求里的 ui_locales (可空)。
// 没注入时协议核心回纯文本。给程序的错误 (JSON、回投的 error_description) 不经这里。
type NoticePages interface {
	// ClientMetadataUnavailable 按网址认的客户端取不到说明文档或文档不合格: 这时它的回调地址
	// 还不可信, 不能回跳 (draft-ietf-oauth-client-id-metadata-document §6.1), 只能告诉用户。
	ClientMetadataUnavailable(w http.ResponseWriter, r *http.Request, status int, uiLocales string)
	// AuthorizeInvalid 授权请求不合法且不能回投 (认不出客户端或回调地址), 400。
	// detail 是协议错误 (英文 ASCII), 给开发者看。
	AuthorizeInvalid(w http.ResponseWriter, r *http.Request, uiLocales, detail string)
	// LoggedOut RP 发起的登出没有回跳时, 200。
	LoggedOut(w http.ResponseWriter, r *http.Request, uiLocales string)
	// ServerError 服务器出错且没有更合适的去处 (回跳地址都送不出去) 时, 500。
	ServerError(w http.ResponseWriter, r *http.Request, uiLocales string)
}

// UserReader 按表内主键读用户。查不到返回 nil 与 nil。
type UserReader interface {
	GetUserByID(ctx context.Context, id int64) (*account.User, error)
}

// 编译期确认注入的具体类型满足上面的接口 —— 签名对不上时在这里报错,
// 而不是等到 main 装配时。
var (
	_ ClaimsSigner      = (*keys.Signer)(nil)
	_ TokenVerifier     = (*keys.Verifier)(nil)
	_ KeySetPublisher   = (*keys.ActiveKeySet)(nil)
	_ GrantStore        = (*Repository)(nil)
	_ PairwiseSubStore  = (*Repository)(nil)
	_ UserReader        = (*account.Repository)(nil)
	_ ResourceDirectory = (*resource.Registry)(nil)
	_ NoticePages       = (*consent.NoticePages)(nil)
)
