package op

import (
	"context"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/consent"
	"github.com/bukahou/akasha/pkg/idp/keys"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// 协议核心 (Service) 依赖的外部能力, 按用途各一个小接口。
//
// Service 与 Handler 只认这几个接口, 具体实现由 main 注入: 签名是 keys.Signer, 验签是 keys.Verifier,
// /jwks 的公钥集是 keys.ActiveKeySet, 两种存储由调用方实现 (akasha 是外壳里的数据库实现),
// 读用户是账号存储 (account.Store 的实现)。
// 测试注入内存实现, 不需要数据库与私钥文件就能走完整个签发流程。
// 存储的内存实现与数据库实现跑同一组契约测试 (optest 包: 判定与存储合起来的语义),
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

// GrantRecords 授权记录的存放: 一次性授权码与 refresh 令牌家族。
//
// 只管存取, 每个方法对应一条语句 (ExpireGrant 两条)。判定 —— 授权码只能用一次、
// 已用过的凭证再出现即重放 (作废整组)、过期即无效、核对不通过不消费 —— 在协议核心里
// (Grants), 实现方不用各写一遍。
//
// 键是凭证明文的哈希 (HashOpaque), 实现方从不经手明文。判断"过期没有"的时刻都由调用方传入。
// 查询本身出错时返回那个错误; "没有" 不是错误 (返回 nil 与 nil)。
type GrantRecords interface {
	// InsertCode 登记一张授权码。同一 CodeHash 已存在时返回错误。
	InsertCode(ctx context.Context, ac *AuthCode) error
	// FindCode 按哈希取授权码 (不论是否已用、是否过期); 没有返回 nil 与 nil。
	FindCode(ctx context.Context, codeHash string) (*AuthCode, error)
	// ConsumeCodeIfFresh 只在这张授权码未用过、且到 now 仍未过期时把它标成已用, 返回是否标上了。
	// 判断与标记是同一个原子动作: 并发调用时恰好一个得到 true。
	ConsumeCodeIfFresh(ctx context.Context, codeHash string, now time.Time) (bool, error)

	// InsertRefresh 登记一张 refresh。同一 TokenHash 已存在时返回错误。
	InsertRefresh(ctx context.Context, rt *RefreshToken) error
	// FindRefresh 按哈希取 refresh (不论是否已吊销、是否过期); 没有返回 nil 与 nil。
	FindRefresh(ctx context.Context, tokenHash string) (*RefreshToken, error)
	// RevokeRefreshIfActive 只在这张 refresh 未吊销、且到 now 仍未过期时把它标成已吊销
	// (滚动刷新时消费旧的一张), 返回是否标上了。并发调用时恰好一个得到 true。
	RevokeRefreshIfActive(ctx context.Context, tokenHash string, now time.Time) (bool, error)
	// RevokeFamily 把这一组里还没吊销的 refresh 全部标成已吊销 (发现重放时), 返回条数。
	// familyID 为空时什么都不做、返回 0: 空组号不是一个组, 不能变成"吊销所有没有组号的行"。
	RevokeFamily(ctx context.Context, familyID string) (int64, error)
	// ExpireFamily 让这一组里未吊销、到 at 仍未过期的 refresh 在 at 过期 (客户端经撤销接口作废时),
	// 返回条数。familyID 为空时什么都不做、返回 0 (理由同 RevokeFamily)。
	ExpireFamily(ctx context.Context, familyID string, at time.Time) (int64, error)
	// ExpireRefresh 同 ExpireFamily, 只针对这一张 (没有组号的旧记录)。
	ExpireRefresh(ctx context.Context, tokenHash string, at time.Time) (int64, error)

	// ExpireGrant 撤销同意时用: (用户, client, 资源) 仍有效的 refresh 与未兑换的授权码
	// 立即过期, 返回 refresh 的条数。资源为空串时也认存储里没有资源的旧记录。
	//
	// 让它们过期而不是标成已吊销: 已吊销的 refresh 再出现会被当成重放, 用户撤销之后
	// 客户端来刷新是正常的事, 不该记成安全事件。
	ExpireGrant(ctx context.Context, userID account.UserID, clientID, resource string, now time.Time) (int64, error)

	// PurgeExpired 见 ExpiredPurger (清理任务用)。
	ExpiredPurger
}

// PairwiseSubStore (client_id, pairwise sub) → 用户 的反查映射, /userinfo 靠它找回用户。
//
// 同一映射重复登记不报错, 已有的映射不被覆盖; 查不到返回空串与 nil。
type PairwiseSubStore interface {
	RecordPairwiseSub(ctx context.Context, clientID, sub string, userID account.UserID) error
	LookupPairwiseSub(ctx context.Context, clientID, sub string) (account.UserID, error)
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
	Granted(ctx context.Context, userID account.UserID, clientID, resource, scope string) (bool, error)
	// Ask 把人送去同意页; 用户允许后实现方调 Handler.ApproveAuthorize 续跑。
	// 返回错误时还没写响应。
	Ask(w http.ResponseWriter, r *http.Request, next string, userID account.UserID) error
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

// UserReader 按用户编号读用户。查不到返回 nil 与 nil。
type UserReader interface {
	GetUserByID(ctx context.Context, id account.UserID) (*account.User, error)
}

// 编译期确认注入的具体类型满足上面的接口 —— 签名对不上时在这里报错,
// 而不是等到 main 装配时。
var (
	_ ClaimsSigner      = (*keys.Signer)(nil)
	_ TokenVerifier     = (*keys.Verifier)(nil)
	_ KeySetPublisher   = (*keys.ActiveKeySet)(nil)
	_ UserReader        = account.Store(nil)
	_ ResourceDirectory = (*resource.Registry)(nil)
	_ NoticePages       = (*consent.NoticePages)(nil)
)
