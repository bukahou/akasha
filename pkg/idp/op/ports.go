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
// ctx 约束调用方等多久 (实现方遇到没见过的 kid 时可能去取公钥)。
//
// 返回的错误要分得开两种情况: 令牌不对, 和这边暂时验不了 (取不到公钥等)。后一种的错误链里要有 ErrVerificationUnavailable ——
// 端点据它回 503 而不是「令牌无效」, 后者会让客户端把好好的令牌扔掉。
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
// 只管存取, 不做判定。判定 —— 授权码只能用一次、已用过的凭证再出现即重放 (作废整组)、过期即无效、
// 核对不通过不消费 —— 在协议核心里 (Grants), 实现方不用各写一遍。
//
// 除 ExchangeCode、RotateRefresh、ExpireGrant 外, 每个方法对应一条语句。那三个动不止一行, 各放在一个事务里,
// 锁表的顺序全仓统一: 授权码 → refresh → 同意记录 → pairwise 映射 (按用户清除也是这个顺序)。
// 方向不能反: 兑换在一个事务里先动授权码、再登记 refresh; 撤销先动授权码, 才会等到进行中的兑换做完、
// 再看到它登记的那一张。先动 refresh 的话, 扫过去时新的那一张还没有, 等授权码那一步看到「已用过」, 它已经漏掉了。
//
// 会互相等待的数据库 (MySQL、TiDB) 上, 写被选成死锁的牺牲者时整个事务重来一次 (store.RetryOnDeadlock);
// 仍失败就返回错误, 不能当成做完了 —— 撤销没做成而报成功, 令牌就还能用。
//
// 键是凭证明文的哈希 (HashOpaque), 实现方从不经手明文。判断"过期没有"的时刻都由调用方传入;
// 作废与换掉的时刻 (at、now) 存成整秒时往早里截: 进位的话, 作废了的凭证还能用不到一秒, 重用宽限也长了。
// 作废 (ExpireFamily、ExpireRefresh、ExpireGrant) 时协议核心交来的是 EndedAt (Unix 0 时): 比哪一边的钟都早, 夹在中间的兑换与
// 续期就写不成了。存过期时刻的列要放得下它: MySQL 的 TIMESTAMP 从 1970-01-01 00:00:01 开始, 写不进去, 作废会全部失败, 用 DATETIME
// 或整数。
// 查询本身出错时返回那个错误; "没有" 不是错误 (返回 nil 与 nil)。
type GrantRecords interface {
	// InsertCode 登记一张授权码。同一 CodeHash 已存在时返回错误。
	InsertCode(ctx context.Context, ac *AuthCode) error
	// FindCode 按哈希取授权码 (不论是否已用、是否过期); 没有返回 nil 与 nil。
	FindCode(ctx context.Context, codeHash string) (*AuthCode, error)
	// ExchangeCode 兑换: 只在这张授权码未用过、且到 now 仍未过期时把它标成已用, 并登记 next
	// (这次授权签出的第一张 refresh, 每一项原样存; nil = 不签 refresh, 只标记), 返回是否标上了。
	//
	// 标记与登记是同一个原子动作: 要么都写了, 要么 (返回 false 或错误时) 一行都没动, 旧的那张仍可用。
	// 并发调用时恰好一个得到 true; 别的调用得到 false 时, 那一个登记的 next 已经看得见 ——
	// 判出重放之后作废整组, 靠的就是这一点。next 的 TokenHash 已存在时返回错误。
	ExchangeCode(ctx context.Context, codeHash string, now time.Time, next *RefreshToken) (bool, error)

	// FindRefresh 按哈希取 refresh (不论是否已吊销、是否过期); 没有返回 nil 与 nil。
	FindRefresh(ctx context.Context, tokenHash string) (*RefreshToken, error)
	// RotateRefresh 滚动刷新: 只在旧的这张未吊销、且到 now 仍未过期时把它标成已吊销、记下换掉的时刻
	// (ReplacedAt = now), 并登记取代它的 next (nil = 不再续发), 返回是否换上了。原子性同 ExchangeCode。
	RotateRefresh(ctx context.Context, oldHash string, now time.Time, next *RefreshToken) (bool, error)
	// RevokeFamily 把这一组里还没吊销的 refresh 全部标成已吊销 (发现重放时), 返回条数。
	// 不写 ReplacedAt: 它们不是被续期换掉的, 没有重用宽限。
	// familyID 为空时什么都不做、返回 0: 空组号不是一个组, 不能变成"吊销所有没有组号的行"。
	RevokeFamily(ctx context.Context, familyID string) (int64, error)
	// ExpireFamily 让这一组里未吊销、到 at 仍未过期的 refresh 在 at 过期 (客户端经撤销接口作废时),
	// 返回条数。familyID 为空时什么都不做、返回 0 (理由同 RevokeFamily)。
	ExpireFamily(ctx context.Context, familyID string, at time.Time) (int64, error)
	// ExpireRefresh 同 ExpireFamily, 只针对这一张 (没有组号的旧记录)。
	ExpireRefresh(ctx context.Context, tokenHash string, at time.Time) (int64, error)

	// ExpireGrant 撤销同意时用: (用户, client, 资源) 仍有效的未兑换授权码与 refresh
	// 立即过期, 返回 refresh 的条数。先授权码、后 refresh (理由见类型说明)。
	// 资源为空串时也认存储里没有资源的旧记录。
	//
	// 让它们过期而不是标成已吊销: 已吊销的 refresh 再出现会被当成重放, 用户撤销之后
	// 客户端来刷新是正常的事, 不该记成安全事件。
	ExpireGrant(ctx context.Context, userID account.UserID, clientID, resource string, now time.Time) (int64, error)

	// PurgeExpired 见 ExpiredPurger (清理任务用)。
	ExpiredPurger
}

// ErrVerificationUnavailable 见 TokenVerifier (与 keys 包的是同一个)。
var ErrVerificationUnavailable = keys.ErrVerificationUnavailable

// PairwiseSubStore (client_id, pairwise sub) → 用户 的反查映射, /userinfo 靠它找回用户。
//
// 同一映射重复登记不报错; 已有的映射改成这次的用户; 查不到返回空串与 nil。
//
// 要改成这次的: sub 由这个人的内部标识算出, 同一个 (client_id, sub) 只可能是同一个人, 编号不同就是他重新建过号。删除账号时
// 正好有一次兑换在途, 会在删干净之后又登记一条指向旧编号的; 不改的话, 他重新登录之后那个应用的 /userinfo 一直找不到人。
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
	// Ask 把人送去同意页; 用户允许后实现方调 Handler.ApproveAuthorize 续跑, 把 signedInAt (用户登录完成的时刻) 原样交回去 ——
	// 令牌的 auth_time 是它, 不是点「允许」的时刻。返回错误时还没写响应。
	Ask(w http.ResponseWriter, r *http.Request, next string, userID account.UserID, signedInAt time.Time) error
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

// UserReader 按用户编号读用户。没有这个用户返回 nil 与 nil (按凭证无效处理); 返回错误一律当成这边出错 (回 5xx, 客户端会重试),
// 所以「没有」不能用错误表示 (例如把 sql.ErrNoRows 原样交回来)。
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
