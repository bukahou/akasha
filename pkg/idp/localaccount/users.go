package localaccount

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 应用的用户模型要实现的小接口: 按开的功能给, 不要求整个 account.Store。

// UserReader 读用户 (总要)。
//
// ⚠️ 只交本地账号 (本模块建的、或应用按本地账号建的): 经第三方登录建的账号返回 nil 与 nil, 当成不存在。管理员发的设定码
// 会给读得到的、没有口令的账号设一个口令 —— 读得到第三方账号, 就等于让它多了一种登录方式 (找回只给已经有口令的账号,
// 走不通这条路)。两种账号放在一张表里时, 这里只读本地那一种 (通常是多一个 WHERE kind = 'local'), 不要直接用
// account.Store 的 GetUserByID。没有这个用户时也返回 nil 与 nil。库只看 account.User 的字段, 其中能不能登录只看 Enabled。
// 实现跑一遍 localaccounttest.RunLocalView。
type UserReader interface {
	GetLocalUser(ctx context.Context, id account.UserID) (*account.User, error)
}

// IdentifierKind 标识的种类 (字符串值稳定; 以后加手机号不加接口)。
type IdentifierKind string

const (
	IdentifierUsername IdentifierKind = "username"
	IdentifierEmail    IdentifierKind = "email"
)

// Identifier 登录时报上来的名字, 或联系得到他的地址。
type Identifier struct {
	Kind  IdentifierKind
	Value string
}

// IdentifierInfo 一个账号的一条标识。
type IdentifierInfo struct {
	Kind  IdentifierKind
	Value string
	// Verified 这个地址是本应用验证过的。只由本模块的验证流程写 (经 SaveIdentifier、CreateLocalUser)
	Verified bool
}

// IdentifierOwner 一条标识属于哪个账号 (FindByIdentifier 交回的)。
type IdentifierOwner struct {
	UserID account.UserID
	// Verified 查询的那条标识是本应用验证过的 (用户名一律为 true)
	Verified bool
}

// IdentifierStore 按标识找人、列出与改写一个账号的标识 (开登录时必填; 开改邮箱、改用户名时还要能写)。
//
// 比较规则 (大小写、排序规则) 由应用的表定, 库不在 Go 侧另做一份 (两份规则会漂移)。
// FindByIdentifier 只返回「能交互登录的人」: 服务账号这类由应用挡掉; 不唯一或没验证过的邮箱不要拿来找人。
// 与 UserReader 一样只看本地账号: 第三方账号按邮箱、用户名都找不到, ListIdentifiers 对它返回空; 同一个邮箱可以另有一个
// 第三方账号, 按邮箱找到的是本地那个 (不算「不唯一」)。实现跑一遍 localaccounttest.RunIdentifierStore 与 RunLocalView。
type IdentifierStore interface {
	// FindByIdentifier 找到时 found 为 true; 没有这个标识不是错误。
	//
	// 只交回是谁, 不交回标识的值: 表按忽略大小写、忽略重音的规则比较时 (MySQL 8 的默认排序规则), 查 àlice@example.com 也找得到
	// alice@example.com, 查询的写法可能是别人的信箱。要用账号存着的地址时, 库一律经 ListIdentifiers 取。
	FindByIdentifier(ctx context.Context, id Identifier) (owner IdentifierOwner, found bool, err error)
	// ListIdentifiers 一个账号的全部标识 (表里只有一个邮箱列、一个用户名列的应用返回至多两条)。没有这个账号、或编号为空时
	// 返回空列表、不报错, 且要像查一个不存在的编号那样真的查一次: 登录名找不到人时库也调它一次 (调用次数不随账号在不在而变)。
	ListIdentifiers(ctx context.Context, userID account.UserID) ([]IdentifierInfo, error)
	// SaveIdentifier 写入或替换这个账号这一种的标识 (改邮箱、改用户名、标记已验证)。撞唯一约束时返回
	// NewError(CodeUsernameTaken / CodeEmailTaken, …)。
	SaveIdentifier(ctx context.Context, userID account.UserID, info IdentifierInfo) error
}

// UnverifiedEmailFinder IdentifierStore 可选实现: 按邮箱找人, 没验证过的地址也算。只用在一处: 凭「发到这个地址的邀请」
// 设口令 (Registration.AcceptSetup; 设定码证明了拿到这封信的人, 设完把这个地址记成已验证)。返回用这个地址的账号
// (库只认恰好一个: 不唯一时拒绝; 返回至多两个即可)。不实现它的应用, 邀请只发到已验证的邮箱或用户名能登录的账号。
type UnverifiedEmailFinder interface {
	FindUsersByUnverifiedEmail(ctx context.Context, email string) ([]account.UserID, error)
}

// NewLocalUser 本地建号 (注册、邀请、管理员建号) 的内容。
type NewLocalUser struct {
	Username      string
	Email         string
	EmailVerified bool
	Name          string
	// AppData 应用自己的数据, 原样交给 CreateLocalUser (应用在同一个事务里写自己的列); 库不读它
	AppData any
}

// LocalUserCreator 建本地账号 (开注册、邀请、管理员建号时)。撞唯一约束时返回 NewError(CodeUsernameTaken /
// CodeEmailTaken, …)。成功时一定要交回编号, 空编号按配置错误处理。
// 不要写口令列 (占位值也不要): 口令接着由 PasswordStore.SavePassword 写, 它只认「此刻没有口令」。
type LocalUserCreator interface {
	CreateLocalUser(ctx context.Context, u NewLocalUser) (account.UserID, error)
}

// ProfileUpdate 改资料: nil 的字段不动。
type ProfileUpdate struct {
	Name      *string
	AvatarURL *string
	// AppData 应用自己的数据, 原样交给 UpdateLocalProfile
	AppData any
}

// ProfileWriter 改资料 (开改资料时)。
type ProfileWriter interface {
	UpdateLocalProfile(ctx context.Context, userID account.UserID, p ProfileUpdate) error
}

// PasswordRecord 一个账号的口令。
type PasswordRecord struct {
	// Hash 口令哈希 (argon2id 的 PHC 串, 或存量的 bcrypt 串)。空 = 这个账号没有口令;
	// 认不出的值 (占位串等) 登录时按口令不对处理, 找回时按没有口令处理
	Hash string
	// MustChange 下次登录必须改口令 (得到 ActionChangePassword 这项待办)。给 Admin.Bootstrap 的初始口令用; 口令泄露时
	// 不用它 (谁先拿旧口令登录谁就设成了自己的), 用 Admin.IssueSetupCode{Reason: SetupReset, RevokeNow: true}
	MustChange bool
	// ChangedAt 最近一次设口令的时刻。早于它签的设备凭据不再认 (见 DeviceCredentials): 应用自己直接写口令列时也要更新它。
	// 零值 = 不知道 (存量的行)
	ChangedAt time.Time
}

// PasswordStore 口令的存取 (开口令时)。应用可以读写自己的列, 也可以用库的 sqlstore。实现跑一遍
// localaccounttest.RunPasswordStore。
//
// 应用不经本模块、自己去掉一个账号的口令时, 要一并删掉它待用的码 (CodeStore.DeleteCodesBySubject): 没有口令的账号凭设定码
// 就能设口令, 之前因口令换过而作废的设定码会重新可用。
type PasswordStore interface {
	// LoadPassword 没有口令时返回空的记录, 不是错误。userID 为空时同样返回空记录、不报错, 且要像查一个不存在的编号
	// 那样真的查一次: 登录名找不到人时库也调它一次, 让请求路径上的调用与耗时不随账号在不在而变。
	// 要读得到刚写进去的值 (不能读有延迟的从库): 库写完口令之后马上会再读一次来比对, 读到旧的会当成口令换过、拒掉本人。
	LoadPassword(ctx context.Context, userID account.UserID) (PasswordRecord, error)
	// SavePassword 设口令: 只在存着的口令仍是 oldHash (作判断时 LoadPassword 读到的那一份) 时, 把 rec 整份写进去; 写了返回
	// true。oldHash 为空 = 此刻必须没有口令, 口令列是 NULL 或空串都算 (LoadPassword 当成没有的, 这里也要当成没有)。对不上
	// (口令被换了、被去掉了, 或已经有了) 时返回 false、不报错, 一个字段都不动。必须是单条带条件的写, 按受影响行数判, 不能先读
	// 再写:
	//
	//	UPDATE users SET password_hash = ?, … WHERE id = ? AND COALESCE(password_hash, '') = ?
	//
	// 核对 (旧口令、码) 与写入之间隔着一次哈希, 开了泄露检查时还隔着一次外部请求: 这期间本人改了口令、或管理员去掉了口令,
	// 无条件的写会把先写的那一方盖掉。
	SavePassword(ctx context.Context, userID account.UserID, oldHash string, rec PasswordRecord) (bool, error)
	// UpgradePasswordHash 就地升级 (登录成功时把存量哈希换成当前的算法与参数): 只在存的哈希仍是 oldHash 时换成 newHash,
	// MustChange 与 ChangedAt 不动; 换了返回 true。必须是单条带条件的写 (UPDATE … SET hash = ? WHERE id = ? AND hash = ?,
	// 按受影响行数判): 校验与写回之间隔着一次完整的哈希, 这期间本人改了口令、或管理员去掉了口令, 无条件的写回会把旧口令
	// 写回去 (新口令失效、旧口令复活)。
	UpgradePasswordHash(ctx context.Context, userID account.UserID, oldHash, newHash string) (bool, error)
	// RemovePassword 没有口令、或用户已不存在时返回 nil (注销失败之后重跑会走到)。
	RemovePassword(ctx context.Context, userID account.UserID) error
}
