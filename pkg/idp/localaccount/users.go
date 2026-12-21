package localaccount

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// 应用的用户模型要实现的小接口: 按开的功能给, 不要求整个 account.Store。

// UserReader 读用户 (总要)。与 account.Store 的同名方法签名相同 (account.Store 的实现直接满足):
// 没有这个用户时返回 nil 与 nil。库只看 account.User 的字段, 其中能不能登录只看 Enabled。
type UserReader interface {
	GetUserByID(ctx context.Context, id account.UserID) (*account.User, error)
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
	// Verified 这个地址是本应用验证过的 (上游给的邮箱只是上游的说法, 不算)。只由本模块的验证流程写 (经 SaveIdentifier、
	// CreateLocalUser); 与 Engine 一起内置时, 不要映射到上游登录刷新资料的那一列 (account.Profile.EmailVerified), 见 IdentifierStore
	Verified bool
}

// IdentifierStore 按标识找人、列出与改写一个账号的标识 (开登录时必填; 开改邮箱、改用户名时还要能写)。
//
// 比较规则 (大小写、排序规则) 由应用的表定, 库不在 Go 侧另做一份 (两份规则会漂移)。
// FindByIdentifier 只返回「能交互登录的人」: 服务账号这类由应用挡掉; 不唯一或没验证过的邮箱不要拿来找人。
// 实现跑一遍 localaccounttest.RunIdentifierStore。
//
// 「已验证」(IdentifierInfo.Verified) 是本模块认的: 只由本模块的验证流程写。与 Engine 一起内置 (用法 ③) 时, 上游登录每次
// 刷新资料会写上游说的 email_verified (account.Store.UpdateProfile) —— 两者要分两列存, 按邮箱找人与 ListIdentifiers
// 只看本模块那一列。合成一列的两个后果: 只有上游身份的账号, 找回口令的信会发到上游声称的地址; 别的账号的上游声称同一个
// 已验证邮箱, 按邮箱找人就「不唯一」, 本账号的口令登录与找回都用不了。两列都只描述现在的地址: 一边改了地址, 另一边清零。
type IdentifierStore interface {
	// FindByIdentifier 找到时 found 为 true; 没有这个标识不是错误。
	FindByIdentifier(ctx context.Context, id Identifier) (userID account.UserID, info IdentifierInfo, found bool, err error)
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
	// InternalID 库生成的 32 字节随机值 (十六进制): 内置 Engine 的应用必须存并加唯一约束 (算 sub 用);
	// 只用账号模块的应用可以不存。
	InternalID    string
	Username      string
	Email         string
	EmailVerified bool
	Name          string
	// AppData 应用自己的数据, 原样交给 CreateLocalUser (应用在同一个事务里写自己的列); 库不读它
	AppData any
}

// LocalUserCreator 建本地账号 (开注册、邀请、管理员建号时)。撞唯一约束时返回 NewError(CodeUsernameTaken /
// CodeEmailTaken, …)。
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
	// 认不出的值 (占位串等) 按口令不对处理
	Hash string
	// MustChange 下次登录必须改口令 (得到 ActionChangePassword 这项待办)。给 Admin.Bootstrap 的初始口令用; 口令泄露时
	// 不用它 (谁先拿旧口令登录谁就设成了自己的), 用 Admin.IssueSetupCode{Reason: SetupReset, RevokeNow: true}
	MustChange bool
	// ChangedAt 最近一次设口令的时刻
	ChangedAt time.Time
}

// PasswordStore 口令的存取 (开口令时)。应用可以读写自己的列, 也可以用库的 sqlstore。实现跑一遍
// localaccounttest.RunPasswordStore。
type PasswordStore interface {
	// LoadPassword 没有口令时返回空的记录, 不是错误。userID 为空时同样返回空记录、不报错, 且要像查一个不存在的编号
	// 那样真的查一次: 登录名找不到人时库也调它一次, 让请求路径上的调用与耗时不随账号在不在而变。
	LoadPassword(ctx context.Context, userID account.UserID) (PasswordRecord, error)
	SavePassword(ctx context.Context, userID account.UserID, rec PasswordRecord) error
	// UpgradePasswordHash 就地升级 (登录成功时把存量哈希换成当前的算法与参数): 只在存的哈希仍是 oldHash 时换成 newHash,
	// MustChange 与 ChangedAt 不动; 换了返回 true。必须是单条带条件的写 (UPDATE … SET hash = ? WHERE id = ? AND hash = ?,
	// 按受影响行数判): 校验与写回之间隔着一次完整的哈希, 这期间本人改了口令、或管理员去掉了口令, 无条件的写回会把旧口令
	// 写回去 (新口令失效、旧口令复活)。
	UpgradePasswordHash(ctx context.Context, userID account.UserID, oldHash, newHash string) (bool, error)
	// RemovePassword 没有口令、或用户已不存在时返回 nil (注销失败之后重跑会走到)。
	RemovePassword(ctx context.Context, userID account.UserID) error
}
