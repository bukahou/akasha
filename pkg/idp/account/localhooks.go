package account

import (
	"context"
	"time"
)

// LocalAccountHooks 用法 ③ (本地账号模块与 Engine 一起内置): 本地账号模块交给账号规则与 Engine 的几样。
// localaccount.Accounts.EngineHooks() 给出 (要 localaccount.Config.PairedWithEngine), 装配时放进 Policy.Local。零值 = 没有本地账号模块 (用法 ②、托管形),
// 行为与原来相同。
type LocalAccountHooks struct {
	// SignInMethods 账号的本地第一因素凭据有几条 (有口令算 1)。用在两处: 解绑上游时「最后一种登录方式」要算上它;
	// 有本地登录方式的账号经上游登录时不覆盖邮箱 (那是本应用验证过、找回口令要用的地址), 上游没给的名字与头像也不清空
	SignInMethods func(ctx context.Context, userID UserID) (int, error)
	// EraseLocalData 注销的第 4 步: 本地凭据、会话、待用的码, 推进吊销纪元 (localaccount 的 Deletion.EraseLocalData)
	EraseLocalData func(ctx context.Context, userID UserID) error
	// MethodsChanged 绑定、解绑上游之后通知本人 (发信)。在请求里同步调, 要尽快返回; panic 被拦下并记日志
	MethodsChanged func(ctx context.Context, userID UserID, change MethodChange)
	// ReauthWindow 本地账号模块的近期认证窗口 (解析后的值): Engine 的绑定、解绑、注销与本地账号模块的改口令、改邮箱用同一个
	// 窗口 —— idp.SignIn.ReauthWindow 为 0 时取它, 两者都给了且不同则装配失败。0 = 没有 (用 idp 的)
	ReauthWindow time.Duration
}

// MethodChange 登录方式的变化 (通知用; 字符串值稳定)。
type MethodChange string

const (
	// UpstreamLinked 绑上了一个上游身份
	UpstreamLinked MethodChange = "upstream_linked"
	// UpstreamUnlinked 解绑了一个上游身份
	UpstreamUnlinked MethodChange = "upstream_unlinked"
)
