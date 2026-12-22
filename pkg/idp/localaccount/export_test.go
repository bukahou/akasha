package localaccount

import (
	"context"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/flow"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 只给本目录的测试用的出口 (外部测试包 localaccount_test 经它们拿到内部的东西)。

// OverlongStandInForTest 超长的口令换成哪一句去做等量的工作。
const OverlongStandInForTest = overlongStandIn

// WaitDeliveries 等请求之外的投递全部做完。
func WaitDeliveries(a *Accounts) { _ = a.WaitDeliveries(context.Background()) }

// HashPasswordForTest 用当前参数算一个口令哈希 (库不给「只算哈希」的公开函数)。
func HashPasswordForTest(ctx context.Context, a *Accounts, plain string) (string, error) {
	return a.hasher.Hash(ctx, plain)
}

// IssueSetupCodeForTest 给一个账号签一个设定码 (不经管理面: 不要求账号可用、不发事件)。
func IssueSetupCodeForTest(ctx context.Context, a *Accounts, userID account.UserID) (string, error) {
	return IssueSetupCodeToForTest(ctx, a, userID, SetupReset, "")
}

// HashWorkForTest 口令哈希到目前为止做过的工作量 (argon2id 的 KiB × 遍数, bcrypt 的轮数)。
func HashWorkForTest(a *Accounts) (argon, bcrypt uint64) { return a.hasher.Work() }

// IssueSetupCodeToForTest 同上, 给定原因与发往的地址。
func IssueSetupCodeToForTest(ctx context.Context, a *Accounts, userID account.UserID, reason SetupReason, to string) (string, error) {
	mark, err := a.currentPasswordMark(ctx, userID)
	if err != nil {
		return "", err
	}
	return a.setupCodes.Issue(ctx, string(messages.PurposeSetupPassword), string(userID), setupPayload(reason, mark, to))
}

// SignInWithoutPasswordForTest 一次不凭口令的登录认证通过了 (现在没有这样的登录方式): 走登录的后半段 (待办、建流程)。
func SignInWithoutPasswordForTest(ctx context.Context, a *Accounts, user *account.User) (*Step, error) {
	return a.completeSignIn(ctx, passedSignIn{user: user, factors: []flow.Factor{factorOf(MethodEmailCode, a.now())}})
}

// OnKnownDeviceForTest 被限的是登录过的设备自己时, login.locked 的 Detail。
const OnKnownDeviceForTest = detailOnKnownDevice
