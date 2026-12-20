package localaccount

import (
	"context"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 只给本目录的测试用的出口 (外部测试包 localaccount_test 经它们拿到内部的东西)。

// WaitDeliveries 等请求之外的投递全部做完。
func WaitDeliveries(a *Accounts) { a.inflight.Wait() }

// HashPasswordForTest 用当前参数算一个口令哈希 (库不给「只算哈希」的公开函数)。
func HashPasswordForTest(ctx context.Context, a *Accounts, plain string) (string, error) {
	return a.hasher.Hash(ctx, plain)
}

// IssueSetupCodeForTest 给一个账号签一个设定码 (管理面的 IssueSetupCode 在后面的版本加入)。
func IssueSetupCodeForTest(ctx context.Context, a *Accounts, userID account.UserID) (string, error) {
	return a.setupCodes.Issue(ctx, string(messages.PurposeSetupPassword), string(userID), "")
}
