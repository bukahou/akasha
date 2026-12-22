package localaccount

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 构造期测试用的最小桩: 只为满足接口, 方法都不该被调到 (NewAccounts 不读写存储)。

type stubUsers struct{}

func (stubUsers) GetLocalUser(context.Context, account.UserID) (*account.User, error) {
	panic("构造期不该读用户")
}

type stubIdentifiers struct{}

func (stubIdentifiers) FindByIdentifier(context.Context, Identifier) (account.UserID, IdentifierInfo, bool, error) {
	panic("构造期不该查标识")
}
func (stubIdentifiers) ListIdentifiers(context.Context, account.UserID) ([]IdentifierInfo, error) {
	panic("构造期不该查标识")
}
func (stubIdentifiers) SaveIdentifier(context.Context, account.UserID, IdentifierInfo) error {
	panic("构造期不该写标识")
}

type stubPasswords struct{}

func (stubPasswords) LoadPassword(context.Context, account.UserID) (PasswordRecord, error) {
	panic("构造期不该读口令")
}
func (stubPasswords) SavePassword(context.Context, account.UserID, string, PasswordRecord) (bool, error) {
	panic("构造期不该写口令")
}
func (stubPasswords) RemovePassword(context.Context, account.UserID) error {
	panic("构造期不该写口令")
}
func (stubPasswords) UpgradePasswordHash(context.Context, account.UserID, string, string) (bool, error) {
	panic("构造期不该写口令")
}

type stubCounters struct{}

func (stubCounters) PeekCounter(context.Context, CounterDimension, string) (CounterState, error) {
	panic("构造期不该读计数")
}
func (stubCounters) BumpCounter(context.Context, CounterDimension, string, time.Time, CounterDecay) (CounterState, error) {
	panic("构造期不该写计数")
}
func (stubCounters) ResetCounter(context.Context, CounterDimension, string) error {
	panic("构造期不该写计数")
}
func (stubCounters) PurgeCounters(context.Context, time.Time) (int64, error) {
	panic("构造期不该清理")
}

type stubCodes struct{}

func (stubCodes) IssueCode(context.Context, CodeRecord, []byte) (string, error) {
	panic("构造期不该写码")
}
func (stubCodes) FindPendingCode(context.Context, string, string) (CodeRecord, []byte, bool, error) {
	panic("构造期不该读码")
}
func (stubCodes) BumpCodeAttempts(context.Context, string) (int, error) {
	panic("构造期不该写码")
}
func (stubCodes) ConsumeCode(context.Context, string, time.Time) (bool, error) {
	panic("构造期不该写码")
}
func (stubCodes) DeleteCodesBySubject(context.Context, string) (int64, error) {
	panic("构造期不该写码")
}
func (stubCodes) PurgeCodes(context.Context, time.Time) (int64, error) {
	panic("构造期不该清理")
}

type stubFlows struct{}

func (stubFlows) PutFlow(context.Context, string, []byte, time.Duration) error {
	panic("构造期不该写流程")
}
func (stubFlows) TakeFlow(context.Context, string) ([]byte, bool, error) {
	panic("构造期不该读流程")
}
func (stubFlows) PurgeFlows(context.Context, time.Time) (int64, error) {
	panic("构造期不该清理")
}

type stubCreator struct{}

func (stubCreator) CreateLocalUser(context.Context, NewLocalUser) (account.UserID, error) {
	panic("构造期不该建号")
}

type stubSender struct{}

func (stubSender) SendMessage(context.Context, messages.Message) error {
	panic("构造期不该发信")
}

var testCodeKey = []byte("0123456789abcdef0123456789abcdef")

// fastPasswordPolicy 构造期测试不关心哈希强度: 用最小参数省时间。
func fastPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{Argon2Memory: 64, Argon2Time: 1, LegacyBcryptCost: -1}
}
