package localaccount

import (
	"context"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/device"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 找回按设备分开: 带着签给这个账号的有效凭据来的, 发信名额、待用的码、试错次数、累计失败都记在这台设备自己的键上 —— 别人替他申请、
// 替他试错, 用不掉他的名额, 也顶不掉、试不废他手里的那张码。同一个账号的几台设备每天另有一份合计 (见 allowSendOnDevice), 全站的
// 发信总量照样计。
//
// 记在设备上的码里没有地址的明文 (见 recoverySlot.sentTo): 它的主体不是用户编号, 注销时按用户编号删不到它; 留下的行过期之前
// 也用不了 (按地址已经找不到这个账号)。

// recoverySlot 一张找回码记在谁名下。
type recoverySlot struct {
	// subject 码的主体
	subject string
	// sentTo 码里记的发往的地址: 记在账号名下的是地址本身 (注销时删得到), 记在设备名下的是绑在凭据上的摘要
	sentTo string
}

func accountSlot(userID account.UserID, address string) recoverySlot {
	return recoverySlot{subject: string(userID), sentTo: address}
}

func deviceSlot(c device.Credential, address string) recoverySlot {
	return recoverySlot{subject: deviceKey(c), sentTo: c.Bind(address)}
}

// recoveryOwner 这个地址是哪个账号已验证的邮箱; 不是任何账号的时为空。
func (a *Accounts) recoveryOwner(ctx context.Context, address string) (account.UserID, error) {
	owner, found, err := a.cfg.Identifiers.FindByIdentifier(ctx, Identifier{Kind: IdentifierEmail, Value: address})
	if err != nil {
		return "", wrapError(CodeLookupUnavailable, "按地址找人失败", err)
	}
	if !found || !owner.Verified {
		return "", nil
	}
	return owner.UserID, nil
}

// recoveryTarget 完成找回时按提交的地址找到的账号, 与它存着的已验证邮箱; 少一样就两样都为空。
type recoveryTarget struct {
	userID account.UserID
	stored string
}

// findRecoveryTarget 找不到人时用空编号照样查一次标识 (调用次数不随账号在不在而变)。
func (a *Accounts) findRecoveryTarget(ctx context.Context, address string) (recoveryTarget, error) {
	userID, err := a.recoveryOwner(ctx, address)
	if err != nil {
		return recoveryTarget{}, err
	}
	stored, err := a.verifiedEmail(ctx, userID)
	if err != nil {
		return recoveryTarget{}, wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	if userID == "" || stored == "" {
		return recoveryTarget{}, nil
	}
	return recoveryTarget{userID: userID, stored: stored}, nil
}

// slotOnDevice 带着有效凭据完成找回时核对哪一张码: 这台设备上有待用的就是它; 没有 (申请时没带凭据, 或在别的设备上申请的) 时是
// 记在账号名下的那一张。
func (a *Accounts) slotOnDevice(ctx context.Context, c device.Credential, t recoveryTarget) (recoverySlot, error) {
	slot := deviceSlot(c, t.stored)
	pending, err := a.codes.Pending(ctx, string(messages.PurposeRecoverPassword), slot.subject)
	switch {
	case err != nil:
		return slot, wrapError(CodeLookupUnavailable, "读取码失败", err)
	case pending:
		return slot, nil
	}
	return accountSlot(t.userID, t.stored), nil
}
