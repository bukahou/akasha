package localaccount

import (
	"context"
	"errors"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/session"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 注销: 编排在 account.Deletion (自助注销与管理员删人共用一份顺序), 这里给它装上本模块的那一步 (本地数据)、
// 近期认证、事件与通知。只用账号模块的应用跑第 2、3、4、7、8 步 (没有协议状态与上游授权要清)。
//
// 库的表没有外键连应用的用户表: 应用自己删用户的任何路径都要走 Delete / Admin.DeleteAccount, 或至少调 EraseLocalData,
// 否则口令、会话、待用的码会留下。

type (
	// DeleteHooks 注销前后应用要做的事 (Before 返回错误即否决, 什么都不动; After 删业务数据)。
	DeleteHooks = account.DeleteHooks
	// DeletionReport 一次注销做完了哪些步骤。
	DeletionReport = account.DeletionReport
	// DeletionError 注销在某一步失败 (Step); 再调一次从头走 (每一步幂等)。
	DeletionError = account.DeletionError
)

// Delete 自助注销: 要近期认证 —— 任何一种登录方式的都行 (只有第三方登录的账号也必须能注销)。多数上游不会真的让用户
// 重输凭据, 应用的页面要再加一步明确的确认。与 Engine 一起内置 (Config.PairedWithEngine) 时回配置错误: 走 Engine.DeleteAccount。
func (d *AccountDeletion) Delete(ctx context.Context, proof Authentication, hooks DeleteHooks) (*DeletionReport, error) {
	if err := d.a.deletionByEngine("自助注销走 Engine.DeleteAccount"); err != nil {
		return nil, err
	}
	if err := d.a.checkProof(proof, "", AssuranceAAL1); err != nil {
		return nil, err
	}
	return d.a.deleteAccount(ctx, proof.UserID, hooks)
}

// DeleteAccount 管理员删人: 与自助注销同一个编排, 免近期认证。与 Engine 一起内置 (Config.PairedWithEngine) 时回配置错误:
// 走 Engine.AdminDeleteAccount。
func (o *AdminOperations) DeleteAccount(ctx context.Context, userID account.UserID, hooks DeleteHooks) (*DeletionReport, error) {
	if err := o.a.deletionByEngine("管理员删人走 Engine.AdminDeleteAccount"); err != nil {
		return nil, err
	}
	if userID == "" {
		return nil, newError(CodeInvalidRequest, "要带用户编号")
	}
	return o.a.deleteAccount(ctx, userID, hooks)
}

// deletionByEngine 与 Engine 一起内置时, 本模块的注销入口不可用: 它只清本模块的数据, 不清协议状态、不留稳定键的墓碑
// (同一个上游身份再来登录会拿回已注销账号的 sub)。
func (a *Accounts) deletionByEngine(instead string) error {
	if !a.cfg.PairedWithEngine {
		return nil
	}
	return configErr("与 Engine 一起内置 (PairedWithEngine) 时注销由 Engine 编排: %s", instead)
}

// EraseLocalData 只清库自己管的那部分 (编排的第 4 步本身): 删掉库管的会话 (自己管会话的应用: 经 Revoker 吊销) 并推进
// 纪元、去掉口令、删掉待用的码。
// 流程状态按有效期自然过期; 登录失败计数不清 (键是提交的登录名, 不是用户编号)。幂等。
func (d *AccountDeletion) EraseLocalData(ctx context.Context, userID account.UserID) error {
	if userID == "" {
		return newError(CodeInvalidRequest, "要带用户编号")
	}
	return d.a.eraseLocal(ctx, userID)
}

// deleteAccount 跑编排; 失败发 account.deletion_failed (Reason = 步骤)。Before 否决时它的错误原样交还; 别的步骤失败
// 回 lookup_unavailable (errors.As 取得出 *DeletionError)。
func (a *Accounts) deleteAccount(ctx context.Context, userID account.UserID, hooks DeleteHooks) (*DeletionReport, error) {
	if a.cfg.Eraser == nil {
		return nil, configErr("注销要 Eraser (停用与删除用户)")
	}
	actor := actorOf(ctx)
	// 通知要发到注销之前的已验证邮箱 (删完就查不到了)
	to, lookupErr := a.verifiedEmail(ctx, userID)
	d := account.Deletion{
		Eraser:    a.cfg.Eraser,
		LocalData: a.eraseLocal,
		Progress: func(ctx context.Context, step account.DeletionStep) {
			if step == account.DeletionDisable {
				a.emit(ctx, audit.Event{Kind: audit.AccountDeletionStarted, UserID: userID, Actor: actor})
			}
		},
	}
	report, err := d.Run(ctx, userID, hooks)
	if err != nil {
		var de *DeletionError
		if !errors.As(err, &de) {
			de = &DeletionError{Err: err}
		}
		a.emit(ctx, audit.Event{Kind: audit.AccountDeletionFailed, UserID: userID, Reason: string(de.Step), Actor: actor, Detail: err.Error()})
		if de.Step == account.DeletionBefore && hooks.Before != nil {
			// 应用否决: 它的错误原样交还 (什么都没动)
			return report, de.Err
		}
		return report, wrapError(CodeLookupUnavailable, "注销没有做完 (再调一次会从头走)", err)
	}
	a.emit(ctx, audit.Event{Kind: audit.AccountDeleted, UserID: userID, Actor: actor})
	switch {
	case !a.noticeEnabled(messages.NoticeAccountDeleted):
	case to != "":
		a.notifyAddress(ctx, userID, to, messages.NoticeAccountDeleted, "")
	default:
		detail := "账号没有已验证的邮箱"
		if lookupErr != nil {
			detail = "查不到账号的邮箱: " + lookupErr.Error()
		}
		a.emit(ctx, audit.Event{Kind: audit.NotifySkipped, UserID: userID, Reason: string(messages.NoticeAccountDeleted), Detail: detail})
	}
	return report, nil
}

// eraseLocal 第 4 步。先删 / 吊销会话与推进纪元 (最要紧: 已签出的凭据马上不能用), 再去掉口令、删码。任何一处失败就停。
// 库管的会话物理删除 (行里有设备描述与来源地址); 自己管会话的应用经 Revoker 吊销 (它自己的行由它删)。
func (a *Accounts) eraseLocal(ctx context.Context, userID account.UserID) error {
	switch {
	case a.cfg.Sessions != nil:
		if _, err := a.cfg.Sessions.DeleteUserSessions(ctx, userID); err != nil {
			return wrapError(CodeLookupUnavailable, "删除会话失败", err)
		}
	case a.cfg.Revoker != nil:
		if _, err := a.cfg.Revoker.RevokeUserSessions(ctx, userID); err != nil {
			return wrapError(CodeLookupUnavailable, "吊销会话失败", err)
		}
	}
	if a.cfg.Epochs != nil {
		if err := session.RevokeUser(ctx, a.cfg.Epochs, string(userID), a.now()); err != nil {
			return wrapError(CodeLookupUnavailable, "推进吊销纪元失败", err)
		}
	}
	if a.cfg.Passwords != nil {
		if err := a.cfg.Passwords.RemovePassword(ctx, userID); err != nil {
			return wrapError(CodeLookupUnavailable, "去掉口令失败", err)
		}
	}
	// 找回码、设定码、改邮箱与确认身份的码, 主体都是用户编号 (注册码的主体是地址, 与已建的账号无关, 按有效期过期)
	for _, codes := range []CodeStore{a.cfg.Codes, a.cfg.LongCodes} {
		if codes == nil {
			continue
		}
		if _, err := codes.DeleteCodesBySubject(ctx, string(userID)); err != nil {
			return wrapError(CodeLookupUnavailable, "删除待用的码失败", err)
		}
	}
	return nil
}
