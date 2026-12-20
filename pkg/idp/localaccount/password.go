package localaccount

import (
	"context"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/passwordhash"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// PasswordChange 改口令 (要交旧口令, 等价于一次再认证)。
type PasswordChange struct {
	UserID  account.UserID
	Current string
	New     string
	// KeepSession 当前设备的会话编号: 吊销其它会话时留下这一条; 空 = 全部吊销
	KeepSession string
}

// PasswordChanged 改 / 设口令的结果。
type PasswordChanged struct {
	// Advice 新口令的泄露检查结论 (Breached 时提示用户换一个; Checked 为 false 时不能显示成「口令安全」)
	Advice *PasswordAdvice
	// RevokedSessions 吊销了几条会话 (配了 Sessions 或 Revoker 时)
	RevokedSessions int
	// ReissueAt 给留下的会话重签 access 令牌时用的签发时刻 (iat)。吊销纪元推到了这一刻 (改口令那一秒的下一秒起点):
	// 早于它签发的令牌一律失效, 等于它的不受影响 —— 所以留下的设备要按它重签, 同一秒里签给别的设备的令牌才会失效。
	// 零值 = 没有吊销 (设口令)
	ReissueAt time.Time
}

// Change 改口令。
//
// 顺序: 核对旧口令 (与登录共用账号维度的计数; 用户不存在、没有口令与口令不对同一个回答, 耗时相同) → 账号可用吗 →
// 新口令过完整的策略 → 写入 (哈希与修改时刻一起) → 吊销其它会话 (留下 KeepSession) 并推进吊销纪元 → 事件与通知。
// 吊销失败不回滚口令, 只发事件。
func (p *PasswordSettings) Change(ctx context.Context, req PasswordChange) (*PasswordChanged, error) {
	a := p.a
	if a.hasher == nil {
		return nil, configErr("没有配置口令 (Passwords)")
	}
	if req.UserID == "" {
		return nil, newError(CodeInvalidRequest, "改口令要带用户编号")
	}
	if _, _, err := a.reverifyPassword(ctx, req.UserID, req.Current); err != nil {
		return nil, err
	}
	user, err := a.cfg.Users.GetUserByID(ctx, req.UserID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if !user.Usable() {
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	return a.replacePassword(ctx, req.UserID, req.New, req.KeepSession, true)
}

// Set 给没有口令的账号加一个 (只有上游身份的账号「加兜底」; 凭设定码设的走 Registration.AcceptSetup)。
// 要近期认证 (proof 够新、是这个人的); 账号已有口令 → method_not_allowed (改口令走 Change, 要旧口令);
// Policy.NoPasswordOnUpstreamAccounts → method_not_allowed。不吊销会话 (只是多了一种登录方式)。
func (p *PasswordSettings) Set(ctx context.Context, proof Authentication, newPassword string) (*PasswordChanged, error) {
	a := p.a
	if a.hasher == nil {
		return nil, configErr("没有配置口令 (Passwords)")
	}
	if err := a.checkProof(proof, "", AssuranceAAL1); err != nil {
		return nil, err
	}
	user, err := a.cfg.Users.GetUserByID(ctx, proof.UserID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if user == nil {
		return nil, newError(CodeUserNotFound, "用户不存在")
	}
	if !user.Usable() {
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	rec, err := a.cfg.Passwords.LoadPassword(ctx, user.ID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取口令失败", err)
	}
	switch {
	case passwordhash.Recognized(rec.Hash):
		return nil, newError(CodeMethodNotAllowed, "账号已有口令: 改口令要交旧口令 (Change)")
	case a.policy.NoPasswordOnUpstreamAccounts:
		return nil, newError(CodeMethodNotAllowed, "只有上游身份的账号不许加口令")
	}
	return a.replacePassword(ctx, user.ID, newPassword, "", false)
}

// replacePassword 改口令与设口令的后半段: 新口令过策略 → 写入 → (改口令时) 吊销其它会话并推进纪元 → 事件与通知。
func (a *Accounts) replacePassword(ctx context.Context, userID account.UserID, plain, keep string, change bool) (*PasswordChanged, error) {
	ids, err := a.listIdentifiers(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	hash, advice, err := a.hashNewPassword(ctx, userID, plain, identifierValues(ids))
	if err != nil {
		return nil, err
	}
	at := a.now()
	if err := a.savePassword(ctx, userID, hash, at); err != nil {
		return nil, err
	}
	out := &PasswordChanged{Advice: advice}
	if !change {
		a.emit(ctx, audit.Event{Kind: audit.PasswordInitialized, UserID: userID})
		a.notifyUser(ctx, userID, messages.NoticePasswordSet)
		return out, nil
	}
	out.RevokedSessions, out.ReissueAt = a.kickSessions(ctx, userID, keep, at)
	a.emit(ctx, audit.Event{Kind: audit.PasswordChanged, UserID: userID, Count: out.RevokedSessions})
	a.notifyUser(ctx, userID, messages.NoticePasswordChanged)
	return out, nil
}
