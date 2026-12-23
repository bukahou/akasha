package localaccount

import (
	"context"
	"errors"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// PasswordChange 改口令 (要交旧口令, 等价于一次再认证)。
type PasswordChange struct {
	UserID  account.UserID
	Current string
	New     string
	// KeepSession 当前设备的会话编号: 吊销其它会话时留下这一条; 空 = 全部吊销
	KeepSession string
	// Device 设备上存着的那段凭据 (见 DeviceCredentials): 有效时核对旧口令的次数计在这台设备上, 账号被别人锁着也改得了
	Device DeviceCredentials
}

// PasswordChanged 改口令的结果。
type PasswordChanged struct {
	// Advice 新口令的泄露检查结论 (Breached 时提示用户换一个; Checked 为 false 时不能显示成「口令安全」)
	Advice *PasswordAdvice
	// RevokedSessions 吊销了几条会话 (配了 Sessions 或 Revoker 时)
	RevokedSessions int
	// ReissueAt 给留下的会话重签 access 令牌时用的签发时刻 (iat)。吊销纪元推到了这一刻 (改口令那一秒的下一秒起点):
	// 早于它签发的令牌一律失效, 等于它的不受影响 —— 所以留下的设备要按它重签, 同一秒里签给别的设备的令牌才会失效。
	ReissueAt time.Time
	// Device 这台设备该存的新的整段凭据, 应用照存、盖掉原来的 (改口令之前签的都不再认, 见 DeviceCredentials)。没给 Keys.Devices 时为空
	Device DeviceCredentials
}

// Change 改口令。
//
// 顺序: 核对旧口令 (与登录共用账号维度的计数, 登录过的设备计在它自己的键上; 用户不存在、没有口令与口令不对同一个回答, 耗时相同) → 账号可用吗 →
// 新口令过完整的策略 → 写入 (哈希与修改时刻一起; 核对之后口令已被换了或去掉了 → 与旧口令不对同一个回答, 什么都不写) →
// 吊销其它会话 (留下 KeepSession) 并推进吊销纪元 → 事件与通知。吊销失败不回滚口令, 只发事件。
func (p *PasswordSettings) Change(ctx context.Context, req PasswordChange) (*PasswordChanged, error) {
	a := p.a
	if a.hasher == nil {
		return nil, configErr("没有配置口令 (Passwords)")
	}
	if req.UserID == "" {
		return nil, newError(CodeInvalidRequest, "改口令要带用户编号")
	}
	rec, _, err := a.reverifyPassword(ctx, req.UserID, req.Current, req.Device)
	if err != nil {
		return nil, err
	}
	user, err := a.cfg.Users.GetLocalUser(ctx, req.UserID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if !user.Usable() {
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	out, _, err := a.replacePassword(ctx, req.UserID, rec, req.New, req.KeepSession)
	if errors.Is(err, errPasswordMoved) {
		return nil, a.staleCredential(ctx, req.UserID, staleChangePassword, newError(CodeInvalidCredentials, "凭据无效"))
	}
	if err != nil {
		return nil, err
	}
	out.Device = a.renewDevice(req.Device, req.UserID)
	return out, nil
}

// replacePassword 改口令的后半段 (改口令、登录后的「必须改口令」): 新口令过策略 → 写入 → 吊销其它会话 (留下 keep) 并推进纪元 →
// 事件与通知。judged 是作判断时读到的那一份; 写的时候口令已经换过 → errPasswordMoved, 什么都不写。
// 另返回存进去的新哈希 (登录的流程要记它的指纹)。
func (a *Accounts) replacePassword(ctx context.Context, userID account.UserID, judged PasswordRecord, plain, keep string) (*PasswordChanged, string, error) {
	ids, err := a.listIdentifiers(ctx, userID)
	if err != nil {
		return nil, "", wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	hash, advice, err := a.hashNewPassword(ctx, userID, plain, identifierValues(ids))
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := settling(ctx)
	defer cancel()
	if err := a.savePassword(ctx, userID, judged, PasswordRecord{Hash: hash, ChangedAt: a.now()}); err != nil {
		return nil, "", err
	}
	out := &PasswordChanged{Advice: advice}
	out.RevokedSessions, out.ReissueAt = a.kickSessions(ctx, userID, keep)
	a.emit(ctx, audit.Event{Kind: audit.PasswordChanged, UserID: userID, Count: out.RevokedSessions})
	a.notifyUser(ctx, userID, messages.NoticePasswordChanged, a.locale(ctx))
	return out, hash, nil
}
