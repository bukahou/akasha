package localaccount

import (
	"context"
	"slices"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/session"
)

// 管理面: 库这一侧不要求近期认证; 「谁能调」是应用的权限检查。交回型的设定码等于接管那个账号, 应用宜对管理员的
// 写操作先要近期认证 (StepUp.Begin 交回 StepDone 才放行; 示例 localapp 的管理面就是这样)。
// 操作者经 WithActor 放进 ctx, 管理面的事件带上它 (Actor)。
// 管理员不直接写别人的口令: 重置是「发起」—— 发一个设定码, 本人凭码自己设 (Registration.AcceptSetup)。

// WithActor 把管理面的操作者 (应用自己的用户编号) 放进 ctx: 管理面的方法发的事件带上它。就是 audit.WithActor
// (第三方登录入口的 AdminDeleteAccount 也认同一个)。
func WithActor(ctx context.Context, actor account.UserID) context.Context {
	return audit.WithActor(ctx, actor)
}

// actorOf ctx 里的操作者; 没有时为空。
func actorOf(ctx context.Context) account.UserID { return audit.ActorFrom(ctx) }

// Methods 列出这个人的登录方式 (管理页显示「有没有口令」: 没有口令的账号不能自己找回, 要发设定码)。停用的账号也列。
func (o *AdminOperations) Methods(ctx context.Context, userID account.UserID) ([]SignInMethod, error) {
	return o.a.methodsOf(ctx, userID)
}

// AdminCreate 管理员建号的内容 (不带口令: 建完接着 IssueSetupCode, 本人凭码设口令)。
type AdminCreate struct {
	Username string
	Email    string
	// EmailVerified 管理员确认这个邮箱属于本人 (之后发设定码、通知与设过口令之后的找回都会发到这里); 默认没验证
	EmailVerified bool
	Name          string
	// AppData 应用自己的数据, 原样交给 CreateLocalUser
	AppData any
}

// CreateAccount 管理员建号 (Policy.Registration 不是 closed 时可用)。不过准入 (管理员的权限本身就是那个决定), 留事件。
// 至少要有一个按策略能用来登录的标识。用户名已有人用 (按提交的写法与规范写法各查一遍), 或撞唯一约束 → username_taken /
// email_taken。
func (o *AdminOperations) CreateAccount(ctx context.Context, req AdminCreate) (account.UserID, error) {
	a := o.a
	if a.cfg.Creator == nil {
		return "", configErr("管理员建号要 Creator")
	}
	if a.policy.Registration == RegistrationClosed {
		return "", newError(CodeMethodNotAllowed, "注册方式是 closed: 不经本模块建号")
	}
	username, email, err := a.adminIdentifiers(req.Username, req.Email)
	if err != nil {
		return "", err
	}
	if a.cfg.Identifiers != nil { // 没配时只能靠应用的唯一约束
		if err := a.usernameFree(ctx, req.Username, ""); err != nil {
			return "", err
		}
	}
	id, err := a.createLocal(ctx, NewLocalUser{Username: username, Email: email, EmailVerified: req.EmailVerified && email != "", Name: req.Name, AppData: req.AppData})
	if err != nil {
		return "", err
	}
	a.emit(ctx, audit.Event{Kind: audit.AccountCreatedByAdmin, UserID: id, Actor: actorOf(ctx)})
	return id, nil
}

// adminIdentifiers 管理员建号、启动时建号的用户名与邮箱: 各自规范化; 用户名按策略必填; 至少一个能用来登录。
func (a *Accounts) adminIdentifiers(rawUsername, rawEmail string) (username, email string, err error) {
	if rawUsername != "" {
		if username, err = normalizeUsername(a.policy.Username, rawUsername); err != nil {
			return "", "", err
		}
	} else if a.policy.UsernameRequired {
		return "", "", newError(CodeInvalidUsername, "用户名必填")
	}
	if rawEmail != "" {
		if email, err = normalizeEmail(rawEmail); err != nil {
			return "", "", err
		}
	}
	usable := (username != "" && slices.Contains(a.policy.Identifiers, IdentifierUsername)) ||
		(email != "" && slices.Contains(a.policy.Identifiers, IdentifierEmail))
	if !usable {
		return "", "", newError(CodeInvalidRequest, "没有按策略能用来登录的标识")
	}
	return username, email, nil
}

// createLocal 建一个本地账号: 每条建号的路都经这里。应用没交回编号时报配置错误 —— 拿空编号往下走, 会按「没有这个账号」的
// 那条约定读写。
func (a *Accounts) createLocal(ctx context.Context, u NewLocalUser) (account.UserID, error) {
	id, err := a.cfg.Creator.CreateLocalUser(ctx, u)
	if err != nil {
		return "", creatorError(err)
	}
	if id == "" {
		return "", configErr("LocalUserCreator.CreateLocalUser 没有返回用户编号")
	}
	return id, nil
}

// BootstrapAccount 启动时建第一个管理员 (部署者给自己建号)。
type BootstrapAccount struct {
	Username string
	Email    string
	Password string
	Name     string
	// SkipMustChange 首次登录不要求改口令。默认要求 (启动参数里的口令不该一直用下去; 要 Config.Flows)
	SkipMustChange bool
	// AppData 应用自己的数据 (管理员的角色放这里), 原样交给 CreateLocalUser
	AppData any
}

// Bootstrapped 启动时建号的结果。
type Bootstrapped struct {
	UserID account.UserID
	// Created 这一次新建的。false = 这个用户名 (或邮箱) 本来就有人用, 什么都没做: 那不一定是之前启动时建的管理员, 也可能是
	// 一个同名的普通用户
	Created bool
}

// Bootstrap 启动时建第一个管理员: 用户名 (没有时是邮箱) 已存在就什么都不做, 交回它的编号 (Created 为 false; 用户名按原文与规范
// 写法各找一遍: 存量的表里可以有大写的); 否则口令过完整的策略
// (过不了 → password_rejected, 应用应据此拒绝启动), 建号 (给了邮箱时记为已验证)、写口令。不受注册方式限制。
// 只给部署者给自己建号用。
//
// ⚠️ 管理员的角色经 BootstrapAccount.AppData 给 (CreateLocalUser 在建号的同一个事务里写), 不要按交回的编号事后授权:
// 名字已被普通用户占用时, 交回的是他的编号。要在建好之后做的事只在 Created 时做。
//
// 建号成功而写口令失败时返回错误 (连同编号), 账号留下、没有口令: 下次启动按「已存在」处理, 找回也不给没有口令的
// 账号发信, 用 IssueSetupCode{Delivery: SetupReturn} 设一个。
//
// 首次登录默认要改口令 (SkipMustChange 关掉): 启动参数里的口令不该一直用下去。「必须改口令」这项待办只给这里用 ——
// 有证据表明某个账号的口令已泄露时, 用 IssueSetupCode{Reason: SetupReset, RevokeNow: true} (旧口令立即失效,
// 只有收到码的本人能设新口令); 「下次登录必须改」挡不住已经拿到旧口令的人: 谁先登录谁就设成了自己的口令。
func (o *AdminOperations) Bootstrap(ctx context.Context, req BootstrapAccount) (Bootstrapped, error) {
	a := o.a
	if a.cfg.Creator == nil || a.hasher == nil {
		return Bootstrapped{}, configErr("启动时建号要 Creator 与 Passwords")
	}
	if !req.SkipMustChange && a.flows == nil {
		return Bootstrapped{}, configErr("首次登录必须改口令要 Flows (或设 SkipMustChange)")
	}
	username, email, err := a.adminIdentifiers(req.Username, req.Email)
	if err != nil {
		return Bootstrapped{}, err
	}
	key := Identifier{Kind: IdentifierUsername, Value: req.Username}
	if username == "" {
		key = Identifier{Kind: IdentifierEmail, Value: email}
	}
	existing, found, err := a.findByForms(ctx, lookupForms(key))
	if err != nil {
		return Bootstrapped{}, err
	}
	if found {
		return Bootstrapped{UserID: existing.UserID}, nil
	}
	hash, _, err := a.hashNewPassword(ctx, "", req.Password, []string{username, email})
	if err != nil {
		return Bootstrapped{}, err
	}
	// 邮箱由部署者在启动参数里给出 (给自己建号): 记为已验证, 否则只用邮箱登录的应用找不到这个管理员
	// (没验证过的邮箱不拿来找人), 下次启动也认不出它已经存在
	// 建号与写口令之间不能停: 启动的 ctx 断在中间 (部署超时、收到停止信号) 会留下一个没有口令、下次启动又算「已存在」的管理员
	ctx, cancel := settling(ctx)
	defer cancel()
	id, err := a.createLocal(ctx, NewLocalUser{Username: username, Email: email, EmailVerified: email != "", Name: req.Name, AppData: req.AppData})
	if err != nil {
		return Bootstrapped{}, err
	}
	out := Bootstrapped{UserID: id, Created: true}
	if err := a.saveFirstPassword(ctx, id, PasswordRecord{Hash: hash, MustChange: !req.SkipMustChange, ChangedAt: a.now()}); err != nil {
		return out, err
	}
	a.emit(ctx, audit.Event{Kind: audit.AccountBootstrapped, UserID: id})
	return out, nil
}

// RevokeSessions 踢掉一个人的全部会话并推进吊销纪元 (封禁时用: 应用先把账号状态改掉, 再调它)。返回吊销的条数。
// 既没有会话存储 (Sessions / Revoker) 也没有纪元时报 misconfigured。
func (o *AdminOperations) RevokeSessions(ctx context.Context, userID account.UserID, reason string) (int, error) {
	a := o.a
	if userID == "" {
		return 0, newError(CodeInvalidRequest, "要带用户编号")
	}
	r := a.revoker()
	if r == nil && a.cfg.Epochs == nil {
		return 0, configErr("踢人要 Sessions、Revoker 或 Epochs")
	}
	n := 0
	if r != nil {
		var err error
		if n, err = r.RevokeUserSessions(ctx, userID); err != nil {
			return 0, wrapError(CodeLookupUnavailable, "吊销会话失败", err)
		}
	}
	if a.cfg.Epochs != nil {
		if _, err := session.RevokeUser(ctx, a.cfg.Epochs, string(userID), a.now()); err != nil {
			return n, wrapError(CodeLookupUnavailable, "推进吊销纪元失败", err)
		}
	}
	a.emit(ctx, audit.Event{Kind: audit.SessionRevoked, UserID: userID, Reason: reason, Count: n, Actor: actorOf(ctx)})
	return n, nil
}

// EveryoneRevoked 登出所有人做到了哪一步 (出错时也看它)。
type EveryoneRevoked struct {
	// EpochAdvanced 全站纪元推进了: 之前签发的 access 令牌、之前建立的会话从这一刻起都不认了
	EpochAdvanced bool
	// Sessions 吊销了几条会话
	Sessions int
}

// RevokeEveryone 登出所有人: 先推进全站纪元 (这一秒及之前签发的 access 全部失效, 之前建立的会话续不了期, 立刻生效), 再把
// 这些会话本身也吊销 (库管的, 或经应用的 Revoker) —— 只靠纪元的话, 存纪元的地方一旦丢数据, 之前的会话又能续期。
// 签名密钥泄露之类的事故用。要 Epochs。
//
// 会话多时要跑一阵, 分批做: ctx 给够时间, 或放在请求之外调。中途出错返回错误与已经做到的 (EveryoneRevoked): 纪元已推进时
// 所有人已经登出, 只是还有会话没吊销完, 再调一次接着做 (同时把这期间新登录的人也登出)。
func (o *AdminOperations) RevokeEveryone(ctx context.Context, reason string) (EveryoneRevoked, error) {
	a := o.a
	if a.cfg.Epochs == nil {
		return EveryoneRevoked{}, configErr("登出所有人要 Epochs")
	}
	epoch, err := session.RevokeEveryone(ctx, a.cfg.Epochs, a.now())
	if err != nil {
		return EveryoneRevoked{}, wrapError(CodeLookupUnavailable, "推进全站纪元失败", err)
	}
	out := EveryoneRevoked{EpochAdvanced: true}
	ev := audit.Event{Kind: audit.SessionsRevokedEveryone, Reason: reason, Actor: actorOf(ctx)}
	if r := a.revoker(); r != nil {
		out.Sessions, err = r.RevokeSessionsCreatedBefore(ctx, session.EveryoneCutoff(epoch))
		ev.Count = out.Sessions
	}
	if err != nil {
		ev.Detail = "会话没有吊销完: " + err.Error()
		a.emit(ctx, ev)
		return out, wrapError(CodeLookupUnavailable, "全站纪元已生效, 会话没有吊销完 (再调一次接着做)", err)
	}
	a.emit(ctx, ev)
	return out, nil
}

// Unlock 清零账号维度的登录失败计数 (锁定 ≠ 封禁: 锁定是计数到了阈值, 会自己衰减; 这里提前解除)。
// 交来的登录名 (连同折叠之后的键) 与 (找得到账号时) 这个账号能登录的每个标识都清; 来源维度不清, 登录过的设备自己的计数也
// 不清 (认不出是哪几台; 它们不受别人影响, 自己输错的到时自己衰减)。
func (o *AdminOperations) Unlock(ctx context.Context, id Identifier) error {
	a := o.a
	if a.cfg.LoginCounters == nil {
		return configErr("解锁要 LoginCounters")
	}
	if id.Value == "" {
		return newError(CodeInvalidRequest, "要带登录名")
	}
	submitted := id.Value
	forms := lookupForms(id)
	keys := []string{submitted, canonicalForm(forms), foldedCounterKey(canonicalForm(forms))}
	var userID account.UserID
	if a.cfg.Identifiers != nil {
		owner, found, err := a.findByForms(ctx, forms)
		if err != nil {
			return err
		}
		if found {
			ids, err := a.listIdentifiers(ctx, owner.UserID)
			if err != nil {
				return wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
			}
			userID, keys = owner.UserID, accountCounterKeys(a.policy, owner.UserID, ids, submitted)
		}
	}
	for _, k := range keys {
		if err := attempts.Unlock(ctx, a.cfg.LoginCounters, k); err != nil {
			return wrapError(CodeLookupUnavailable, "清零计数失败", err)
		}
	}
	a.emit(ctx, audit.Event{Kind: audit.AccountUnlocked, UserID: userID, Attempted: attemptedName(submitted), Actor: actorOf(ctx)})
	return nil
}
