package account

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// 注销编排: 自助注销与管理员删人共用这一份顺序 (本地账号经 localaccount 调它, 第三方账号经 sociallogin,
// 内置签发形 (已弃用) 经 Engine)。
//
//	1. 近期认证 (自助) / 免 (管理面) —— 调用方做
//	2. Hooks.Before → 返回错误即否决, 什么都不动 (至少留一个管理员之类的不变量)
//	3. 停用: Eraser.MarkDeleting → 之后这个账号 Enabled 恒为 false (不能登录、续期、换令牌)
//	4. 本地数据 (口令、会话、待用的码, 推进吊销纪元)
//	5. 协议状态 (授权码、refresh、同意记录、pairwise 映射; 只在内置 Engine 时有)
//	6. 上游 (各上游可选的撤销授权; 只在内置 Engine 时有)
//	7. 用户: Eraser.DeleteUser (上游身份关联 + 用户行, 一个事务)
//	8. Hooks.After → 应用删业务数据
//
// 存储之间没有跨库事务: 靠「先停用、再逐步清、最后删用户行」的顺序与每一步幂等保证终局一致。
// 某一步失败就停, 返回 *DeletionError (带步骤); 再调一次从头走。第 3 步最先动数据, 所以中途失败的账号也已不能用。
//
// 所以从第 3 步起不随请求取消: 用户在这时关掉页面, 停在半路的话账号已经停用、数据还没删, 本人登录不了, 也就没法自己
// 再点一次。第 3–8 步改用一个脱离请求、总时限为 DeletionTimeout 的 ctx (ctx 里的值还在)。第 2 步之前与之中仍随请求。

// DeletionTimeout 从停用到做完 (第 3–8 步合计) 的总时限: 应用在 DeleteHooks.After 里删业务数据也算在内。只用来挡住
// 卡死的存储; 要删得更久的, 在 After 里记下待办、交给后台任务去删。
const DeletionTimeout = 5 * time.Minute

// DeletionStep 注销编排的一步 (字符串值稳定: 事件的 Reason、应用的日志都按它)。
type DeletionStep string

const (
	DeletionBefore     DeletionStep = "before"
	DeletionDisable    DeletionStep = "disable"
	DeletionLocalData  DeletionStep = "local_data"
	DeletionGrants     DeletionStep = "grants"
	DeletionUpstream   DeletionStep = "upstream"
	DeletionDeleteUser DeletionStep = "delete_user"
	DeletionAfter      DeletionStep = "after"
)

// AllDeletionSteps 全部步骤, 按执行顺序。
func AllDeletionSteps() []DeletionStep {
	return []DeletionStep{DeletionBefore, DeletionDisable, DeletionLocalData, DeletionGrants, DeletionUpstream, DeletionDeleteUser, DeletionAfter}
}

// Eraser 应用实现: 注销时停用与删除用户。两个方法都必须幂等 (用户已不存在时返回 nil): 编排失败后会从头再跑。
// 实现跑一遍 accounttest.RunEraser。用现成的 store/sqlstore 的应用直接交它的 Accounts。
//
// 收到的 ctx 不随请求取消, 时限是整个注销剩下的 (DeletionTimeout): 用它约束自己的查询就行, 不要再接回请求的 ctx。
type Eraser interface {
	// MarkDeleting 把账号标成「正在注销」: 之后 GetUserByID 给出的 Enabled 恒为 false。
	MarkDeleting(ctx context.Context, userID UserID) error
	// DeleteUser 在一个事务里删掉用户行与它的全部上游身份关联。
	DeleteUser(ctx context.Context, userID UserID) error
}

// DeleteHooks 应用在注销前后要做的事。
type DeleteHooks struct {
	// Before 返回错误即否决这次注销 (原样交还), 什么都没动。nil = 不问。ctx 是调用方的 (随请求取消)
	Before func(ctx context.Context, userID UserID) error
	// After 用户行删掉之后删业务数据。返回错误时这次注销以 DeletionAfter 失败 (再调一次会从头走, 前面各步都幂等)。
	// ctx 不随请求取消, 与停用、删用户共用 DeletionTimeout 这一个总时限
	After func(ctx context.Context, userID UserID) error
}

// Deletion 一次注销要用到的东西 (调用方装配)。
type Deletion struct {
	Eraser Eraser
	// LocalData 第 4 步; nil = 没有本地数据要清
	LocalData func(ctx context.Context, userID UserID) error
	// Grants 第 5 步 (内置 Engine 时清协议状态); nil = 跳过
	Grants func(ctx context.Context, userID UserID) error
	// Upstream 第 6 步 (内置 Engine 时撤销上游授权); nil = 跳过
	Upstream func(ctx context.Context, userID UserID) error
	// Progress 每一步做完之后调 (调用方据此发事件); nil = 不报
	Progress func(ctx context.Context, step DeletionStep)
}

// DeletionReport 一次注销做完了哪些步骤 (跳过的不在里面)。
type DeletionReport struct {
	UserID    UserID
	Completed []DeletionStep
}

// DeletionError 注销在某一步失败: 前面的步骤已经做了, 这一步与后面的没做。errors.As 取出 Step。
type DeletionError struct {
	Step DeletionStep
	Err  error
}

func (e *DeletionError) Error() string {
	return fmt.Sprintf("注销在 %s 这一步失败: %v", e.Step, e.Err)
}

// Unwrap 底层原因。
func (e *DeletionError) Unwrap() error { return e.Err }

// errNoEraser 没有 Eraser 就不能停用与删人。
var errNoEraser = errors.New("注销要 Eraser (停用与删除用户)")

// Run 按顺序跑第 2–8 步 (第 1 步的近期认证由调用方先做)。失败时返回的报告里是已经做完的步骤。
// 第 3 步起不随 ctx 取消, 有自己的总时限 (DeletionTimeout); 开始停用之前 ctx 已经取消的, 停在那里, 什么都不动。
func (d Deletion) Run(ctx context.Context, userID UserID, hooks DeleteHooks) (*DeletionReport, error) {
	report := &DeletionReport{UserID: userID}
	if userID == "" {
		return report, &DeletionError{Step: DeletionBefore, Err: errors.New("用户编号为空")}
	}
	if d.Eraser == nil {
		return report, &DeletionError{Step: DeletionBefore, Err: errNoEraser}
	}
	steps := []struct {
		step DeletionStep
		run  func(context.Context, UserID) error
	}{
		{DeletionBefore, hooks.Before},
		{DeletionDisable, d.Eraser.MarkDeleting},
		{DeletionLocalData, d.LocalData},
		{DeletionGrants, d.Grants},
		{DeletionUpstream, d.Upstream},
		{DeletionDeleteUser, d.Eraser.DeleteUser},
		{DeletionAfter, hooks.After},
	}
	for _, s := range steps {
		if s.run == nil {
			continue
		}
		if s.step == DeletionDisable {
			if err := ctx.Err(); err != nil {
				return report, &DeletionError{Step: s.step, Err: err}
			}
			detached, cancel := context.WithTimeout(context.WithoutCancel(ctx), DeletionTimeout)
			defer cancel()
			ctx = detached
		}
		if err := s.run(ctx, userID); err != nil {
			return report, &DeletionError{Step: s.step, Err: err}
		}
		report.Completed = append(report.Completed, s.step)
		if d.Progress != nil {
			d.Progress(ctx, s.step)
		}
	}
	return report, nil
}
