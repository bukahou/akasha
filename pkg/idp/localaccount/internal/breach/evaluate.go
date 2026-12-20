package breach

import "context"

// Outcome 评估一个新口令之后门面要做的事。
type Outcome int

const (
	// OutcomeNotChecked 没有检查 (Skipped): 放行, 不发事件。
	OutcomeNotChecked Outcome = iota
	// OutcomeClean 查过、干净: 放行, 不发事件。
	OutcomeClean
	// OutcomeBreached 命中: 按策略警告放行或拒绝, 发一条普通级别的事件。
	OutcomeBreached
	// OutcomeUnavailable 查不成: 放行 (fail-open), 发一条降级事件。
	OutcomeUnavailable
)

// Evaluation 评估的结果。
type Evaluation struct {
	Outcome Outcome
	// Count 命中时的出现次数
	Count int
	// Checked 是否真的完成了一次检查。false 有两种成因 (没启用 / 查失败), 对用户没有区别:
	// 两种情况下「没有警告」都不等于「这个口令是安全的」。
	Checked bool
	// Err 查不成时的原因 (给日志)
	Err error
}

// Evaluate 用 c 评估一个新口令。fail-open 的处置只在这里: 各个实现各写一套就是同一条规则的几份摹本。
func Evaluate(ctx context.Context, c Checker, plaintext string) Evaluation {
	res, err := c.Check(ctx, plaintext)
	switch res.Verdict {
	case Found:
		return Evaluation{Outcome: OutcomeBreached, Count: res.Count, Checked: true}
	case Unknown:
		return Evaluation{Outcome: OutcomeUnavailable, Err: err}
	case Skipped:
		return Evaluation{Outcome: OutcomeNotChecked}
	default: // Clean
		return Evaluation{Outcome: OutcomeClean, Checked: true}
	}
}
