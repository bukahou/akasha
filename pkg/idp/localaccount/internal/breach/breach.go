// Package breach 泄露口令检查: 检查器只负责查, 放行与否、记不记事件由评估函数一处决定。
//
// 结论是一个有名字的状态, 不是 bool + error: 「查了、干净」与「根本没查成」必须分得开 ——
// 前者放行即可, 后者 (fail-open 放行) 要可计数, 否则泄露库可以长期不可用而没人知道。
package breach

import "context"

// Verdict 一次检查的结论。
type Verdict int

const (
	// Unknown 想查但没查成 (网络失败、超时、上游 5xx)。占零值位: 这是唯一一处让零值通向放行 ——
	// 泄露检查是建议性的, 它不可用不该让人注册不了、改不了口令。补偿是评估结果 OutcomeUnavailable,
	// 门面据此发一条可计数的降级事件。
	Unknown Verdict = iota
	// Clean 确认不在已知泄露集合里。
	Clean
	// Found 确认出现过; Result.Count 是出现次数。
	Found
	// Skipped 按配置没有检查 (不检查的实现)。与 Unknown 是两件事: Unknown 要计数告警,
	// Skipped 在启动日志里看得见一次就够 (每次请求都会发生, 记成事件就是噪声)。
	Skipped
)

func (v Verdict) String() string {
	switch v {
	case Clean:
		return "clean"
	case Found:
		return "found"
	case Skipped:
		return "skipped"
	default:
		return "unknown"
	}
}

// Result 一次检查的完整结果。
type Result struct {
	Verdict Verdict
	// Count 出现次数, 只在 Found 时有意义。提示的说服力几乎全在这个数字上。
	Count int
}

// Checker 检查一个口令明文是否出现在已知泄露集合里。
//
// 实现只负责查: 查到 Found、没查到 Clean、查不成 Unknown + error, 不做放行或拒绝的判断。
// 传进来的是明文: 实现不得把它写进日志、文件, 也不得原样发到网络上。
type Checker interface {
	Check(ctx context.Context, plaintext string) (Result, error)
	// Kind 实现名, 写进启动日志, 让「用的是哪个实现」在部署时就看得见。
	Kind() string
}

// Noop 不检查的实现 (默认)。返回 Skipped 而不是 Clean: Clean 等于断言「这个口令没泄露过」, 而它根本没查。
func Noop() Checker { return noopChecker{} }

type noopChecker struct{}

func (noopChecker) Check(context.Context, string) (Result, error) {
	return Result{Verdict: Skipped}, nil
}

func (noopChecker) Kind() string { return "noop" }
