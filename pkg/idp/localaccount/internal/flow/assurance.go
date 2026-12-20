// Package flow 流程状态机: 一次登录、一次近期认证跨多次请求的中间状态, 与「下一步可以做什么」的计算。
//
// 规则:
//   - 句柄是随机串, 状态放在存储里 (键是句柄的哈希); 每走一步换一个新句柄, 旧的作废: 只能往前走、只能走一遍。
//   - 从建立起有效期是固定的, 走到哪一步都不延长; 过期即作废。
//   - 同一个句柄上的失败次数有上限, 到了就整条流程作废。
//   - 待办没做完拿不到认证结果。
//
// 本包不认识具体的认证方式: 门面把每一种方式描述成 Factor (因素类别、单独能到的等级、amr 的值),
// 等级与 amr 在这里按规则算。
package flow

import (
	"slices"
	"time"
)

// Class 因素类别。两种不同类别的因素合起来到二级。
type Class string

const (
	// ClassNone 不算认证因素 (如邮箱验证码): 单独只到一级, 也不能与别的因素凑成二级。
	ClassNone Class = ""
	// ClassKnowledge 知道的 (口令)。
	ClassKnowledge Class = "knowledge"
	// ClassPossession 持有的 (TOTP、恢复码、passkey)。
	ClassPossession Class = "possession"
	// ClassFederated 上游身份: 上游做过的认证, 等级由上游给的信息决定 (Factor.Level)。
	ClassFederated Class = "federated"
)

// 保证等级。只用到两级。
const (
	// LevelNone 还没有认证。
	LevelNone = 0
	// LevelOne 任何一种方式。
	LevelOne = 1
	// LevelTwo 两种不同类别的因素, 或一种单独就到二级的方式 (带用户验证的 passkey、上游声明了多因素)。
	LevelTwo = 2
)

// AMRMultiFactor 到二级时追加的 amr 值 (RFC 8176)。
const AMRMultiFactor = "mfa"

// Factor 流程里做过的一次认证。
type Factor struct {
	// Method 门面的方式名, 原样记录。
	Method string `json:"m"`
	Class  Class  `json:"c,omitempty"`
	// Level 这一种方式单独能到的等级 (通常 1)。
	Level int `json:"l"`
	// AMR 这种方式对应的 amr 值 (RFC 8176); 没有对应值的方式为空。
	AMR []string  `json:"a,omitempty"`
	At  time.Time `json:"t"`
}

// Level 做过这些因素之后到了哪一级。
func Level(factors []Factor) int {
	if len(factors) == 0 {
		return LevelNone
	}
	level := LevelOne
	classes := map[Class]bool{}
	for _, f := range factors {
		if f.Level > level {
			level = f.Level
		}
		if f.Class != ClassNone && f.Class != ClassFederated {
			classes[f.Class] = true
		}
	}
	if len(classes) >= 2 {
		level = LevelTwo
	}
	return min(level, LevelTwo)
}

// AMR 认证结果的 amr: 各因素的值按做的先后去重, 到二级时追加 "mfa"。
func AMR(factors []Factor) []string {
	var out []string
	for _, f := range factors {
		for _, v := range f.AMR {
			if !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	if Level(factors) >= LevelTwo && !slices.Contains(out, AMRMultiFactor) {
		out = append(out, AMRMultiFactor)
	}
	return out
}

// Methods 做过的方式, 按先后去重。
func Methods(factors []Factor) []string {
	var out []string
	for _, f := range factors {
		if !slices.Contains(out, f.Method) {
			out = append(out, f.Method)
		}
	}
	return out
}

// CompletedAt 最近一次认证的时刻 (认证结果的 At、令牌的 auth_time)。
func CompletedAt(factors []Factor) time.Time {
	var at time.Time
	for _, f := range factors {
		if f.At.After(at) {
			at = f.At
		}
	}
	return at
}

// Option 一种可以用来做下一步的方式。
type Option struct {
	Method string
	Class  Class
	Level  int
}

// Offer 要到 want 级、已经做过 done 时, 下一步可以用哪些方式 (available 由门面按账号已有、策略允许的给出)。
//   - 还没有任何因素, 或只要一级 (再认证): 全部可用的方式;
//   - 要二级: 单独就到二级的, 与类别跟已做过的都不同的那些 (同一类别再做一次到不了二级)。
func Offer(available []Option, done []Factor, want int) []string {
	var out []string
	usedClasses := map[Class]bool{}
	for _, f := range done {
		usedClasses[f.Class] = true
	}
	for _, o := range available {
		if want >= LevelTwo && len(done) > 0 && o.Level < LevelTwo && (o.Class == ClassNone || usedClasses[o.Class]) {
			continue
		}
		if !slices.Contains(out, o.Method) {
			out = append(out, o.Method)
		}
	}
	return out
}
