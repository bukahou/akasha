package passwordhash

import (
	"strings"
	"unicode/utf8"
)

// 新口令的问题 (稳定的字符串, 门面原样放进结构化错误)。
const (
	ProblemTooShort          = "too_short"
	ProblemTooLong           = "too_long"
	ProblemCommon            = "common"
	ProblemSameAsIdentifier  = "same_as_identifier"
	ProblemInvalidCharacters = "invalid_characters"
)

// Problem 新口令的一个问题; Params 是给文案用的参数 (如 {"min": 8})。
type Problem struct {
	Kind   string
	Params map[string]int
}

// Rules 新口令的规则。长度按规范化之后的 Unicode 码点数计 (一个码点算一个字符)。
// 没有组成规则 (必须含大写、数字之类), 也不提供开关。
type Rules struct {
	MinLength int
	MaxLength int
	// RejectCommon 命中内置的常用口令表即拒绝。
	RejectCommon bool
}

// rawBytesPerChar 规范化之前先按字节数挡一次: 一个码点最多 4 字节, 再超出的输入不必规范化就知道太长
// (规范化的开销与输入长度成正比, 不先挡就成了放大器)。
const rawBytesPerChar = 4

// ExceedsRawLimit 口令的字节数超过了不必规范化就知道太长的那条线 (maxLength 是按字符数的上限)。登录时交来的口令也用它挡:
// 超过的不可能是按同一个上限设下的口令, 而哈希的开销随长度涨。
func ExceedsRawLimit(plain string, maxLength int) bool { return len(plain) > maxLength*rawBytesPerChar }

// CheckNew 按规则检查一个新口令, 返回全部问题 (没有问题时为空)。identifiers 是这个账号的标识
// (用户名、邮箱): 口令与其中任何一个相同 (不分大小写), 或与邮箱 @ 之前的部分相同, 即拒绝。
func CheckNew(plain string, r Rules, identifiers ...string) []Problem {
	if ExceedsRawLimit(plain, r.MaxLength) {
		return []Problem{{Kind: ProblemTooLong, Params: map[string]int{"max": r.MaxLength}}}
	}
	norm, err := Normalize(plain)
	if err != nil {
		if plain == "" {
			return []Problem{{Kind: ProblemTooShort, Params: map[string]int{"min": r.MinLength}}}
		}
		return []Problem{{Kind: ProblemInvalidCharacters}}
	}
	var out []Problem
	switch n := utf8.RuneCountInString(norm); {
	case n < r.MinLength:
		out = append(out, Problem{Kind: ProblemTooShort, Params: map[string]int{"min": r.MinLength}})
	case n > r.MaxLength:
		out = append(out, Problem{Kind: ProblemTooLong, Params: map[string]int{"max": r.MaxLength}})
	}
	if r.RejectCommon && IsCommon(norm) {
		out = append(out, Problem{Kind: ProblemCommon})
	}
	if sameAsIdentifier(norm, identifiers) {
		out = append(out, Problem{Kind: ProblemSameAsIdentifier})
	}
	return out
}

func sameAsIdentifier(norm string, identifiers []string) bool {
	for _, id := range identifiers {
		if id == "" {
			continue
		}
		if strings.EqualFold(norm, id) {
			return true
		}
		if at := strings.LastIndex(id, "@"); at > 0 && strings.EqualFold(norm, id[:at]) {
			return true
		}
	}
	return false
}
