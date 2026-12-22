package localaccount

import (
	"context"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/bukahou/akasha/pkg/idp/account"
	"golang.org/x/net/idna"
	"golang.org/x/text/cases"
	"golang.org/x/text/secure/precis"
)

// identifierFor 登录时报上来的名字按哪一种标识去找: 允许邮箱登录且名字里有 @ (或只允许邮箱) → 邮箱, 否则用户名。
// 用户名里不许有 @ (normalizeUsername), 所以两种不会混。用户名原样交给 IdentifierStore: 比较规则由应用的表定。
func (p Policy) identifierFor(raw string) Identifier {
	email := slices.Contains(p.Identifiers, IdentifierEmail)
	username := slices.Contains(p.Identifiers, IdentifierUsername)
	if email && (strings.Contains(raw, "@") || !username) {
		return lookupForm(Identifier{Kind: IdentifierEmail, Value: raw})
	}
	return Identifier{Kind: IdentifierUsername, Value: raw}
}

// lookupForm 按标识找人之前: 邮箱换成存进去时的写法 (normalizeEmail: 域名转成小写与 xn--), 否则按字节比较的表上, 照注册时的
// 写法登录找不到人; 不像邮箱的用原文。
func lookupForm(id Identifier) Identifier {
	if id.Kind == IdentifierEmail {
		if normalized, err := normalizeEmail(id.Value); err == nil {
			id.Value = normalized
		}
	}
	return id
}

// listIdentifiers 一个账号的全部标识 (没配 IdentifierStore 时为空)。
func (a *Accounts) listIdentifiers(ctx context.Context, userID account.UserID) ([]IdentifierInfo, error) {
	if a.cfg.Identifiers == nil {
		return nil, nil
	}
	return a.cfg.Identifiers.ListIdentifiers(ctx, userID)
}

// verifiedEmail 账号已验证的邮箱; 没有时为空串。
func (a *Accounts) verifiedEmail(ctx context.Context, userID account.UserID) (string, error) {
	ids, err := a.listIdentifiers(ctx, userID)
	if err != nil {
		return "", err
	}
	for _, id := range ids {
		if id.Kind == IdentifierEmail && id.Verified && id.Value != "" {
			return id.Value, nil
		}
	}
	return "", nil
}

// identifierValues 账号的各个标识的值 (新口令不得与它们相同)。
func identifierValues(ids []IdentifierInfo) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id.Value != "" {
			out = append(out, id.Value)
		}
	}
	return out
}

// accountCounterKeys 一个账号在账号维度上的计数键: 它能用来登录的每个标识 (按策略允许的种类), 另加 extra 里的
// (这次提交上来的登录名: 原文与找人时的写法); 每一个都连同它大小写折叠之后的键 (foldedCounterKey)。已登录的人再交口令 (近期认证、改口令) 时与登录共用这些计数; 找回完成时清零它们。
//
// 账号一个能登录的标识都没有时, 用一个由用户编号派生、以 NUL 开头的键 (提交上来的登录名不会以 NUL 开头),
// 再交口令照样受计数约束。
func accountCounterKeys(policy Policy, userID account.UserID, ids []IdentifierInfo, extra ...string) []string {
	var keys []string
	add := func(k string) {
		if k != "" && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	for _, id := range ids {
		if slices.Contains(policy.Identifiers, id.Kind) && id.Value != "" {
			add(id.Value)
			add(foldedCounterKey(id.Value))
		}
	}
	for _, k := range extra {
		if k != "" {
			name := policy.identifierFor(k).Value
			add(k)
			add(name)
			add(foldedCounterKey(name))
		}
	}
	if len(keys) == 0 {
		add("\x00user:" + string(userID))
	}
	return keys
}

// foldedCounterKey 登录名按 Unicode 大小写折叠之后的计数键 (账号维度; NUL 开头, 与提交的原文不会撞)。登录名找不到人时,
// 登录在原文之外另计它一次: 一个名字换着大小写试, 与「找得到人、计进那个账号的存值」走的是同样多的计数、同样地被限,
// 被限与否不泄露这个名字的某种大小写对应着账号 (见 signInLookup)。
func foldedCounterKey(name string) string { return "\x00fold:" + cases.Fold().String(name) }

// normalizeUsername 注册、建号时的用户名: 去掉首尾空白, 按 PRECIS UsernameCaseMapped (RFC 8265) 规范化
// (全半角统一、大小写折叠), 再按长度与字符集检查。@ 一律不许 (否则与邮箱登录分不开)。
func normalizeUsername(p UsernamePolicy, raw string) (string, error) {
	s, err := precis.UsernameCaseMapped.String(strings.TrimSpace(raw))
	if err != nil {
		return "", newError(CodeInvalidUsername, "用户名含不允许的字符")
	}
	if n := utf8.RuneCountInString(s); n < p.MinLength || n > p.MaxLength {
		return "", newError(CodeInvalidUsername, "用户名的长度不合规则")
	}
	for _, r := range s {
		ascii := r < utf8.RuneSelf
		allowedASCII := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-'
		if r == '@' || (ascii && !allowedASCII) || (!ascii && !p.AllowUnicode) {
			return "", newError(CodeInvalidUsername, "用户名含不允许的字符")
		}
	}
	return s, nil
}

// maxEmailBytes 邮箱地址的长度上限 (RFC 5321 的路径上限)。
const maxEmailBytes = 254

// normalizeEmail 邮箱地址: 去掉首尾空白, 域名部分按 IDNA (UTS #46 的查找规则) 转成 ASCII (小写、全角统一、
// 国际化域名转 xn-- 的形式: 同一个域名的几种写法得到同一个值), 本地部分原样 (大小写是否敏感由应用的表定)。
// 只做最低限度的形状检查 (一个 @、两边非空、域名里有点、没有空白与控制字符、域名合 IDNA 的规则): 地址对不对, 由发码验证。
func normalizeEmail(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	at := strings.LastIndexByte(s, '@')
	switch {
	case len(s) > maxEmailBytes || at <= 0 || at == len(s)-1:
		return "", newError(CodeInvalidEmail, "邮箱地址不合法")
	case strings.Count(s, "@") != 1 || !strings.Contains(s[at+1:], ".") || strings.HasSuffix(s, "."):
		return "", newError(CodeInvalidEmail, "邮箱地址不合法")
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f || r == utf8.RuneError {
			return "", newError(CodeInvalidEmail, "邮箱地址不合法")
		}
	}
	domain, err := idna.Lookup.ToASCII(s[at+1:])
	if err != nil || !strings.Contains(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", newError(CodeInvalidEmail, "邮箱地址的域名不合法")
	}
	out := s[:at+1] + domain
	if len(out) > maxEmailBytes {
		return "", newError(CodeInvalidEmail, "邮箱地址不合法")
	}
	return out, nil
}
