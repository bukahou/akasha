package localaccount

import (
	"context"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/attempts"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/device"
)

// signInLookup 按登录名找人 (每种写法都找, 见 lookupForms)、列出它的标识、读口令, 并给出账号维度上的计数键: keys[0] 是提交的
// 原文 (与 gokit 的键相同); 规范写法与原文不同时, 接着是它; 登录名不为空时最后另有一个:
//   - 找到了账号、且它这一种标识的存值不是前面那几个键 (应用的表不分大小写, aLICE 找到了 Alice) → 存值: 换着大小写试的都计进
//     同一个账号的桶, 账号维度照样在门槛处限住;
//   - 否则 (找不到、或存值已经在前面) → 规范写法按大小写折叠后的键: 不存在的名字换着大小写试, 同样计进一个桶、同样被限 ——
//     被限与否不泄露「这个名字的某种写法对应着账号」。
//
// 几个键互不相同 (同一次失败在一个键上计两回, 门槛就减半了), 有几个只看提交的内容。
// 找不到时 ListIdentifiers 与 LoadPassword 都用空编号照样调一次: 请求路径上的调用次数不随账号在不在而变。
func (a *Accounts) signInLookup(ctx context.Context, raw string) (account.UserID, PasswordRecord, []string, error) {
	if raw == "" {
		return "", PasswordRecord{}, []string{raw}, nil
	}
	forms := a.policy.loginForms(raw)
	owner, found, err := a.findByForms(ctx, forms)
	if err != nil {
		return "", PasswordRecord{}, nil, err
	}
	var userID account.UserID
	if found {
		userID = owner.UserID
	}
	ids, err := a.cfg.Identifiers.ListIdentifiers(ctx, userID)
	if err != nil {
		return "", PasswordRecord{}, nil, wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	rec, err := a.cfg.Passwords.LoadPassword(ctx, userID)
	if err != nil {
		return "", PasswordRecord{}, nil, wrapError(CodeLookupUnavailable, "读取口令失败", err)
	}
	keys := []string{raw}
	canonical := canonicalForm(forms)
	if canonical != raw {
		keys = append(keys, canonical)
	}
	last := foldedCounterKey(canonical)
	if !found {
		return "", PasswordRecord{}, append(keys, last), nil
	}
	for _, info := range ids {
		if info.Kind == forms[0].Kind && info.Value != "" && !slices.Contains(keys, info.Value) {
			last = info.Value
			break
		}
	}
	return userID, rec, append(keys, last), nil
}

// signInCounting 一次登录的次数记在哪。
type signInCounting struct {
	// rules keys[0] 用的规则 (连同来源维度); 其余的键只有账号维度
	rules  attempts.LoginRules
	keys   []string
	source string
}

// countingFor 照常: 账号维度的各个键 (见 signInLookup) 与来源维度。
func (a *Accounts) countingFor(keys []string, source string) signInCounting {
	return signInCounting{rules: a.login, keys: keys, source: source}
}

// countingOnDevice 带着有效的设备凭据: 只有这台设备自己的键, 门槛与退避同账号维度。不看账号维度 (别人在别处输错锁不住它),
// 也不看、不计来源维度 (共用出口的别人输错得多时, 登录过的设备照样能登)。登录成功同样只清这台设备自己的: 把账号维度也清掉的话,
// 本人每登一次, 在别处猜口令的人就得到一轮新的次数。
func (a *Accounts) countingOnDevice(c device.Credential) signInCounting {
	rules := a.login
	rules.SourceOff = true
	return signInCounting{rules: rules, keys: []string{deviceKey(c)}}
}

// signInPre preSignIn 读到的各键计数。
type signInPre struct {
	pres []attempts.LoginPre
}

// preSignIn 校验口令之前读各键的计数: keys[0] 连同来源维度, 其余只有账号维度。任何一个键处于退避中, 各键都按被限处理
// (这一次不再给任何一个键计数)。
func (a *Accounts) preSignIn(ctx context.Context, c signInCounting, now time.Time) signInPre {
	accountOnly := c.rules
	accountOnly.SourceOff = true
	p := signInPre{pres: make([]attempts.LoginPre, len(c.keys))}
	var blocked bool
	var wait time.Duration
	for i, k := range c.keys {
		if i == 0 {
			p.pres[i] = c.rules.Pre(ctx, a.cfg.LoginCounters, k, c.source, now)
		} else {
			p.pres[i] = accountOnly.Pre(ctx, a.cfg.LoginCounters, k, "", now)
		}
		if p.pres[i].AccountBlocked {
			blocked, wait = true, max(wait, p.pres[i].AccountRetryAfter)
		}
	}
	if blocked {
		for i := range p.pres {
			p.pres[i].AccountBlocked, p.pres[i].AccountRetryAfter = true, wait
		}
	}
	return p
}

// settleSignIn 结算各键 (先计数、后判定), 结论取最严的: 被限 > 凭据无效 > 放行。keys[0] 因来源维度被限时, 其余的键
// 不再结算 (被拒的请求不计数, 也不清零)。
func (a *Accounts) settleSignIn(ctx context.Context, p signInPre, c signInCounting, ok bool, now time.Time) attempts.LoginResult {
	res := c.rules.Settle(ctx, a.cfg.LoginCounters, p.pres[0], c.keys[0], c.source, ok, now)
	if res.Verdict == attempts.VerdictThrottled && res.Dimension == attempts.DimSource {
		return res
	}
	accountOnly := c.rules
	accountOnly.SourceOff = true
	for i := 1; i < len(c.keys); i++ {
		pre := p.pres[i]
		r := accountOnly.Settle(ctx, a.cfg.LoginCounters, pre, c.keys[i], "", ok, now)
		res.StoreErrs = mergeStoreErrs(res.StoreErrs, r.StoreErrs)
		switch {
		case r.Verdict == attempts.VerdictThrottled && res.Verdict != attempts.VerdictThrottled:
			res.Verdict, res.Dimension, res.RetryAfter = r.Verdict, r.Dimension, r.RetryAfter
		case r.Verdict == attempts.VerdictThrottled && res.Dimension == r.Dimension:
			res.RetryAfter = max(res.RetryAfter, r.RetryAfter)
		case r.Verdict == attempts.VerdictDenied && res.Verdict == attempts.VerdictAllowed:
			res.Verdict = attempts.VerdictDenied
		}
	}
	return res
}
