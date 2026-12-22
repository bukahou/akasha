package localaccount

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/breach"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/passwordhash"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/session"
)

// 设新口令的几条路 (注册、凭设定码、找回、改口令、设口令、登录后的「必须改口令」) 共用这里: 规则只有一份。

// passwordProblems 新口令的规则 (长度、常用口令表、非法字符; 给了 identifiers 时还有「与标识相同」)。只看输入, 不读存储。
func (a *Accounts) passwordProblems(plain string, identifiers []string) []PasswordProblem {
	rules := passwordhash.Rules{
		MinLength: a.policy.Password.MinLength, MaxLength: a.policy.Password.MaxLength,
		RejectCommon: !a.policy.Password.AllowCommonPasswords,
	}
	var problems []PasswordProblem
	for _, p := range passwordhash.CheckNew(plain, rules, identifiers...) {
		problems = append(problems, PasswordProblem{Field: "password", Problem: p.Kind, Params: p.Params})
	}
	return problems
}

// 凭码设口令的三个入口 (注册、找回、凭设定码) 在核对码之前先查新口令: 核对码会先占这个码的一次尝试名额, 不合格的新口令不该把码
// 用废。先是只看输入的规则 (precheckNewPassword), 再是泄露检查 (checkBreach; 可能是一次外部请求, 找回与凭设定码的放在来源
// 维度之后)。两样都不读存储, 账号在不在走的是同一条路。

// precheckNewPassword 只看输入的规则。identifiers 只给请求里本来就有的标识 (注册时的用户名与邮箱, 找回的地址, 凭设定码的登录名);
// 要先找到账号才知道的那些在核对码之后才比 (resetPassword): 码不对就说出「与你的用户名相同」, 等于说出了用户名。
func (a *Accounts) precheckNewPassword(plain string, identifiers ...string) error {
	if problems := a.passwordProblems(plain, identifiers); len(problems) > 0 {
		return rejected(problems)
	}
	return nil
}

// checkBreach 泄露检查: 命中时按策略拒绝 (password_rejected) 或放行 (提示进 advice); 查不了时放行并发事件。
// userID 是已知这个口令要给谁时的编号 (核对码之前还不知道, 为空)。
func (a *Accounts) checkBreach(ctx context.Context, userID account.UserID, plain string) (*PasswordAdvice, error) {
	advice := &PasswordAdvice{}
	ev := breach.Evaluate(ctx, a.policy.Password.Breach, plain)
	advice.Checked = ev.Checked
	switch ev.Outcome {
	case breach.OutcomeBreached:
		a.emit(ctx, audit.Event{Kind: audit.PasswordBreached, UserID: userID, Count: ev.Count})
		if a.policy.Password.RejectBreached {
			return nil, rejected([]PasswordProblem{{Field: "password", Problem: ProblemBreached, Params: map[string]int{"count": ev.Count}}})
		}
		advice.Breached, advice.BreachCount = true, ev.Count
	case breach.OutcomeUnavailable:
		detail := ""
		if ev.Err != nil {
			detail = ev.Err.Error()
		}
		a.emit(ctx, audit.Event{Kind: audit.PasswordBreachCheckUnavailable, UserID: userID, Detail: detail})
	}
	return advice, nil
}

// hashPassword 哈希一个过了规则的新口令。
func (a *Accounts) hashPassword(ctx context.Context, userID account.UserID, plain string) (string, error) {
	hash, err := a.hasher.Hash(ctx, plain)
	if errors.Is(err, passwordhash.ErrUnusable) {
		return "", rejected([]PasswordProblem{{Field: "password", Problem: ProblemInvalidCharacters}})
	}
	if err != nil {
		return "", a.hashError(ctx, userID, err)
	}
	return hash, nil
}

// hashNewPassword 不凭码的几条路 (改口令、登录后的「必须改口令」、启动时建号): 规则 (长度、常用口令表、与标识相同) → 泄露检查 →
// 哈希。不写入。规则不过 → password_rejected (Problems 列出每一个问题)。
func (a *Accounts) hashNewPassword(ctx context.Context, userID account.UserID, plain string, identifiers []string) (string, *PasswordAdvice, error) {
	if err := a.precheckNewPassword(plain, identifiers...); err != nil {
		return "", nil, err
	}
	advice, err := a.checkBreach(ctx, userID, plain)
	if err != nil {
		return "", nil, err
	}
	hash, err := a.hashPassword(ctx, userID, plain)
	if err != nil {
		return "", nil, err
	}
	return hash, advice, nil
}

func rejected(problems []PasswordProblem) *Error {
	e := newError(CodePasswordRejected, "新口令不符合规则")
	e.Problems = problems
	return e
}

// currentPasswordMark 这个账号此刻那份口令的指纹; 没有口令时为空串。
func (a *Accounts) currentPasswordMark(ctx context.Context, userID account.UserID) (string, error) {
	rec, err := a.cfg.Passwords.LoadPassword(ctx, userID)
	if err != nil {
		return "", err
	}
	return passwordMark(rec.Hash), nil
}

// passwordMark 一份口令的指纹: 存着的哈希的 SHA-256。找回码与设定码记下发码时的那一份, 口令一换就作废。哈希带随机盐,
// 每次设口令都不同, 设回同一个口令也不同; 登录时把存量哈希换成当前的也会变。认不出的哈希当成没有口令, 返回空串。
func passwordMark(hash string) string {
	if !passwordhash.Recognized(hash) {
		return ""
	}
	sum := sha256.Sum256([]byte(hash))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// errPasswordMoved 新口令没有写: 作判断之后, 存着的口令已被别人换了、去掉了 (或已经有了一个)。各条路换成自己对外的错误。
var errPasswordMoved = errors.New("口令在作判断之后变过, 新口令没有写")

// savePassword 写入新口令 (哈希与修改时刻一起写)。judged 是作判断 (核对旧口令、比对码里的指纹) 时读到的那一份, 不要在写之前
// 另读一次; 存着的已经不是它时不写, 返回 errPasswordMoved —— 只有一种例外: 存着的是它就地升级之后的样子 (同一时刻另有一次登录),
// 口令没有换过, 按升级之后的那一份再写一次。
func (a *Accounts) savePassword(ctx context.Context, userID account.UserID, judged, rec PasswordRecord) error {
	written, err := a.cfg.Passwords.SavePassword(ctx, userID, judged.Hash, rec)
	if err == nil && !written {
		var current PasswordRecord
		if current, err = a.cfg.Passwords.LoadPassword(ctx, userID); err == nil && a.upgradedInPlace(judged, current) {
			written, err = a.cfg.Passwords.SavePassword(ctx, userID, current.Hash, rec)
		}
	}
	switch {
	case err != nil:
		return wrapError(CodeLookupUnavailable, "写入口令失败", err)
	case !written:
		return errPasswordMoved
	}
	return nil
}

// upgradedInPlace current 是不是 before 就地升级之后的那一份 (同一个口令, 只换了哈希的算法或参数): before 是登录成功时该升级的,
// current 已经是现在的参数, 而修改时刻与「必须改口令」都没动 —— 就地升级不碰它们, 换口令一定会改修改时刻。
func (a *Accounts) upgradedInPlace(before, current PasswordRecord) bool {
	return a.hasher.Outdated(before.Hash) && passwordhash.Recognized(current.Hash) && !a.hasher.Outdated(current.Hash) &&
		current.ChangedAt.Equal(before.ChangedAt) && current.MustChange == before.MustChange
}

// 口令换过之后还拿着之前的凭证来的, 是哪一种 (audit.PasswordStaleCredentialRejected 的 Reason; 两种码用各自的用途)。
const (
	staleSignIn         = "sign_in"
	staleSignInFlow     = "sign_in_flow"
	staleSessionStart   = "session_start"
	staleChangePassword = "change_password"
)

// staleCredential 口令换过 (或被去掉) 之后还拿着之前的凭证来的: 留一个事件, 返回对外的错误。对外与凭证本身无效同一个回答,
// 看不出是口令换过; 事件里不放码与指纹。
func (a *Accounts) staleCredential(ctx context.Context, userID account.UserID, reason string, answer *Error) error {
	a.emit(ctx, audit.Event{Kind: audit.PasswordStaleCredentialRejected, UserID: userID, Reason: reason})
	return answer
}

// samePassword 存着的口令还是指纹为 mark 的那一份吗: 是 → 返回存着的记录; 换过了或去掉了 → 留一个事件, 返回 answer;
// 查不了 → lookup_unavailable。
func (a *Accounts) samePassword(ctx context.Context, userID account.UserID, mark, reason string, answer *Error) (PasswordRecord, error) {
	rec, err := a.cfg.Passwords.LoadPassword(ctx, userID)
	if err != nil {
		return PasswordRecord{}, wrapError(CodeLookupUnavailable, "读取口令失败", err)
	}
	if passwordMark(rec.Hash) != mark {
		return PasswordRecord{}, a.staleCredential(ctx, userID, reason, answer)
	}
	return rec, nil
}

// saveFirstPassword 给刚建好的账号写第一个口令。它不该已经有口令 (建号的实现自己写了口令列): 按配置错误报。
func (a *Accounts) saveFirstPassword(ctx context.Context, userID account.UserID, rec PasswordRecord) error {
	written, err := a.cfg.Passwords.SavePassword(ctx, userID, "", rec)
	switch {
	case err != nil:
		return wrapError(CodeLookupUnavailable, "写入口令失败 (账号已建好, 没有口令)", err)
	case !written:
		return configErr("刚建好的账号已经有口令: CreateLocalUser 不要写口令列")
	}
	return nil
}

// settleTimeout 写口令、踢会话、推纪元这一串最多做多久。
const settleTimeout = 10 * time.Second

// settling 从第一步写入起换用的 ctx: 不随请求取消, 另带上限。这一串做到一半不能停: 口令写进去了、会话没踢, 而用户没收到回答,
// 再试一次旧口令已经不对, 之前的会话就一直留着。用户关页面、连点两下 (浏览器取消前一个请求) 都会取消请求的 ctx。
func settling(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
}

// revoker 吊销会话用哪个: 库管的会话, 或应用给的吊销接口; 都没有时为 nil (只靠吊销纪元与有效期)。
func (a *Accounts) revoker() SessionRevoker {
	if a.cfg.Sessions != nil {
		return a.cfg.Sessions
	}
	return a.cfg.Revoker
}

// kickSessions 口令变了之后: 吊销会话 (keep 非空时留下这一条) 并把吊销纪元推到此刻的下一秒起点 (同一秒里已经吊销过一次时再晚一秒)。
// 「此刻」在踢掉会话之后才取: 写口令与踢会话期间, 还没被踢的会话照样签得出令牌, 取早了它们会晚于纪元而幸存。
// ctx 要是 settling 给的。
// 失败不回滚口令 (已经改了), 只发事件。返回吊销的条数, 与给留下的会话重签 access 令牌时要用的签发时刻
// (纪元就推到这一刻: 早于它签发的令牌一律失效, 等于它的不受影响)。
func (a *Accounts) kickSessions(ctx context.Context, userID account.UserID, keep string) (int, time.Time) {
	revoked := 0
	if r := a.revoker(); r != nil {
		var err error
		if keep != "" {
			revoked, err = r.RevokeOtherSessions(ctx, userID, keep)
		} else {
			revoked, err = r.RevokeUserSessions(ctx, userID)
		}
		if err != nil {
			a.emit(ctx, audit.Event{Kind: audit.PasswordRevokeFailed, UserID: userID, Detail: err.Error()})
		}
	}
	at := a.now()
	if a.cfg.Epochs != nil {
		epoch, err := session.RevokeUser(ctx, a.cfg.Epochs, string(userID), at)
		if err == nil {
			return revoked, epoch
		}
		a.emit(ctx, audit.Event{Kind: audit.SessionRevocationWriteFailed, UserID: userID, Detail: err.Error()})
	}
	return revoked, session.ReissueAt(at)
}
