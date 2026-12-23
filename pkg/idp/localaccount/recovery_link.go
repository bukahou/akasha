package localaccount

import (
	"context"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/verification"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 找回信里的长链接 (给了 Config.RecoveryLink 时, 与 6 位码放在同一封信里, 任用其一): 给没有设备凭据的新设备留一条别人堵不住的路。
// 6 位码熵低, 要限次, 所以别人能替他试废; 每天的发信名额也能被别人用光。链接里的随机串猜不中, 不按次数作废; 每封信的各自独立,
// 后发的不顶掉先发的 —— 别人越是替他申请, 他信箱里能用的链接越多 (同时有效的条数由每天的发信名额封住)。
//
// 口令一改、用过一次、过了 24 小时就作废。存储里只有随机串的摘要、发信时那份口令的指纹、绑在随机串上的地址摘要与用户编号:
// 注销之后留下的行用不了 (口令已不在), 也不含这个人的地址。

// RecoveryLinkToken 找回链接里的随机串: Config.RecoveryLink 把它拼进地址 (原文是 string(token)), 页面再从自己的网址里取出来,
// 原样放进 RecoveryCompletion.Link。与码同级: 不写进日志。fmt 与 slog 打印出来的是占位文字。
type RecoveryLinkToken string

const redactedLink = "[找回链接]"

func (RecoveryLinkToken) String() string       { return redactedLink }
func (RecoveryLinkToken) GoString() string     { return redactedLink }
func (RecoveryLinkToken) LogValue() slog.Value { return slog.StringValue(redactedLink) }

const (
	// recoveryLinkTTL 链接的有效期。与每天的发信名额同长: 名额被别人用光的那段时间里, 信箱里总有还没过期的链接。
	recoveryLinkTTL = 24 * time.Hour
	// purposeRecoveryLink 链接在码存储里的用途 (不是一种信)。
	purposeRecoveryLink messages.Purpose = "recover_password_link"
)

// mailRecovery 在请求之外签发并投递一封找回信 (码, 配了的话另有链接), 只寄到账号存着的已验证邮箱。slot 是码记在谁名下。
// 这个账号不能找回时什么都不发。
func (a *Accounts) mailRecovery(ctx context.Context, userID account.UserID, slot func(stored string) recoverySlot) {
	locale := a.locale(ctx)
	a.background(ctx, audit.Event{Kind: audit.VerificationSendFailed, UserID: userID, Reason: string(messages.PurposeRecoverPassword)}, func(ctx context.Context) error {
		mark, err := a.recoverable(ctx, userID)
		if err != nil || mark == "" {
			return err
		}
		stored, err := a.verifiedEmail(ctx, userID)
		if err != nil || stored == "" {
			return err
		}
		// 链接在前: 新码一写, 原来那张码就作废; 链接写不进去时让原来的还能用
		link, err := a.issueRecoveryLink(ctx, userID, mark, stored)
		if err != nil {
			return err
		}
		s := slot(stored)
		code, err := a.codes.Issue(ctx, string(messages.PurposeRecoverPassword), s.subject, recoveryPayload(mark, s.sentTo))
		if err != nil {
			return err
		}
		m := messages.Message{Purpose: messages.PurposeRecoverPassword, To: stored, Code: code, ValidFor: a.policy.Codes.TTL, Locale: locale}
		if link != "" {
			m.Link, m.LinkValidFor = link, recoveryLinkTTL
		}
		return a.deliver(ctx, m)
	})
}

// issueRecoveryLink 给一封找回信生成链接并写入。没配 RecoveryLink、或拼出来的地址不合规则 (发一个事件) 时为空串: 那封信只放码。
func (a *Accounts) issueRecoveryLink(ctx context.Context, userID account.UserID, mark, address string) (string, error) {
	if a.cfg.RecoveryLink == nil {
		return "", nil
	}
	token := verification.GenerateLinkToken()
	link := a.cfg.RecoveryLink(RecoveryLinkToken(token))
	if problem := recoveryLinkProblem(link, token); problem != "" {
		a.emit(ctx, audit.Event{Kind: audit.RecoveryLinkInvalid, UserID: userID, Detail: problem})
		return "", nil
	}
	payload := mark + " " + verification.BindToLink(token, address) + " " + string(userID)
	if err := a.links.IssueLink(ctx, string(purposeRecoveryLink), token, payload); err != nil {
		return "", err
	}
	return link, nil
}

// recoveryLinkProblem 拼出来的地址哪里不对 (空 = 没有)。说明里不带地址: 它含着随机串。
func recoveryLinkProblem(link, token string) string {
	u, err := url.Parse(link)
	switch {
	case err != nil:
		return "不是合法的网址"
	case u.Host == "" || u.User != nil:
		return "不是绝对地址, 或带着用户名"
	case u.Scheme != "https" && (u.Scheme != "http" || !loopbackHost(u.Hostname())):
		return "不是 https (只有本机可以用 http)"
	case !strings.Contains(link, token):
		return "里面没有原样带上随机串"
	}
	return ""
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// completeByLink 凭链接设新口令。
//
// 顺序: 只看输入的口令规则 → 随机串对吗 (只读; 不对 → invalid_code, 计进来源维度) → 发往的地址仍是账号此刻已验证的邮箱 →
// 账号可用吗 → 泄露检查 → 之后与 6 位码相同 (resetPassword: 口令没换过 → 与账号的标识相同 → 认领 → 写)。
//
// 不因来源被限而拒绝: 随机串猜不中, 拒了只会挡住本人 (与他共用出口的别人输错得多时)。泄露检查可能是一次外部请求, 所以放在随机串
// 核对之后: 核对不消耗什么, 不合格的新口令一样不会把链接用掉。
func (r *RecoveryFlows) completeByLink(ctx context.Context, req RecoveryCompletion) (*Step, error) {
	a := r.a
	if err := a.precheckNewPassword(req.NewPassword); err != nil {
		return nil, err
	}
	token := string(req.Link)
	proof, err := a.verifyCode(ctx, a.links, purposeRecoveryLink, verification.LinkSubject(token), token)
	if err != nil {
		if CodeOf(err) == CodeInvalidCode {
			a.countSourceFailure(ctx)
		}
		return nil, err
	}
	invalid := newError(CodeInvalidCode, "码无效或已过期")
	mark, bound, userID := parseRecoveryLinkPayload(proof.Payload)
	user, err := a.cfg.Users.GetLocalUser(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取用户失败", err)
	}
	if user == nil { // 已经注销了
		return nil, invalid
	}
	stored, err := a.verifiedEmail(ctx, userID)
	if err != nil {
		return nil, wrapError(CodeLookupUnavailable, "读取账号的标识失败", err)
	}
	if stored == "" || verification.BindToLink(token, stored) != bound {
		a.emit(ctx, audit.Event{Kind: audit.RecoveryAddressChanged, UserID: userID})
		return nil, invalid
	}
	if !user.Usable() {
		return nil, newError(CodeAccountDisabled, "账号不可用")
	}
	advice, err := a.checkBreach(ctx, userID, req.NewPassword)
	if err != nil {
		return nil, err
	}
	return a.resetPassword(ctx, user, req.NewPassword, "", codeReset{
		kind: resetByRecovery, issuedFor: mark, advice: advice, device: req.Device,
		claim: func(ctx context.Context) error { return a.claimCode(ctx, a.links, proof, userID) },
	})
}

// parseRecoveryLinkPayload 与 issueRecoveryLink 写的次序相同; 用户编号由应用定, 可以有空格, 放在最后。
func parseRecoveryLinkPayload(p string) (mark, bound string, userID account.UserID) {
	mark, rest, _ := strings.Cut(p, " ")
	bound, id, _ := strings.Cut(rest, " ")
	return mark, bound, account.UserID(id)
}
