package sociallogin

import (
	"errors"
	"fmt"

	"github.com/bukahou/akasha/pkg/idp/federation"
)

// SetupError NewSocialLogin 的某一步失败。Step 说明是哪一步 (给人看的短句), Err 是原因。
// 构造某个上游失败时 Upstream 是它的名字。
type SetupError struct {
	Step     string
	Upstream string
	Err      error
}

func (e *SetupError) Error() string { return e.Step + ": " + e.Err.Error() }
func (e *SetupError) Unwrap() error { return e.Err }

const (
	// stepConfig 配置本身不完整或不合法 (调用方写错了)
	stepConfig = "第三方登录入口的配置不完整"
	// stepUpstream 构造某个上游失败 (SetupError.Upstream 是它的名字)
	stepUpstream = "初始化上游失败"
	// stepHandler 装配出发与回调的端点失败
	stepHandler = "初始化上游往返的端点失败"
)

var (
	errNoPublicURL    = errors.New("PublicURL 为空")
	errBadMount       = errors.New("Mount 必须为空, 或以 / 开头、不以 / 结尾的路径 (只含字母、数字与 -._~/), 且不在 /.well-known 下")
	errShortSecret    = fmt.Errorf("Secret 至少 %d 字节", MinSecretBytes)
	errNoUpstreams    = errors.New("Upstreams 至少要有一个")
	errDupUpstream    = errors.New("Upstreams 里有重名的上游")
	errNoAccounts     = errors.New("Accounts 为空")
	errNoAfterSignIn  = errors.New("AfterSignIn 必填 (上游登录成功之后由应用建会话)")
	errNoFailed       = errors.New("Failed 必填 (上游登录没成功时由应用说明)")
	errNegativeWindow = errors.New("Deletion.ReauthWindow 不能为负")
	errWindowNoEraser = errors.New("Deletion.ReauthWindow 只在给了 Deletion.Eraser (开注销) 时有意义")
	errNoUserID       = errors.New("用户编号为空")
)

// validate 必填项、形状与上游名不重复 (上游名本身的形状、凭证在构造上游时核对)。
func (c *Config) validate() error {
	var errs []error
	if c.PublicURL == "" {
		errs = append(errs, errNoPublicURL)
	} else if err := federation.CheckOrigin(c.PublicURL); err != nil {
		errs = append(errs, fmt.Errorf("PublicURL: %w", err))
	}
	if !federation.ValidMount(c.Mount) {
		errs = append(errs, errBadMount)
	}
	if len(c.Secret) < MinSecretBytes {
		errs = append(errs, errShortSecret)
	}
	if len(c.Upstreams) == 0 {
		errs = append(errs, errNoUpstreams)
	}
	for _, name := range federation.DuplicateUpstreamNames(c.Upstreams) {
		errs = append(errs, fmt.Errorf("%w: %q", errDupUpstream, name))
	}
	if c.Accounts == nil {
		errs = append(errs, errNoAccounts)
	}
	if c.AfterSignIn == nil {
		errs = append(errs, errNoAfterSignIn)
	}
	if c.Failed == nil {
		errs = append(errs, errNoFailed)
	}
	if c.Deletion.ReauthWindow < 0 {
		errs = append(errs, errNegativeWindow)
	} else if c.Deletion.ReauthWindow != 0 && c.Deletion.Eraser == nil {
		errs = append(errs, errWindowNoEraser)
	}
	return errors.Join(errs...)
}
