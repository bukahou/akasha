package localaccount

import "github.com/bukahou/akasha/pkg/idp/localaccount/internal/breach"

// BreachChecker 泄露口令检查: 只负责查, 放行与否由策略决定。传进来的是明文, 实现不得记录或原样外发。
type BreachChecker = breach.Checker

// BreachResult、BreachVerdict 一次检查的结论; 没查成 (Unknown) 占零值位。
type (
	BreachResult  = breach.Result
	BreachVerdict = breach.Verdict
)

const (
	BreachUnknown = breach.Unknown
	BreachClean   = breach.Clean
	BreachFound   = breach.Found
	BreachSkipped = breach.Skipped
)

// NewPwnedBreachChecker 查 Have I Been Pwned 的 Range 接口 (k-anonymity: 只发 SHA-1 的前 5 位)。默认超时 2 秒。
func NewPwnedBreachChecker(opts ...PwnedOption) BreachChecker { return breach.Pwned(opts...) }

// PwnedOption 配置在线检查。
type PwnedOption = breach.PwnedOption

// WithPwnedHTTPClient、WithPwnedBaseURL 换 http.Client、换上游地址 (测试或走代理时)。
var (
	WithPwnedHTTPClient = breach.WithPwnedHTTPClient
	WithPwnedBaseURL    = breach.WithPwnedBaseURL
)

// NewLocalBreachList 从文件装载离线泄露口令集 (每行一个 SHA-1, 可带 :次数)。装不上或一条有效条目都没有时
// 返回错误 (配了却装不上是部署错误)。
func NewLocalBreachList(path string) (BreachChecker, error) { return breach.LocalFile(path) }
