package flow

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// Kind 流程的种类。一种流程的句柄不能拿去走另一种。
type Kind string

const (
	KindSignIn Kind = "sign_in"
	KindStepUp Kind = "step_up"
)

// State 一条流程的状态 (编码后放进存储; 不含口令、码、令牌)。
type State struct {
	Kind   Kind           `json:"k"`
	UserID account.UserID `json:"u"`
	// PasswordMark 这次登录认证通过之后, 账号存着的那份口令的指纹 (空 = 没有口令)。往前走的每一步都拿它与此刻的比, 不同
	// 就作废整条流程。只有登录的流程有: 近期认证的每一步都要重新交凭据, 光有句柄做不到什么
	PasswordMark string `json:"m,omitempty"`
	// Factors 已经做过的认证
	Factors []Factor `json:"f,omitempty"`
	// Want 要到的等级 (近期认证、提升等级)
	Want int `json:"w,omitempty"`
	// Pending 还没做完的待办
	Pending []string `json:"p,omitempty"`
	// Failures 这条流程上失败的次数
	Failures  int       `json:"n,omitempty"`
	CreatedAt time.Time `json:"c"`
	ExpiresAt time.Time `json:"e"`
}

// stateVersion 编码格式的版本; 认不出的版本按过期处理 (流程很短, 升级时在途的重新开始即可)。
const stateVersion = 1

type envelope struct {
	V int   `json:"v"`
	S State `json:"s"`
}

// Store 流程状态的存储。值是不透明的字节。
type Store interface {
	// PutFlow 写入 (同键覆盖); ttl 是这一条还能活多久, 实现据此清理。
	PutFlow(ctx context.Context, key string, value []byte, ttl time.Duration) error
	// TakeFlow 取出并删除, 原子: 并发拿同一个键只有一方拿到。没有时 found 为 false, 不是错误。
	TakeFlow(ctx context.Context, key string) (value []byte, found bool, err error)
}

var (
	// ErrExpired 句柄无效: 不存在、已走过、已过期、种类不对、内容认不出。对外都是「流程已过期」。
	ErrExpired = errors.New("流程已过期或无效")
	// ErrTooManyFailures 这条流程的失败次数到了上限, 已作废。
	ErrTooManyFailures = errors.New("流程失败次数过多, 已作废")
	// ErrNotFinished 流程还没走完 (等级不够或还有待办), 拿不到认证结果。
	ErrNotFinished = errors.New("流程还没走完")
	// ErrNotPending 要完成的待办不在这条流程的待办里。
	ErrNotPending = errors.New("这项待办不在流程里")
	// ErrStore 存储失败。
	ErrStore = errors.New("流程存储失败")
	// ErrConfig 参数不合法。
	ErrConfig = errors.New("流程参数不合法")
)

// Machine 流程的存取与转移。
type Machine struct {
	store       Store
	ttl         time.Duration
	maxFailures int
	now         func() time.Time
}

// NewMachine 构造。ttl 是一条流程从建立起的有效期; maxFailures 是一条流程上允许的失败次数。
func NewMachine(store Store, ttl time.Duration, maxFailures int, now func() time.Time) (*Machine, error) {
	if store == nil || ttl <= 0 || maxFailures <= 0 || now == nil {
		return nil, fmt.Errorf("%w: 需要存储、正的有效期与失败上限、时钟", ErrConfig)
	}
	return &Machine{store: store, ttl: ttl, maxFailures: maxFailures, now: now}, nil
}

// handleBytes 句柄的随机字节数 (256 位)。
const handleBytes = 32

func newHandle() (string, error) {
	b := make([]byte, handleBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成流程句柄失败: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// storeKey 存储里的键 = 句柄的 SHA-256: 存储被读到也拿不到能用的句柄。
func storeKey(handle string) string {
	sum := sha256.Sum256([]byte(handle))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Start 建立一条流程, 返回句柄。
func (m *Machine) Start(ctx context.Context, s State) (string, error) {
	now := m.now()
	s.CreatedAt, s.ExpiresAt, s.Failures = now, now.Add(m.ttl), 0
	return m.put(ctx, s, now)
}

// Continue 往前走一步: 换一个新句柄写入 (旧句柄在 Take 时已经删掉)。有效期不延长。
func (m *Machine) Continue(ctx context.Context, s State) (string, error) {
	now := m.now()
	if !now.Before(s.ExpiresAt) {
		return "", ErrExpired
	}
	return m.put(ctx, s, now)
}

func (m *Machine) put(ctx context.Context, s State, now time.Time) (string, error) {
	h, err := newHandle()
	if err != nil {
		return "", err
	}
	if err := m.write(ctx, storeKey(h), s, now); err != nil {
		return "", err
	}
	return h, nil
}

func (m *Machine) write(ctx context.Context, key string, s State, now time.Time) error {
	b, err := json.Marshal(envelope{V: stateVersion, S: s})
	if err != nil {
		return fmt.Errorf("%w: 编码: %w", ErrStore, err)
	}
	if err := m.store.PutFlow(ctx, key, b, s.ExpiresAt.Sub(now)); err != nil {
		return fmt.Errorf("%w: 写入: %w", ErrStore, err)
	}
	return nil
}

// Take 取出一条流程 (取出即作废这个句柄)。种类不对、过期、认不出的一律 ErrExpired。
func (m *Machine) Take(ctx context.Context, handle string, kind Kind) (State, error) {
	if handle == "" {
		return State{}, ErrExpired
	}
	b, found, err := m.store.TakeFlow(ctx, storeKey(handle))
	if err != nil {
		return State{}, fmt.Errorf("%w: 读取: %w", ErrStore, err)
	}
	if !found {
		return State{}, ErrExpired
	}
	var env envelope
	if err := json.Unmarshal(b, &env); err != nil || env.V != stateVersion {
		return State{}, ErrExpired
	}
	if env.S.Kind != kind || env.S.UserID == "" || !m.now().Before(env.S.ExpiresAt) {
		return State{}, ErrExpired
	}
	return env.S, nil
}

// Fail 这一步失败了 (口令、码不对): 失败次数加一, 没到上限时以同一个句柄放回 (用户可以重试),
// 到了上限返回 ErrTooManyFailures, 流程作废。
func (m *Machine) Fail(ctx context.Context, handle string, s State) error {
	now := m.now()
	s.Failures++
	if s.Failures >= m.maxFailures {
		return ErrTooManyFailures
	}
	if !now.Before(s.ExpiresAt) {
		return ErrExpired
	}
	return m.write(ctx, storeKey(handle), s, now)
}

// Restore 原样放回 (同一个句柄, 不计失败、不延长有效期): 这一步没有往前走 (比如只是发了一个码),
// 句柄照旧可用。已过期的不放回。
func (m *Machine) Restore(ctx context.Context, handle string, s State) error {
	now := m.now()
	if !now.Before(s.ExpiresAt) {
		return ErrExpired
	}
	return m.write(ctx, storeKey(handle), s, now)
}

// Resolve 完成一项待办。
func Resolve(s State, action string) (State, error) {
	i := slices.Index(s.Pending, action)
	if i < 0 {
		return s, ErrNotPending
	}
	s.Pending = slices.Delete(slices.Clone(s.Pending), i, i+1)
	return s, nil
}

// Next 一条流程接下来是什么。
type Next int

const (
	// NextFactor 还要再做一种认证 (等级不够)。
	NextFactor Next = iota + 1
	// NextAction 认证够了, 还有待办。
	NextAction
	// NextDone 走完了。
	NextDone
)

// Decide 按「先够等级、再清待办」决定下一步。没有任何因素时一定是 NextFactor。
func Decide(s State) Next {
	want := max(s.Want, LevelOne)
	switch {
	case Level(s.Factors) < want:
		return NextFactor
	case len(s.Pending) > 0:
		return NextAction
	default:
		return NextDone
	}
}

// Result 走完的流程得到的认证事实。
type Result struct {
	UserID  account.UserID
	At      time.Time
	Methods []string
	AMR     []string
	Level   int
}

// Complete 取认证结果; 等级不够或还有待办时返回 ErrNotFinished。
func Complete(s State) (Result, error) {
	if Decide(s) != NextDone {
		return Result{}, ErrNotFinished
	}
	return Result{UserID: s.UserID, At: CompletedAt(s.Factors), Methods: Methods(s.Factors), AMR: AMR(s.Factors), Level: Level(s.Factors)}, nil
}
