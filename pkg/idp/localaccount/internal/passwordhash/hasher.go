// Package passwordhash 口令的哈希与校验: 唯一的校验调用点、认不出的哈希按口令不对处理并做满工作量、
// 存量哈希的工作量补齐与就地升级; 新口令的规则 (长度、常用口令表、与标识相同)。
//
// 三条性质各由不同机制保证, 互不替代:
//
//  1. 唯一调用点, 且支配所有与凭据相关的返回 —— 由门面的编排保证;
//  2. 结果在调用点坍缩成 bool —— 由 Verify 的签名保证 (只有「忙」与 ctx 取消会成为错误, 它们与凭据无关);
//  3. 每条路径都真的做了工作 —— 由耗时的绝对下界测试保证。假哈希若是非法串,
//     调用点照样被到达、照样支配所有返回, 比对却会在几十纳秒内报错返回, 1 看不出这一点。
package passwordhash

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"runtime"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

var (
	// ErrBusy 同时进行的哈希已到上限, 排队超时。与凭据无关 (门面回「被限」)。
	ErrBusy = errors.New("口令哈希排队超时")
	// ErrConfig 参数不合法。
	ErrConfig = errors.New("口令哈希参数不合法")
	// ErrUnusable 口令规范化失败 (含不允许的字符), 不能哈希。新口令的规则先拦下它, 走到这里是调用方漏了检查。
	ErrUnusable = errors.New("口令含不允许的字符")
)

// Params 哈希的参数。
type Params struct {
	// Memory、Time、Threads argon2id 的参数 (Memory 以 KiB 计)。
	Memory  uint32
	Time    uint32
	Threads uint8
	// LegacyBcryptCost 存量 bcrypt 哈希补齐到的 cost; 0 = 没有 bcrypt 存量 (不补齐)。
	// 大于 0 时每次校验都多做一次这个 cost 的 bcrypt (存量行真做、其余做假的), 于是「还停在 bcrypt 的老账号」
	// 与「已升级的账号」耗时相同。只在确定没有 bcrypt 存量时设 0, 否则「校验得快 / 慢」标出了长期没登录的账号。
	LegacyBcryptCost int
	// Concurrency 同时进行的哈希数上限; QueueTimeout 排队等待的上限, 超过返回 ErrBusy。
	Concurrency  int
	QueueTimeout time.Duration
}

// DefaultParams m = 19 MiB、t = 2、p = 1 (OWASP 口令存储速查表列出的一组最低配置);
// bcrypt 存量补齐到 cost 10; 并发上限 = GOMAXPROCS; 排队 5 秒。
func DefaultParams() Params {
	return Params{
		Memory: 19 * 1024, Time: 2, Threads: 1,
		LegacyBcryptCost: bcrypt.DefaultCost,
		Concurrency:      runtime.GOMAXPROCS(0),
		QueueTimeout:     5 * time.Second,
	}
}

// Hasher 口令哈希与校验的唯一实现。
type Hasher struct {
	argon        argon2Params
	legacyCost   int
	queueTimeout time.Duration
	slots        chan struct{}
	// 假哈希: 「用户不存在」「账号没有口令」「存的值认不出」时代为比对, 参数与当前配置相同。
	// 明文取自 crypto/rand、构造完即丢弃。
	dummyArgon  argon2Hash
	dummyBcrypt string
	// sink 承接只为工作量而做的比对的结果, 防止它们被编译器当成无副作用的代码消掉。
	sink atomic.Bool
	// work 做过的工作量 (测试据此断言各条路径的工作量相同; 计数本身与凭据无关)
	work workMeter
}

// workMeter 累计做过的哈希工作量: argon2id 按「内存 KiB × 遍数」, bcrypt 按轮数 (2^cost)。
type workMeter struct {
	argon  atomic.Uint64
	bcrypt atomic.Uint64
}

// Work 到目前为止做过的工作量 (argon2id 的 KiB × 遍数, bcrypt 的轮数)。
func (h *Hasher) Work() (argon, bcrypt uint64) { return h.work.argon.Load(), h.work.bcrypt.Load() }

// NewHasher 构造: 假哈希与当前参数同源于这一次构造, 「假哈希的参数与当前不一致」构造不出来。
func NewHasher(p Params) (*Hasher, error) {
	ap := argon2Params{memory: p.Memory, time: p.Time, threads: p.Threads}
	switch {
	case !ap.valid():
		return nil, fmt.Errorf("%w: argon2id 参数 m=%d t=%d p=%d", ErrConfig, p.Memory, p.Time, p.Threads)
	case p.LegacyBcryptCost != 0 && (p.LegacyBcryptCost < bcrypt.MinCost || p.LegacyBcryptCost > bcrypt.MaxCost):
		return nil, fmt.Errorf("%w: bcrypt cost %d", ErrConfig, p.LegacyBcryptCost)
	case p.Concurrency <= 0 || p.QueueTimeout <= 0:
		return nil, fmt.Errorf("%w: 并发上限与排队时长必须为正", ErrConfig)
	}
	secret, err := randomSecret()
	if err != nil {
		return nil, err
	}
	dummy, err := newArgon2(ap, secret)
	if err != nil {
		return nil, err
	}
	h := &Hasher{argon: ap, legacyCost: p.LegacyBcryptCost, queueTimeout: p.QueueTimeout,
		slots: make(chan struct{}, p.Concurrency), dummyArgon: dummy}
	if p.LegacyBcryptCost > 0 {
		b, err := bcrypt.GenerateFromPassword(secret, p.LegacyBcryptCost)
		if err != nil {
			return nil, fmt.Errorf("生成假哈希失败: %w", err)
		}
		h.dummyBcrypt = string(b)
	}
	return h, nil
}

// Verdict 一次校验的结论。
type Verdict struct {
	// OK 口令对。
	OK bool
	// Rehash 口令对, 但存的哈希不是当前的算法或参数: 调用方用这次的明文重哈希写回 (失败只留痕, 不挡登录)。
	Rehash bool
	// AboveTarget 存的这一行比补齐的目标还重 (bcrypt 的 cost 高于 LegacyBcryptCost、argon2id 的工作量高于当前参数):
	// 补不齐, 校验得比「登录名不存在」慢。调用方留痕, 提醒调高目标。与 OK 无关。
	AboveTarget bool
	// Rejected 存的 argon2id 参数超过当前参数的 maxStoredFactor 倍, 按认不出的哈希处理 (结论一定是不对)。调用方留痕。
	Rejected bool
}

// maxStoredFactor 存量 argon2id 行的内存与遍数最多是当前参数的几倍: 一行损坏或被篡改的参数 (比如 m 是 1 GiB) 不能让
// 任何人用那个登录名反复把进程拖垮 (每次都按它做满)。调低参数时一次不要低于原来的 1/4, 否则还没升级的行全部认不出。
const maxStoredFactor = 4

// Verify 校验口令。stored 认不出 (用户不存在时传空串、账号没有口令、占位串、损坏的值) 时做满等量工作,
// 结论一定是不对: 判据是「这是不是一个认得出的哈希」, 不是调用方的某个参数 —— 参数会被忘记传。
//
// 每一次调用的工作量都是一次当前参数的 argon2id, 加上 (LegacyBcryptCost > 0 时) 一次该 cost 的 bcrypt。
// 存量行补齐到这个量: 参数旧了的 argon2id 行按它自己的参数比对之后补做差额, cost 低的 bcrypt 行补跑到目标 cost ——
// 否则「校验得快」就标出了还没升级的账号 (登录名存在)。比目标还重的存量行补不了 (AboveTarget)。
//
// 错误只有 ErrBusy 与 ctx 的错误, 都与凭据无关。
func (h *Hasher) Verify(ctx context.Context, stored, plain string) (Verdict, error) {
	release, err := h.acquire(ctx)
	if err != nil {
		return Verdict{}, err
	}
	defer release()

	raw := []byte(plain)
	if a, ok := parseArgon2(stored); ok {
		if !h.storedParamsAllowed(a.params) {
			h.dummyArgon2(raw)
			h.padBcrypt(raw)
			return Verdict{Rejected: true}, nil
		}
		// 新哈希按规范化之后的字节算; 规范化失败的输入不可能是设口令时的那个, 照样算一遍再判不对
		norm, nerr := Normalize(plain)
		input := raw
		if nerr == nil {
			input = []byte(norm)
		}
		match := h.argon2Matches(a, input) && nerr == nil
		h.padArgon2(raw, a.params)
		h.padBcrypt(raw)
		return Verdict{
			OK:          match,
			Rehash:      match && !h.isCurrent(a),
			AboveTarget: a.params.work() > h.argon.work(),
		}, nil
	}
	if cost, ok := bcryptCost(stored); ok {
		// 存量 bcrypt 哈希按原始字节校验 (当年就是这样算的)。超过 72 字节的输入 bcrypt 只看前 72 字节,
		// 判对就等于只核对了一部分口令, 所以一律判不对 (工作量照做)
		match := h.compareBcryptPadded(stored, raw) && len(raw) <= maxBcryptBytes
		h.dummyArgon2(raw)
		return Verdict{OK: match, Rehash: match, AboveTarget: h.legacyCost > 0 && cost > h.legacyCost}, nil
	}
	h.dummyArgon2(raw)
	h.padBcrypt(raw)
	return Verdict{}, nil
}

// isCurrent 一行 argon2id 就是现在会写出来的那种 (参数、盐与输出的长度)。
func (h *Hasher) isCurrent(a argon2Hash) bool {
	return a.params == h.argon && len(a.salt) == saltBytes && len(a.key) == keyBytes
}

// storedParamsAllowed 存量 argon2id 行的参数在上限之内 (内存与遍数不超过当前的 maxStoredFactor 倍)。
func (h *Hasher) storedParamsAllowed(p argon2Params) bool {
	return uint64(p.memory) <= maxStoredFactor*uint64(h.argon.memory) && uint64(p.time) <= maxStoredFactor*uint64(h.argon.time)
}

// argon2Matches 比对一行 argon2id (计工作量)。
func (h *Hasher) argon2Matches(a argon2Hash, input []byte) bool {
	h.work.argon.Add(a.params.work())
	return a.matches(input)
}

// dummyArgon2 一次当前参数的 argon2id (假哈希)。
func (h *Hasher) dummyArgon2(raw []byte) { h.sink.Store(h.argon2Matches(h.dummyArgon, raw)) }

// padArgon2 存量行的工作量低于当前参数时补做差额: 当前的遍数与并行度, 内存取差额摊到每一遍 (向上取整),
// 内存不超过当前参数。
func (h *Hasher) padArgon2(raw []byte, stored argon2Params) {
	cur := h.argon
	if stored.work() >= cur.work() {
		return
	}
	mem := (cur.work() - stored.work() + uint64(cur.time) - 1) / uint64(cur.time)
	pad := argon2Params{memory: uint32(max(mem, 8*uint64(cur.threads))), time: cur.time, threads: cur.threads}
	h.work.argon.Add(pad.work())
	h.sink.Store(subtle.ConstantTimeCompare(argon2.IDKey(raw, h.dummyArgon.salt, pad.time, pad.memory, pad.threads, keyBytes), h.dummyArgon.key) == 1)
}

// Hash 对一个新口令 (已过新口令的规则) 算 argon2id 哈希: 先按 PRECIS OpaqueString 规范化,
// 不同输入法打出的同一个口令得到同样的字节。
func (h *Hasher) Hash(ctx context.Context, plain string) (string, error) {
	norm, err := Normalize(plain)
	if err != nil {
		return "", ErrUnusable
	}
	release, err := h.acquire(ctx)
	if err != nil {
		return "", err
	}
	defer release()
	a, err := newArgon2(h.argon, []byte(norm))
	if err != nil {
		return "", err
	}
	return a.format(), nil
}

// maxBcryptBytes bcrypt 只用输入的前 72 字节。
const maxBcryptBytes = 72

// compareBcryptPadded 比对一行 bcrypt, 并补跑到目标 cost 的工作量 (补跑用这一行自己的哈希,
// 即直接重复被防护路径的计算, 不另造一份摹本)。
func (h *Hasher) compareBcryptPadded(stored string, raw []byte) bool {
	ok := h.compareBcrypt(stored, raw)
	if extra := bcryptPadRounds(stored, h.legacyCost); extra > 0 {
		acc := ok
		for range extra {
			acc = acc != h.compareBcrypt(stored, raw)
		}
		h.sink.Store(acc)
	}
	return ok
}

// padBcrypt 不是 bcrypt 行时也做一次目标 cost 的 bcrypt (LegacyBcryptCost 为 0 时什么都不做)。
func (h *Hasher) padBcrypt(raw []byte) {
	if h.dummyBcrypt != "" {
		h.sink.Store(h.compareBcrypt(h.dummyBcrypt, raw))
	}
}

// compareBcrypt 比对一次 bcrypt (计工作量)。
func (h *Hasher) compareBcrypt(stored string, raw []byte) bool {
	if c, ok := bcryptCost(stored); ok {
		h.work.bcrypt.Add(1 << uint(c))
	}
	return compareBcrypt(stored, raw)
}

// acquire 占一个哈希的名额; 排队超过 QueueTimeout 返回 ErrBusy, ctx 先结束则返回它的错误。
func (h *Hasher) acquire(ctx context.Context) (func(), error) {
	select {
	case h.slots <- struct{}{}:
		return func() { <-h.slots }, nil
	default:
	}
	timer := time.NewTimer(h.queueTimeout)
	defer timer.Stop()
	select {
	case h.slots <- struct{}{}:
		return func() { <-h.slots }, nil
	case <-timer.C:
		return nil, ErrBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Outdated 存的哈希认得出、但不是当前的算法或参数: 凭它登录成功时会就地升级 (Verdict.Rehash)。
func (h *Hasher) Outdated(stored string) bool {
	if a, ok := parseArgon2(stored); ok {
		return !h.isCurrent(a)
	}
	return Recognized(stored)
}

// Recognized stored 是不是一个认得出的口令哈希 (argon2id 或 bcrypt)。空串、占位串、损坏的值都不是:
// 这样的账号算「没有可用的口令」(不给出口令这种再认证方式、可以加口令)。
func Recognized(stored string) bool {
	if _, ok := parseArgon2(stored); ok {
		return true
	}
	_, ok := bcryptCost(stored)
	return ok && len(stored) == bcryptHashLen
}

// Algorithm 存的哈希是哪种算法 ("argon2id"、"bcrypt"; 认不出时为空串)。给事件用, 不含哈希本身。
func Algorithm(stored string) string {
	if _, ok := parseArgon2(stored); ok {
		return "argon2id"
	}
	if _, ok := bcryptCost(stored); ok {
		return "bcrypt"
	}
	return ""
}

// bcryptHashLen 一个完整的 bcrypt 哈希串的长度 ($2b$10$ + 22 位盐 + 31 位哈希)。
const bcryptHashLen = 60
