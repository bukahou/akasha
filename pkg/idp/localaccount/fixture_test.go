package localaccount_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/audit"
	"github.com/bukahou/akasha/pkg/idp/localaccount"
	"github.com/bukahou/akasha/pkg/idp/localaccount/memstore"
	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 门面测试的替身: 应用的用户模型 (一张内存表)、收件箱、事件记录、可拨的时钟。

var errStoreDown = errors.New("存储不可用 (测试注入)")

type userRow struct {
	user     account.User
	ids      []localaccount.IdentifierInfo
	password localaccount.PasswordRecord
	// social 经第三方登录建的账号 (同一张表里的另一种): 交给本模块的读取看不见它 (见 addSocial)
	social bool
}

// directory 应用的用户模型: UserReader、IdentifierStore、LocalUserCreator、PasswordStore。
// 标识按字节比较 (与 memstore 一致)。failFind / failLoad / failSave 注入存储故障。
type directory struct {
	mu       sync.Mutex
	rows     map[account.UserID]*userRow
	next     int
	failFind bool
	failLoad bool
	failSave bool
	// failLoadPassword 只有读口令失败 (failLoad 是读用户与读口令都失败)
	failLoadPassword bool
	// failMark、failDelete 注销的第 3、7 步失败一次
	failMark   bool
	failDelete bool
	// duplicateEmails 邮箱列没有唯一约束 (SaveIdentifier 不挡重复的邮箱)
	duplicateEmails bool
	// unfiltered 把第三方账号也交给本模块 (故意做错: 适配层没按种类过滤; 阳性对照用)
	unfiltered bool
	finds      int
}

// hidden 这一行不交给本模块 (第三方账号, 且适配层按种类过滤了)。调用方持锁。
func (d *directory) hidden(r *userRow) bool { return r.social && !d.unfiltered }

func newDirectory() *directory {
	return &directory{rows: map[account.UserID]*userRow{}}
}

func (d *directory) add(username, email string, verified bool, hash string) account.UserID {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.next++
	id := account.UserID(fmt.Sprintf("u-%d", d.next))
	row := &userRow{user: account.User{ID: id, Username: username, Email: email, EmailVerified: verified, Enabled: true}}
	if username != "" {
		row.ids = append(row.ids, localaccount.IdentifierInfo{Kind: localaccount.IdentifierUsername, Value: username, Verified: true})
	}
	if email != "" {
		row.ids = append(row.ids, localaccount.IdentifierInfo{Kind: localaccount.IdentifierEmail, Value: email, Verified: verified})
	}
	row.password = localaccount.PasswordRecord{Hash: hash}
	d.rows[id] = row
	return id
}

func (d *directory) setEnabled(id account.UserID, on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rows[id].user.Enabled = on
}

func (d *directory) setMustChange(id account.UserID) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rows[id].password.MustChange = true
}

// setPassword 应用自己直接写口令列 (不经 PasswordStore 的条件)。
func (d *directory) setPassword(id account.UserID, rec localaccount.PasswordRecord) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rows[id].password = rec
}

func (d *directory) password(id account.UserID) localaccount.PasswordRecord {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rows[id].password
}

func (d *directory) identifiers(id account.UserID) []localaccount.IdentifierInfo {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.rows[id].ids)
}

// addIdentifier 给账号另加一条标识 (同一种的也留着)。
func (d *directory) addIdentifier(id account.UserID, info localaccount.IdentifierInfo) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rows[id].ids = append(d.rows[id].ids, info)
}

// allIdentifiers 全部账号的标识。
func (d *directory) allIdentifiers() []localaccount.IdentifierInfo {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []localaccount.IdentifierInfo
	for _, r := range d.rows {
		out = append(out, r.ids...)
	}
	return out
}

func (d *directory) GetLocalUser(_ context.Context, id account.UserID) (*account.User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failLoad {
		return nil, errStoreDown
	}
	r, ok := d.rows[id]
	if !ok || d.hidden(r) {
		return nil, nil
	}
	u := r.user
	return &u, nil
}

func (d *directory) FindByIdentifier(_ context.Context, id localaccount.Identifier) (localaccount.IdentifierOwner, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.finds++
	if d.failFind {
		return localaccount.IdentifierOwner{}, false, errStoreDown
	}
	for uid, r := range d.rows {
		if d.hidden(r) {
			continue
		}
		for _, info := range r.ids {
			// 守约定: 没验证过的邮箱不拿来找人
			if info.Kind == id.Kind && info.Value == id.Value && (info.Kind != localaccount.IdentifierEmail || info.Verified) {
				return localaccount.IdentifierOwner{UserID: uid, Verified: info.Verified}, true, nil
			}
		}
	}
	return localaccount.IdentifierOwner{}, false, nil
}

// FindUsersByUnverifiedEmail 按邮箱找人, 没验证过的也算 (UnverifiedEmailFinder)。
func (d *directory) FindUsersByUnverifiedEmail(_ context.Context, email string) ([]account.UserID, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failFind {
		return nil, errStoreDown
	}
	var out []account.UserID
	for uid, r := range d.rows {
		if d.hidden(r) {
			continue
		}
		for _, info := range r.ids {
			if info.Kind == localaccount.IdentifierEmail && info.Value == email {
				out = append(out, uid)
			}
		}
	}
	return out, nil
}

func (d *directory) ListIdentifiers(_ context.Context, id account.UserID) ([]localaccount.IdentifierInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failLoad {
		return nil, errStoreDown
	}
	if r, ok := d.rows[id]; ok && !d.hidden(r) {
		return slices.Clone(r.ids), nil
	}
	return nil, nil
}

func (d *directory) SaveIdentifier(_ context.Context, id account.UserID, info localaccount.IdentifierInfo) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failSave {
		return errStoreDown
	}
	for uid, r := range d.rows {
		if r.social {
			continue // 唯一约束只在本地账号之间 (两种账号可以用同一个邮箱)
		}
		for _, x := range r.ids {
			if d.duplicateEmails && info.Kind == localaccount.IdentifierEmail {
				break
			}
			if uid != id && x.Kind == info.Kind && x.Value == info.Value {
				if info.Kind == localaccount.IdentifierUsername {
					return localaccount.NewError(localaccount.CodeUsernameTaken, "撞唯一约束")
				}
				return localaccount.NewError(localaccount.CodeEmailTaken, "撞唯一约束")
			}
		}
	}
	r := d.rows[id]
	r.ids = slices.DeleteFunc(r.ids, func(x localaccount.IdentifierInfo) bool { return x.Kind == info.Kind })
	r.ids = append(r.ids, info)
	switch info.Kind {
	case localaccount.IdentifierEmail:
		r.user.Email, r.user.EmailVerified = info.Value, info.Verified
	case localaccount.IdentifierUsername:
		r.user.Username = info.Value
	}
	return nil
}

func (d *directory) UpdateLocalProfile(_ context.Context, id account.UserID, p localaccount.ProfileUpdate) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failSave {
		return errStoreDown
	}
	r, ok := d.rows[id]
	if !ok {
		return errors.New("用户不存在")
	}
	if p.Name != nil {
		r.user.Name = *p.Name
	}
	if p.AvatarURL != nil {
		r.user.AvatarURL = *p.AvatarURL
	}
	return nil
}

// MarkDeleting 停用 (Eraser); failMark 时失败一次。
func (d *directory) MarkDeleting(_ context.Context, id account.UserID) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failMark {
		d.failMark = false
		return errStoreDown
	}
	if r, ok := d.rows[id]; ok {
		r.user.Enabled = false
	}
	return nil
}

// DeleteUser 删用户行 (Eraser); failDelete 时失败一次。
func (d *directory) DeleteUser(_ context.Context, id account.UserID) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failDelete {
		d.failDelete = false
		return errStoreDown
	}
	delete(d.rows, id)
	return nil
}

func (d *directory) exists(id account.UserID) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.rows[id]
	return ok
}

func (d *directory) user(id account.UserID) account.User {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.rows[id].user
}

func (d *directory) CreateLocalUser(_ context.Context, u localaccount.NewLocalUser) (account.UserID, error) {
	d.mu.Lock()
	taken := func(kind localaccount.IdentifierKind, v string) bool {
		for _, r := range d.rows {
			if r.social {
				continue // 唯一约束只在本地账号之间
			}
			for _, x := range r.ids {
				if x.Kind == kind && x.Value == v {
					return true
				}
			}
		}
		return false
	}
	switch {
	case d.failSave:
		d.mu.Unlock()
		return "", errStoreDown
	case u.Username != "" && taken(localaccount.IdentifierUsername, u.Username):
		d.mu.Unlock()
		return "", localaccount.NewError(localaccount.CodeUsernameTaken, "撞唯一约束")
	case u.Email != "" && taken(localaccount.IdentifierEmail, u.Email):
		d.mu.Unlock()
		return "", localaccount.NewError(localaccount.CodeEmailTaken, "撞唯一约束")
	}
	d.mu.Unlock()
	id := d.add(u.Username, u.Email, u.EmailVerified, "")
	d.mu.Lock()
	d.rows[id].user.Name = u.Name
	d.mu.Unlock()
	return id, nil
}

func (d *directory) LoadPassword(_ context.Context, id account.UserID) (localaccount.PasswordRecord, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failLoad || d.failLoadPassword {
		return localaccount.PasswordRecord{}, errStoreDown
	}
	if r, ok := d.rows[id]; ok {
		return r.password, nil
	}
	return localaccount.PasswordRecord{}, nil
}

// SavePassword 只在存的仍是 oldHash (空 = 没有口令) 时写。
func (d *directory) SavePassword(_ context.Context, id account.UserID, oldHash string, rec localaccount.PasswordRecord) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failSave {
		return false, errStoreDown
	}
	r, ok := d.rows[id]
	if !ok || r.password.Hash != oldHash {
		return false, nil
	}
	r.password = rec
	return true, nil
}

// UpgradePasswordHash 只在存的仍是 oldHash 时换。
func (d *directory) UpgradePasswordHash(_ context.Context, id account.UserID, oldHash, newHash string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failSave {
		return false, errStoreDown
	}
	r, ok := d.rows[id]
	if !ok || r.password.Hash != oldHash {
		return false, nil
	}
	r.password.Hash = newHash
	return true, nil
}

// RemovePassword 用户已不存在时什么都不做 (注销重跑时会走到)。
func (d *directory) RemovePassword(_ context.Context, id account.UserID) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r, ok := d.rows[id]; ok {
		r.password = localaccount.PasswordRecord{}
	}
	return nil
}

// inbox 收件箱: 记下每一封信; down 为 true 时报不可用 (MessageAvailable), fail 为 true 时投递失败。
type inbox struct {
	mu   sync.Mutex
	msgs []messages.Message
	down bool
	fail bool
}

func (b *inbox) SendMessage(_ context.Context, m messages.Message) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fail {
		return errors.New("投递失败 (测试注入)")
	}
	b.msgs = append(b.msgs, m)
	return nil
}

func (b *inbox) MessageAvailable(context.Context) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.down
}

func (b *inbox) all() []messages.Message {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.msgs)
}

// last 最近一封发给 to 的信; 没有时测试失败。
func (b *inbox) last(t *testing.T, to string) messages.Message {
	t.Helper()
	msgs := b.all()
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].To == to {
			return msgs[i]
		}
	}
	t.Fatalf("没有发给 %s 的信 (共 %d 封)", to, len(msgs))
	return messages.Message{}
}

// events 事件记录。
type events struct {
	mu   sync.Mutex
	list []audit.Event
}

func (e *events) observe(_ context.Context, ev audit.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, ev)
}

func (e *events) kinds() []audit.Kind {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]audit.Kind, 0, len(e.list))
	for _, ev := range e.list {
		out = append(out, ev.Kind)
	}
	return out
}

func (e *events) has(k audit.Kind) bool { return slices.Contains(e.kinds(), k) }

func (e *events) find(k audit.Kind) (audit.Event, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.list {
		if ev.Kind == k {
			return ev, true
		}
	}
	return audit.Event{}, false
}

// wantStaleRejected 应恰好留下一条「旧凭证被拒」: 带用户编号与原因, 别的都不带。
func (e *events) wantStaleRejected(t *testing.T, id account.UserID, reason string) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	var got []audit.Event
	for _, ev := range e.list {
		if ev.Kind == audit.PasswordStaleCredentialRejected {
			got = append(got, ev)
		}
	}
	if len(got) != 1 || got[0] != (audit.Event{Kind: audit.PasswordStaleCredentialRejected, Time: got[0].Time, UserID: id, Reason: reason}) {
		t.Fatalf("应恰好有一条 %s (Reason = %s), 得到 %+v", audit.PasswordStaleCredentialRejected, reason, got)
	}
}

func (e *events) reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = nil
}

// clock 可拨的时钟。
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// harness 一套配齐了的本地账号模块 (内存存储、最小哈希参数)。
type harness struct {
	t        *testing.T
	a        *localaccount.Accounts
	dir      *directory
	box      *inbox
	ev       *events
	clk      *clock
	counters *memstore.Counters
	codes    *memstore.Codes
	sessions *memstore.Sessions
	epochs   *memstore.Epochs
	source   string
}

var testKey = []byte("0123456789abcdef0123456789abcdef")

// fastPasswords 测试不关心哈希强度: 最小参数省时间。
func fastPasswords() localaccount.PasswordPolicy {
	return localaccount.PasswordPolicy{Argon2Memory: 64, Argon2Time: 1, LegacyBcryptCost: -1}
}

func newHarness(t *testing.T, mutate ...func(c *localaccount.Config)) *harness {
	t.Helper()
	h, err := tryHarness(t, mutate...)
	if err != nil {
		t.Fatalf("构造失败: %v", err)
	}
	return h
}

// tryHarness 同 newHarness, 构造失败时交回错误 (测构造时的核对用)。
func tryHarness(t *testing.T, mutate ...func(c *localaccount.Config)) (*harness, error) {
	t.Helper()
	h := &harness{t: t, dir: newDirectory(), box: &inbox{}, ev: &events{},
		clk: &clock{t: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}, counters: memstore.NewCounters(),
		codes: memstore.NewCodes(), epochs: memstore.NewEpochs(), source: "203.0.113.7"}
	h.sessions = memstore.NewSessions(memstore.WithClock(h.clk.now))
	cfg := localaccount.Config{
		Users: h.dir, Identifiers: h.dir, Creator: h.dir, Passwords: h.dir, Profiles: h.dir, Eraser: h.dir,
		Flows: memstore.NewFlows(memstore.WithClock(h.clk.now)), LoginCounters: h.counters, Codes: h.codes,
		Revoker: h.sessions, Epochs: h.epochs, Messages: h.box,
		Policy: localaccount.Policy{
			Identifiers:      []localaccount.IdentifierKind{localaccount.IdentifierUsername, localaccount.IdentifierEmail},
			UsernameRequired: true, Registration: localaccount.RegistrationOpen, Password: fastPasswords(),
		},
		Keys:      localaccount.KeyRing{Codes: localaccount.KeySet{Current: testKey}},
		SourceKey: func(context.Context) string { return h.source },
		Events:    h.ev.observe,
		Clock:     h.clk.now,
		Logger:    slog.New(slog.DiscardHandler),
	}
	for _, m := range mutate {
		m(&cfg)
	}
	a, err := localaccount.NewAccounts(cfg)
	if err != nil {
		return nil, err
	}
	h.a = a
	return h, nil
}

// user 加一个有口令的账号 (邮箱已验证)。
func (h *harness) user(username, email, password string) account.UserID {
	h.t.Helper()
	hash, err := localaccount.HashPasswordForTest(context.Background(), h.a, password)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.dir.add(username, email, email != "", hash)
}

// wait 等请求之外的投递做完。
func (h *harness) wait() { localaccount.WaitDeliveries(h.a) }

// codeFor 最近一封发给 to 的信里的码 (先等投递做完)。
func (h *harness) codeFor(to string) string {
	h.t.Helper()
	h.wait()
	m := h.box.last(h.t, to)
	if m.Code == "" {
		h.t.Fatalf("发给 %s 的最近一封信不是码: %+v", to, m)
	}
	return m.Code
}

// proof 刚刚用口令认证过的凭证 (敏感操作交回来的那份)。
func (h *harness) proof(id account.UserID) localaccount.Authentication {
	return localaccount.Authentication{UserID: id, At: h.clk.now(), Methods: []localaccount.MethodKind{localaccount.MethodPassword},
		AMR: []string{"pwd"}, Level: localaccount.AssuranceAAL1}
}

func (h *harness) signIn(name, password string) (*localaccount.Step, error) {
	return h.a.SignIn.WithPassword(context.Background(), localaccount.PasswordSignIn{Identifier: name, Password: password})
}

// mustDone 这一步应当走完, 认证结果是 userID 的。
func mustDone(t *testing.T, step *localaccount.Step, err error, userID account.UserID) *localaccount.Authentication {
	t.Helper()
	if err != nil {
		t.Fatalf("期望走完, 得到错误 %v", err)
	}
	if step.State != localaccount.StepDone || step.Done == nil || step.Done.UserID != userID || step.Flow != "" {
		t.Fatalf("期望 %s 的 StepDone, 得到 %+v", userID, step)
	}
	return step.Done
}

// wantCode err 带的码应是 want。
func wantCode(t *testing.T, err error, want localaccount.Code) *localaccount.Error {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("期望 %s, 得到 %v", want, err)
	}
	var e *localaccount.Error
	if !errors.As(err, &e) {
		t.Fatalf("应当是 *localaccount.Error: %v", err)
	}
	return e
}

// strongPassword 能过默认口令策略的口令。
const strongPassword = "correct horse battery staple"

func accountID(s string) account.UserID { return account.UserID(s) }
