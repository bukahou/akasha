package flow

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
)

// fakeStore 测试用的流程存储: TakeFlow 原子地取出并删除。
type fakeStore struct {
	mu   sync.Mutex
	m    map[string][]byte
	fail bool
}

func newFakeStore() *fakeStore { return &fakeStore{m: map[string][]byte{}} }

func (s *fakeStore) PutFlow(_ context.Context, key string, v []byte, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("存储不可用")
	}
	if ttl <= 0 {
		return errors.New("ttl 必须为正")
	}
	s.m[key] = append([]byte(nil), v...)
	return nil
}

func (s *fakeStore) TakeFlow(_ context.Context, key string) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return nil, false, errors.New("存储不可用")
	}
	v, ok := s.m[key]
	delete(s.m, key)
	return v, ok, nil
}

var base = time.Date(2030, 1, 2, 12, 0, 0, 0, time.UTC)

func newMachine(t *testing.T, store Store, clock *time.Time) *Machine {
	t.Helper()
	m, err := NewMachine(store, 10*time.Minute, 3, func() time.Time { return *clock })
	if err != nil {
		t.Fatal(err)
	}
	return m
}

var pwd = Factor{Method: "password", Class: ClassKnowledge, Level: LevelOne, AMR: []string{"pwd"}}

func signIn(user string, pending ...string) State {
	f := pwd
	f.At = base
	return State{Kind: KindSignIn, UserID: account.UserID("u-" + user), Factors: []Factor{f}, Pending: pending}
}

func TestMachine_句柄只能走一遍(t *testing.T) {
	clock := base
	m := newMachine(t, newFakeStore(), &clock)
	ctx := context.Background()
	h, err := m.Start(ctx, signIn("a", "change_password"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.Take(ctx, h, KindSignIn)
	if err != nil || s.UserID != "u-a" || !reflect.DeepEqual(s.Pending, []string{"change_password"}) {
		t.Fatalf("取出的状态不对: %+v (%v)", s, err)
	}
	if _, err := m.Take(ctx, h, KindSignIn); !errors.Is(err, ErrExpired) {
		t.Fatalf("同一个句柄被走了两遍 (%v)", err)
	}
}

func TestMachine_并发拿同一个句柄只有一方拿到(t *testing.T) {
	clock := base
	m := newMachine(t, newFakeStore(), &clock)
	ctx := context.Background()
	h, _ := m.Start(ctx, signIn("a"))
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.Take(ctx, h, KindSignIn); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("并发 16 次拿同一个句柄成功了 %d 次", wins)
	}
}

func TestMachine_往前走换新句柄且有效期不延长(t *testing.T) {
	clock := base
	m := newMachine(t, newFakeStore(), &clock)
	ctx := context.Background()
	h1, _ := m.Start(ctx, signIn("a", "change_password"))
	s, _ := m.Take(ctx, h1, KindSignIn)
	clock = base.Add(9 * time.Minute)
	h2, err := m.Continue(ctx, s)
	if err != nil || h2 == h1 {
		t.Fatalf("往前走应换一个新句柄: %q (%v)", h2, err)
	}
	if _, err := m.Take(ctx, h1, KindSignIn); !errors.Is(err, ErrExpired) {
		t.Fatal("旧句柄还能用")
	}
	clock = base.Add(10 * time.Minute)
	if _, err := m.Take(ctx, h2, KindSignIn); !errors.Is(err, ErrExpired) {
		t.Fatalf("有效期从建立起算、走一步不延长: 第 10 分钟应已过期 (%v)", err)
	}
}

func TestMachine_过期作废(t *testing.T) {
	clock := base
	m := newMachine(t, newFakeStore(), &clock)
	ctx := context.Background()
	h, _ := m.Start(ctx, signIn("a"))
	clock = base.Add(10 * time.Minute)
	if _, err := m.Take(ctx, h, KindSignIn); !errors.Is(err, ErrExpired) {
		t.Fatalf("存储还留着、但已过了有效期的流程必须作废 (%v)", err)
	}
	s := signIn("a")
	s.ExpiresAt = base
	if _, err := m.Continue(ctx, s); !errors.Is(err, ErrExpired) {
		t.Fatal("已过期的状态不能再往前走")
	}
}

func TestMachine_失败次数有上限(t *testing.T) {
	clock := base
	m := newMachine(t, newFakeStore(), &clock)
	ctx := context.Background()
	h, _ := m.Start(ctx, State{Kind: KindStepUp, UserID: "u-a", Want: LevelOne})
	for i := 1; i <= 3; i++ {
		s, err := m.Take(ctx, h, KindStepUp)
		if err != nil {
			t.Fatalf("第 %d 次: 没到上限时同一个句柄应能重试 (%v)", i, err)
		}
		err = m.Fail(ctx, h, s)
		if i < 3 && err != nil {
			t.Fatalf("第 %d 次失败不该作废流程: %v", i, err)
		}
		if i == 3 && !errors.Is(err, ErrTooManyFailures) {
			t.Fatalf("第 3 次失败应到上限, 得到 %v", err)
		}
	}
	if _, err := m.Take(ctx, h, KindStepUp); !errors.Is(err, ErrExpired) {
		t.Fatal("到了失败上限之后流程应已作废")
	}
}

func TestMachine_种类不对或句柄认不出一律过期(t *testing.T) {
	clock := base
	store := newFakeStore()
	m := newMachine(t, store, &clock)
	ctx := context.Background()
	h, _ := m.Start(ctx, signIn("a"))
	if _, err := m.Take(ctx, h, KindStepUp); !errors.Is(err, ErrExpired) {
		t.Fatal("登录流程的句柄不能拿去走近期认证")
	}
	for _, bad := range []string{"", "not-a-handle", h + "x"} {
		if _, err := m.Take(ctx, bad, KindSignIn); !errors.Is(err, ErrExpired) {
			t.Errorf("句柄 %q 应为过期, 得到 %v", bad, err)
		}
	}
	store.m[storeKey("garbled")] = []byte("{not json")
	if _, err := m.Take(ctx, "garbled", KindSignIn); !errors.Is(err, ErrExpired) {
		t.Fatal("认不出的内容应按过期处理")
	}
	store.fail = true
	if _, err := m.Take(ctx, "anything", KindSignIn); !errors.Is(err, ErrStore) {
		t.Fatal("存储失败要与过期分开")
	}
	if _, err := m.Start(ctx, signIn("a")); !errors.Is(err, ErrStore) {
		t.Fatal("写入失败应为 ErrStore")
	}
}

func TestMachine_存储里只有句柄的哈希(t *testing.T) {
	clock := base
	store := newFakeStore()
	m := newMachine(t, store, &clock)
	h, _ := m.Start(context.Background(), signIn("a"))
	if _, ok := store.m[h]; ok {
		t.Fatal("句柄原样当了存储的键: 存储被读到就能拿去用")
	}
	if len(store.m) != 1 {
		t.Fatalf("存储里应只有一条, 得到 %d", len(store.m))
	}
}

func TestDecide与Complete_待办没做完拿不到结果(t *testing.T) {
	s := signIn("a", "change_password", "verify_email")
	if Decide(s) != NextAction {
		t.Fatal("认证够了、还有待办 → NextAction")
	}
	if _, err := Complete(s); !errors.Is(err, ErrNotFinished) {
		t.Fatal("待办没做完拿到了认证结果")
	}
	s, err := Resolve(s, "change_password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(s, "change_password"); !errors.Is(err, ErrNotPending) {
		t.Fatal("同一项待办不能完成两次")
	}
	if _, err := Complete(s); !errors.Is(err, ErrNotFinished) {
		t.Fatal("还剩一项待办")
	}
	s, _ = Resolve(s, "verify_email")
	r, err := Complete(s)
	if err != nil || r.UserID != "u-a" || r.Level != LevelOne || !reflect.DeepEqual(r.AMR, []string{"pwd"}) || !r.At.Equal(base) {
		t.Fatalf("走完的结果不对: %+v (%v)", r, err)
	}
	if Decide(State{Kind: KindSignIn, UserID: "u"}) != NextFactor {
		t.Fatal("没有任何因素时一定还要认证")
	}
	need2 := signIn("a")
	need2.Want = LevelTwo
	if Decide(need2) != NextFactor {
		t.Fatal("要二级、只有口令 → 还要一种因素")
	}
}

func TestLevel与AMR(t *testing.T) {
	otp := Factor{Method: "totp", Class: ClassPossession, Level: LevelOne, AMR: []string{"otp"}}
	passkeyUV := Factor{Method: "passkey", Class: ClassPossession, Level: LevelTwo, AMR: []string{"hwk", "user"}}
	email := Factor{Method: "email_code", Class: ClassNone, Level: LevelOne}
	upstream := Factor{Method: "upstream", Class: ClassFederated, Level: LevelOne, AMR: []string{"pwd"}}
	upstreamMFA := Factor{Method: "upstream", Class: ClassFederated, Level: LevelTwo, AMR: []string{"pwd", "mfa"}}
	cases := []struct {
		name    string
		factors []Factor
		level   int
		amr     []string
	}{
		{"只有口令", []Factor{pwd}, LevelOne, []string{"pwd"}},
		{"口令 + TOTP", []Factor{pwd, otp}, LevelTwo, []string{"pwd", "otp", "mfa"}},
		{"口令两次 (同一类别)", []Factor{pwd, pwd}, LevelOne, []string{"pwd"}},
		{"带用户验证的 passkey 单独到二级", []Factor{passkeyUV}, LevelTwo, []string{"hwk", "user", "mfa"}},
		{"邮箱验证码只到一级且没有 amr", []Factor{email}, LevelOne, nil},
		{"口令 + 邮箱验证码 (后者不算因素)", []Factor{pwd, email}, LevelOne, []string{"pwd"}},
		{"上游没说多因素: 一级", []Factor{upstream}, LevelOne, []string{"pwd"}},
		{"上游声明了多因素: 二级, 不重复追加 mfa", []Factor{upstreamMFA}, LevelTwo, []string{"pwd", "mfa"}},
		{"上游 + 口令 (上游不与本地因素凑类别)", []Factor{upstream, pwd}, LevelOne, []string{"pwd"}},
		{"没有因素", nil, LevelNone, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Level(c.factors); got != c.level {
				t.Errorf("等级 %d, 期望 %d", got, c.level)
			}
			if got := AMR(c.factors); !reflect.DeepEqual(got, c.amr) {
				t.Errorf("amr %v, 期望 %v", got, c.amr)
			}
		})
	}
}

func TestOffer(t *testing.T) {
	available := []Option{
		{Method: "password", Class: ClassKnowledge, Level: LevelOne},
		{Method: "email_code", Class: ClassNone, Level: LevelOne},
		{Method: "totp", Class: ClassPossession, Level: LevelOne},
		{Method: "passkey", Class: ClassPossession, Level: LevelTwo},
	}
	if got := Offer(available, nil, LevelOne); !reflect.DeepEqual(got, []string{"password", "email_code", "totp", "passkey"}) {
		t.Errorf("再认证 (一级): 全部可用的方式, 得到 %v", got)
	}
	if got := Offer(available, []Factor{pwd}, LevelTwo); !reflect.DeepEqual(got, []string{"totp", "passkey"}) {
		t.Errorf("口令之后要二级: 只给别的类别与单独到二级的, 得到 %v", got)
	}
}

func TestMachine_原样放回同一个句柄不计失败(t *testing.T) {
	clock := base
	m := newMachine(t, newFakeStore(), &clock)
	ctx := context.Background()
	h, _ := m.Start(ctx, signIn("a", "verify_email"))
	for range 5 { // 比失败上限 (3) 多: 放回不计失败
		s, err := m.Take(ctx, h, KindSignIn)
		if err != nil {
			t.Fatalf("放回之后同一个句柄应能再取 (%v)", err)
		}
		if err := m.Restore(ctx, h, s); err != nil {
			t.Fatal(err)
		}
	}
	s, _ := m.Take(ctx, h, KindSignIn)
	if s.Failures != 0 {
		t.Fatalf("放回不该计失败, 得到 %d", s.Failures)
	}
	clock = s.ExpiresAt
	if err := m.Restore(ctx, h, s); !errors.Is(err, ErrExpired) {
		t.Fatalf("已过期的不放回, 得到 %v", err)
	}
}
