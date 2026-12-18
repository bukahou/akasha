package keys

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// 在用公钥集的缓存: /jwks 与验签都从这里取。不依赖数据库, 来源换成脚本化的实现。

// newClockedKeySet 用手动时钟载入第一份公钥集。
func newClockedKeySet(t *testing.T, source PublicKeySource, clock *fakeClock) *ActiveKeySet {
	t.Helper()
	s := newActiveKeySet(source, nil)
	s.now = clock.now
	if err := s.reloadNow(t.Context()); err != nil {
		t.Fatalf("载入第一份失败: %v", err)
	}
	return s
}

func TestParseKeySetSource(t *testing.T) {
	for name, want := range map[string]KeySetSource{"database": SourceDatabase, "compare": SourceCompare, "mounted": SourceMounted} {
		got, err := ParseKeySetSource(name)
		if err != nil || got != want {
			t.Errorf("%q → %v (%v), 期望 %v", name, got, err, want)
		}
		if got.String() != name {
			t.Errorf("%v.String() = %q, 期望 %q", got, got.String(), name)
		}
	}
	for _, bad := range []string{"", "Database", "db", "mounted ", "file"} {
		if _, err := ParseKeySetSource(bad); err == nil {
			t.Errorf("%q 被接受 —— 写错的取值必须拒绝启动, 不能悄悄退回默认", bad)
		}
	}
	// 零值就是数据库为准 (Settings 不填 Source 时与默认配置一致)
	if (Settings{}).Source != SourceDatabase {
		t.Error("Settings 的零值不是数据库为准")
	}
}

// TestActiveKeySet_未知kid有节制地重新载入 没见过的 kid 可能是别的实例刚登记的新公钥,
// 要能认出来; 但随便伪造的 kid 不能让每个请求都打到来源 (数据库)。
func TestActiveKeySet_未知kid有节制地重新载入(t *testing.T) {
	cur := mustPublicKey(t, &testKey().PublicKey)
	added := mustPublicKey(t, &secondKey().PublicKey)
	source := &scriptedSource{results: []scriptedLoad{{keys: []PublicKey{cur}}, {keys: []PublicKey{cur, added}}}}
	clock := newFakeClock()
	s := newClockedKeySet(t, source, clock)

	// 刚载入过: 没见过的 kid 直接判未知, 不重新载入
	if _, err := s.publicKeyByKid(t.Context(), added.Kid); !errors.Is(err, ErrUnknownKid) {
		t.Fatalf("刚载入过就认出了新 kid 或报了别的错: %v", err)
	}
	if n := source.loadCount(); n != 1 {
		t.Fatalf("刚载入过却又载入了 (共 %d 次)", n)
	}

	// 公钥集够旧了: 重新载入一次, 认出新公钥
	clock.advance(unknownKidMinAge)
	if pub, err := s.publicKeyByKid(t.Context(), added.Kid); err != nil || pub == nil {
		t.Fatalf("公钥集够旧时没认出别的实例登记的新公钥: %v", err)
	}
	if n := source.loadCount(); n != 2 {
		t.Fatalf("载入了 %d 次, 期望 2", n)
	}
	if kids := s.PublishedKids(); len(kids) != 2 {
		t.Errorf("按 kid 重新载入后 /jwks 没跟着更新: %v", kids)
	}

	// 伪造的 kid 成批涌来: 同一个间隔内最多载入一次
	clock.advance(unknownKidMinAge)
	for i := range 200 {
		if _, err := s.publicKeyByKid(t.Context(), fmt.Sprintf("forged-%d", i)); err == nil {
			t.Fatal("伪造的 kid 被认出来了")
		}
	}
	if n := source.loadCount(); n != 3 {
		t.Errorf("200 个伪造的 kid 让来源载入了 %d 次 (此前 2 次), 期望只多 1 次", n)
	}
	// 已知的 kid 不论多少次都不碰来源
	for range 50 {
		if _, err := s.publicKeyByKid(t.Context(), cur.Kid); err != nil {
			t.Fatalf("已知 kid 被拒: %v", err)
		}
	}
	if n := source.loadCount(); n != 3 {
		t.Errorf("查已知 kid 也去载入了 (共 %d 次)", n)
	}
}

// TestActiveKeySet_载入失败不算刚载入过 失败的那次不能让新公钥在整个间隔里都认不出;
// 但失败之后也不能每个请求都去重试。
func TestActiveKeySet_载入失败不算刚载入过(t *testing.T) {
	cur := mustPublicKey(t, &testKey().PublicKey)
	added := mustPublicKey(t, &secondKey().PublicKey)
	source := &scriptedSource{results: []scriptedLoad{
		{keys: []PublicKey{cur}},
		{err: errors.New("数据库抖了一下")},
		{keys: []PublicKey{cur, added}},
	}}
	clock := newFakeClock()
	s := newClockedKeySet(t, source, clock)
	before := s.PublishedKeySet()

	clock.advance(unknownKidMinAge)
	if _, err := s.publicKeyByKid(t.Context(), added.Kid); err == nil || errors.Is(err, ErrUnknownKid) {
		t.Fatalf("载入失败时应报刷新失败, 得到: %v", err)
	}
	if s.PublishedKeySet() != before {
		t.Error("载入失败后 /jwks 的快照被换掉了 —— 失败时应当继续用上一份")
	}

	// 退避期内: 不重试
	clock.advance(reloadFailureBackoff / 2)
	if _, err := s.publicKeyByKid(t.Context(), added.Kid); err == nil {
		t.Fatal("退避期内却认出了新 kid")
	}
	if n := source.loadCount(); n != 2 {
		t.Fatalf("退避期内又载入了 (共 %d 次)", n)
	}

	// 退避期过后重试 —— 这时离上一次【成功】载入远不到 unknownKidMinAge 之外的又一个间隔;
	// 若失败也被记成"刚载入过", 这里就要再等一整个间隔
	clock.advance(reloadFailureBackoff)
	if pub, err := s.publicKeyByKid(t.Context(), added.Kid); err != nil || pub == nil {
		t.Fatalf("失败后退避期已过, 仍没重试: %v", err)
	}
	if n := source.loadCount(); n != 3 {
		t.Errorf("载入了 %d 次, 期望 3", n)
	}
}

// TestActiveKeySet_载入受ctx与时限约束 调用方取消了就别再等; 调用方不设时限也有上限。
func TestActiveKeySet_载入受ctx与时限约束(t *testing.T) {
	added := mustPublicKey(t, &secondKey().PublicKey)

	t.Run("调用方的 ctx", func(t *testing.T) {
		source := &scriptedSource{}
		clock := newFakeClock()
		s := newClockedKeySet(t, source, clock)
		s.loadTimeout = time.Hour // 时限远大于测试的等待: 能及时返回只可能是因为 ctx
		block := make(chan struct{})
		t.Cleanup(func() { close(block) })
		source.block = block
		clock.advance(unknownKidMinAge)

		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		assertReturnsWithin(t, 5*time.Second, func() error {
			_, err := s.publicKeyByKid(ctx, added.Kid)
			return err
		}, context.DeadlineExceeded)
	})

	t.Run("时限", func(t *testing.T) {
		source := &scriptedSource{}
		clock := newFakeClock()
		s := newClockedKeySet(t, source, clock)
		s.loadTimeout = 50 * time.Millisecond
		block := make(chan struct{})
		t.Cleanup(func() { close(block) })
		source.block = block
		clock.advance(unknownKidMinAge)

		assertReturnsWithin(t, 5*time.Second, func() error {
			_, err := s.publicKeyByKid(context.Background(), added.Kid)
			return err
		}, context.DeadlineExceeded)
	})
}

// assertReturnsWithin fn 要在 limit 内返回, 且错误链里有 want。
func assertReturnsWithin(t *testing.T, limit time.Duration, fn func() error, want error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if !errors.Is(err, want) {
			t.Errorf("返回的错误 = %v, 期望含 %v", err, want)
		}
	case <-time.After(limit):
		t.Fatalf("%v 内没有返回 —— 载入没有受 ctx 或时限约束", limit)
	}
}

func TestOpenActiveKeySet_第一份载入失败就不启动(t *testing.T) {
	source := &scriptedSource{results: []scriptedLoad{{err: errors.New("连不上")}}}
	if _, err := OpenActiveKeySet(t.Context(), source, nil); err == nil {
		t.Fatal("第一份公钥集载入失败却返回了可用的公钥集")
	}
	// 对照: 来源正常时能打开
	ok := &scriptedSource{results: []scriptedLoad{{keys: []PublicKey{mustPublicKey(t, &testKey().PublicKey)}}}}
	if _, err := OpenActiveKeySet(t.Context(), ok, nil); err != nil {
		t.Fatalf("对照: 来源正常却打不开: %v", err)
	}
}

// TestActiveKeySet_后台定期刷新 后台刷新跟上来源的变化; 失败时继续用上一份并留痕; ctx 取消后退出。
func TestActiveKeySet_后台定期刷新(t *testing.T) {
	cur := mustPublicKey(t, &testKey().PublicKey)
	added := mustPublicKey(t, &secondKey().PublicKey)
	source := &scriptedSource{results: []scriptedLoad{{keys: []PublicKey{cur}}}}
	logs := &logRecorder{}
	s, err := OpenActiveKeySet(t.Context(), source, logs.logger())
	if err != nil {
		t.Fatal(err)
	}
	s.refreshInterval = 10 * time.Millisecond
	source.then(scriptedLoad{keys: []PublicKey{cur, added}})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		s.RunRefresh(ctx)
		close(done)
	}()
	waitFor(t, "后台刷新带来新公钥", func() bool { return len(s.PublishedKids()) == 2 })
	snap := s.PublishedKeySet()

	// 来源开始出错: 快照不变, 留痕
	source.then(scriptedLoad{err: errors.New("连不上")})
	waitFor(t, "刷新失败被记下", func() bool { return len(logs.withEvent(eventKeySetRefreshFailed)) > 0 })
	if s.PublishedKeySet() != snap {
		t.Error("刷新失败后快照被换掉了")
	}
	rec := logs.withEvent(eventKeySetRefreshFailed)[0]
	if rec.attrs["trigger"] != "periodic" || rec.attrs["err"] == nil {
		t.Errorf("失败日志缺字段: %+v", rec.attrs)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ctx 取消后后台刷新没有退出")
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("5 秒内没等到: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestVerifyToken_ctx传到公钥集 验签遇到没见过的 kid 时, 那次重新载入受调用方的 ctx 约束
// (两条验签路径都是)。
func TestVerifyToken_ctx传到公钥集(t *testing.T) {
	m := newTestKeys(t)
	source := &scriptedSource{}
	clock := newFakeClock()
	m.keySet = newClockedKeySet(t, source, clock)
	m.keySet.loadTimeout = time.Hour
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	source.block = block
	token := signWith(t, secondKey(), "not-yet-known", validClaims())

	verifiers := map[string]func(context.Context) error{
		"VerifyToken": func(ctx context.Context) error {
			_, err := m.VerifyToken(ctx, token)
			return err
		},
		"VerifyTokenIgnoringExpiry": func(ctx context.Context) error {
			_, err := m.VerifyTokenIgnoringExpiry(ctx, token)
			return err
		},
	}
	for name, verify := range verifiers {
		t.Run(name, func(t *testing.T) {
			clock.advance(unknownKidMinAge) // 每次都够旧, 都会去重新载入
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			assertReturnsWithin(t, 5*time.Second, func() error { return verify(ctx) }, context.DeadlineExceeded)
		})
	}
}

// TestActiveKeySet_Publishes 在用公钥集里有的 kid 才算公布了。
func TestActiveKeySet_Publishes(t *testing.T) {
	set := newActiveKeySet(nil, nil)
	pub := mustPublicKey(t, &testKey().PublicKey)
	snap, err := newKeySnapshot([]PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	set.snapshot = snap
	if !set.Publishes(pub.Kid) {
		t.Errorf("公钥集里的 kid 应算公布了")
	}
	if set.Publishes("not-" + pub.Kid) {
		t.Errorf("不在公钥集里的 kid 不算")
	}
}
