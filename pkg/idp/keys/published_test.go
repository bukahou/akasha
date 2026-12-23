package keys

import (
	"context"
	"crypto/rsa"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// fixedRegistry 在用的登记固定不变的登记簿 (RegisterKey 不改它: 已有的登记, 停用的保持停用)。
type fixedRegistry struct{ active []KeyRecord }

func (r fixedRegistry) ListActiveKeys(context.Context) ([]KeyRecord, error) {
	return slices.Clone(r.active), nil
}
func (fixedRegistry) RegisterKey(context.Context, KeyRecord) error { return nil }

func recordOf(k PublicKey) KeyRecord { return KeyRecord{Kid: k.Kid, PublicPEM: k.PEM()} }

// 当前私钥的公钥在登记簿里已停用 (或一把在用的都没有): 以登记簿为准时不启动, 报错说得清是哪一把。
func TestOpenPublicKeys_当前公钥不在公布的里面就不启动(t *testing.T) {
	private := testKey()
	cur, other := mustPublicKey(t, &private.PublicKey), mustPublicKey(t, &secondKey().PublicKey)
	retired := map[string]fixedRegistry{
		"换回了已停用的旧私钥": {active: []KeyRecord{recordOf(other)}},
		"一把在用的都没有":   {},
	}
	for name, registry := range retired {
		for _, source := range []KeySetSource{SourceDatabase, SourceCompare} {
			t.Run(name+"/"+source.String(), func(t *testing.T) {
				_, err := OpenPublicKeys(t.Context(), private, Settings{Source: source, Registry: registry, Logger: (&logRecorder{}).logger()})
				if !errors.Is(err, ErrSigningKeyNotPublished) {
					t.Fatalf("启动: %v, 期望 ErrSigningKeyNotPublished", err)
				}
				if !strings.Contains(err.Error(), cur.Kid) || strings.Contains(err.Error(), "BEGIN") {
					t.Errorf("报错要写明 kid、不带密钥内容: %v", err)
				}
			})
		}
		t.Run(name+"/只认挂载的不受影响", func(t *testing.T) {
			set, err := OpenPublicKeys(t.Context(), private, Settings{Source: SourceMounted, Registry: registry, Logger: (&logRecorder{}).logger()})
			if err != nil || !set.Publishes(cur.Kid) {
				t.Errorf("只认挂载的: %v", err)
			}
		})
	}
	// 对照: 在用的里面有它
	set, err := OpenPublicKeys(t.Context(), private, Settings{Registry: fixedRegistry{active: []KeyRecord{recordOf(other), recordOf(cur)}}})
	if err != nil || len(set.PublishedKids()) != 2 {
		t.Fatalf("对照: %v", err)
	}
}

// 运行中当前这把被停用 (或登记簿空了): 留着上一份并告警 (同样的内容不刷屏), 恢复之后自动换上新的。
func TestActiveKeySet_刷新得到的缺了当前这把时留着上一份(t *testing.T) {
	cur, added := mustPublicKey(t, &testKey().PublicKey), mustPublicKey(t, &secondKey().PublicKey)
	for name, bad := range map[string][]PublicKey{"缺了当前这把": {added}, "一把都没有": nil} {
		t.Run(name, func(t *testing.T) {
			source := &scriptedSource{results: []scriptedLoad{{keys: []PublicKey{cur}}}}
			clock, logs := newFakeClock(), &logRecorder{}
			s := newClockedKeySet(t, source, clock)
			s.logger = logs.logger()
			if err := s.RequirePublished(added.Kid); !errors.Is(err, ErrSigningKeyNotPublished) {
				t.Fatalf("要求一把不在里面的: %v", err)
			}
			if err := s.RequirePublished(cur.Kid); err != nil {
				t.Fatal(err)
			}
			before := s.PublishedKeySet()

			source.then(scriptedLoad{keys: bad})
			for range 3 {
				if err := s.reloadNow(t.Context()); err == nil {
					t.Fatal("缺了当前这把的一份被当成刷新成功")
				} else {
					s.logRefreshFailure(t.Context(), "periodic", err)
				}
			}
			if s.PublishedKeySet() != before || !s.Publishes(cur.Kid) {
				t.Fatalf("/jwks 换成了 %v", s.PublishedKids())
			}
			if n := len(logs.withEvent(eventKeySetRejected)); n != 1 {
				t.Errorf("告警 %d 条, 期望 1 条", n)
			}

			source.then(scriptedLoad{keys: []PublicKey{cur, added}})
			if err := s.reloadNow(t.Context()); err != nil || !s.Publishes(added.Kid) {
				t.Errorf("恢复之后没换上新的: %v %v", err, s.PublishedKids())
			}
		})
	}
	t.Run("没定当前这把的也不换成空的", func(t *testing.T) {
		source := &scriptedSource{results: []scriptedLoad{{keys: []PublicKey{cur}}, {}}}
		s := newClockedKeySet(t, source, newFakeClock())
		if err := s.reloadNow(t.Context()); err == nil || !s.Publishes(cur.Kid) {
			t.Errorf("换成了空的: %v", err)
		}
	})
}

// 请求方断开: 载入照样做完, 不算失败 —— 下一个请求立刻认得新公钥。
func TestActiveKeySet_请求方断开不算载入失败(t *testing.T) {
	cur, added := mustPublicKey(t, &testKey().PublicKey), mustPublicKey(t, &secondKey().PublicKey)
	source := &scriptedSource{results: []scriptedLoad{{keys: []PublicKey{cur}}, {keys: []PublicKey{cur, added}}}}
	clock, logs := newFakeClock(), &logRecorder{}
	s := newClockedKeySet(t, source, clock)
	s.logger = logs.logger()
	block := make(chan struct{})
	source.block = block
	clock.advance(unknownKidMinAge)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.publicKeyByKid(ctx, added.Kid); !errors.Is(err, context.Canceled) || errors.Is(err, ErrUnknownKid) {
		t.Fatalf("断开的请求: %v", err)
	}
	// 还在做的时候又来一个: 等同一次, 不另开
	got := make(chan error, 1)
	go func() {
		pub, err := s.publicKeyByKid(t.Context(), added.Kid)
		if err == nil && pub == nil {
			err = errors.New("没有公钥")
		}
		got <- err
	}()
	close(block)
	if err := <-got; err != nil {
		t.Fatalf("断开之后的下一个请求: %v", err)
	}
	if n := source.loadCount(); n != 2 {
		t.Errorf("载入了 %d 次, 期望 2", n)
	}
	if n := len(logs.withEvent(eventKeySetRefreshFailed)); n != 0 {
		t.Errorf("断开被记成刷新失败 (%d 条)", n)
	}
}

// 同时来的陌生 kid 等同一次载入, 不各开一次。
func TestActiveKeySet_同时来的陌生kid只载入一次(t *testing.T) {
	cur := mustPublicKey(t, &testKey().PublicKey)
	source := &scriptedSource{results: []scriptedLoad{{keys: []PublicKey{cur}}}}
	clock := newFakeClock()
	s := newClockedKeySet(t, source, clock)
	block := make(chan struct{})
	source.block = block
	clock.advance(unknownKidMinAge)
	got := make(chan error, 5)
	for range cap(got) {
		go func() {
			_, err := s.publicKeyByKid(t.Context(), "not-yet-known")
			got <- err
		}()
	}
	waitFor(t, "载入开始", func() bool { return source.loadCount() == 2 })
	time.Sleep(50 * time.Millisecond) // 让其余几个也走到等的地方
	close(block)
	for range cap(got) {
		if err := <-got; !errors.Is(err, ErrUnknownKid) {
			t.Errorf("得到 %v, 期望 ErrUnknownKid", err)
		}
	}
	if n := source.loadCount(); n != 2 {
		t.Errorf("载入了 %d 次, 期望 2 (打开时一次、这一次)", n)
	}
}

// 公钥集取不到最新的: 说「暂时验不了」, 退避期里也一样; 公钥集是新的才说「没见过」。
func TestVerifyToken_公钥集取不到与令牌不对分得开(t *testing.T) {
	m := newTestKeys(t)
	cur := mustPublicKey(t, &testKey().PublicKey)
	source := &scriptedSource{results: []scriptedLoad{{keys: []PublicKey{cur}}, {err: errors.New("连不上")}, {keys: []PublicKey{cur}}}}
	clock := newFakeClock()
	m.keySet = newClockedKeySet(t, source, clock)
	m.keySet.logger = (&logRecorder{}).logger()
	token := signWith(t, secondKey(), "not-yet-known", validClaims())
	verify := func() error {
		_, err := m.VerifyToken(t.Context(), token)
		return err
	}
	if err := verify(); !errors.Is(err, ErrUnknownKid) || errors.Is(err, ErrVerificationUnavailable) {
		t.Fatalf("刚载入过: %v", err)
	}
	clock.advance(unknownKidMinAge)
	if err := verify(); !errors.Is(err, ErrVerificationUnavailable) || errors.Is(err, ErrUnknownKid) {
		t.Fatalf("载入失败: %v", err)
	}
	if err := verify(); !errors.Is(err, ErrVerificationUnavailable) {
		t.Fatalf("退避期里: %v", err)
	}
	clock.advance(reloadFailureBackoff)
	if err := verify(); !errors.Is(err, ErrUnknownKid) || errors.Is(err, ErrVerificationUnavailable) {
		t.Fatalf("恢复之后: %v", err)
	}
}

type panickingSource struct{ scriptedSource }

func (p *panickingSource) LoadActivePublicKeys(ctx context.Context) ([]PublicKey, error) {
	if p.loadCount() > 0 {
		panic("宿主的实现坏了")
	}
	return p.scriptedSource.LoadActivePublicKeys(ctx)
}

func TestActiveKeySet_来源panic时只算载入失败(t *testing.T) {
	clock := newFakeClock()
	s := newActiveKeySet(&panickingSource{}, (&logRecorder{}).logger())
	s.now = clock.now
	if err := s.reloadNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	clock.advance(unknownKidMinAge)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := s.publicKeyByKid(ctx, "x"); !errors.Is(err, ErrVerificationUnavailable) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("来源 panic: %v", err)
	}
}

// 登记簿里太短的公钥跳过, 不公布 (与附加公钥文件同一条)。
func TestReadActivePublicKeys_太短的公钥跳过(t *testing.T) {
	short := &rsa.PublicKey{N: new(big.Int).SetBit(big.NewInt(1), 1023, 1), E: 65537}
	edge := &rsa.PublicKey{N: new(big.Int).SetBit(big.NewInt(1), minPublicKeyBits-1, 1), E: 65537}
	weak, ok := mustPublicKey(t, short), mustPublicKey(t, edge)
	valid, invalid, err := ReadActivePublicKeys(t.Context(), fixedRegistry{active: []KeyRecord{recordOf(weak), recordOf(ok)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(valid) != 1 || valid[0].Kid != ok.Kid || len(invalid) != 1 || invalid[0].Kid != weak.Kid {
		t.Errorf("在用的 %v, 跳过的 %v", kidsOf(valid), invalid)
	}
}

func TestKeys_空密钥返回错误(t *testing.T) {
	for name, build := range map[string]func() error{
		"NewSigner":      func() error { _, err := NewSigner(nil); return err },
		"NewVerifier":    func() error { _, err := NewVerifier(nil, nil); return err },
		"NewPublicKey":   func() error { _, err := NewPublicKey(nil); return err },
		"OpenPublicKeys": func() error { _, err := OpenPublicKeys(t.Context(), nil, Settings{}); return err },
		"零值的私钥":          func() error { _, err := NewSigner(&rsa.PrivateKey{}); return err },
	} {
		if err := build(); err == nil {
			t.Errorf("%s 没有报错", name)
		}
	}
}
