package keys

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestDiffKeySets(t *testing.T) {
	a := mustPublicKey(t, &testKey().PublicKey)
	b := mustPublicKey(t, &secondKey().PublicKey)
	c := mustPublicKey(t, &newRSAKey(t).PublicKey)

	cases := []struct {
		name                string
		mounted, database   []PublicKey
		onlyDB, onlyMounted []string
		consistent, order   bool
	}{
		{"完全相同", []PublicKey{a, b}, []PublicKey{a, b}, nil, nil, true, true},
		{"同一组, 顺序不同", []PublicKey{b, a}, []PublicKey{a, b}, nil, nil, true, false},
		{"数据库多一把", []PublicKey{b}, []PublicKey{a, b}, []string{a.Kid}, nil, false, false},
		{"挂载的多一把", []PublicKey{a, b, c}, []PublicKey{a, b}, nil, []string{c.Kid}, false, false},
		{"各多一把", []PublicKey{a, c}, []PublicKey{a, b}, []string{b.Kid}, []string{c.Kid}, false, false},
		{"数据库为空", []PublicKey{a}, nil, nil, []string{a.Kid}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := DiffKeySets(tc.mounted, tc.database)
			if !slices.Equal(d.OnlyInDatabase, tc.onlyDB) || !slices.Equal(d.OnlyInMounted, tc.onlyMounted) {
				t.Errorf("只在数据库 %v / 只在挂载 %v, 期望 %v / %v", d.OnlyInDatabase, d.OnlyInMounted, tc.onlyDB, tc.onlyMounted)
			}
			if d.Consistent() != tc.consistent || d.SameOrder != tc.order {
				t.Errorf("一致 %v 顺序相同 %v, 期望 %v %v", d.Consistent(), d.SameOrder, tc.consistent, tc.order)
			}
		})
	}
}

// TestNewPublicKeySource_按模式分派 三种模式拿到的公钥集: 数据库为准与比对模式一样 (数据库的),
// 挂载模式只有挂载的。数据库换成脚本化的来源。
func TestNewPublicKeySource_按模式分派(t *testing.T) {
	cur := mustPublicKey(t, &testKey().PublicKey)
	foreign := mustPublicKey(t, &secondKey().PublicKey)
	database := &scriptedSource{results: []scriptedLoad{{keys: []PublicKey{foreign, cur}}}}
	mounted := []PublicKey{cur}

	compare := NewPublicKeySource(SourceCompare, nil, mounted, nil).(*comparingKeySource)
	compare.database = database
	got, err := compare.LoadActivePublicKeys(t.Context())
	if err != nil || !slices.Equal(kidsOf(got), []string{foreign.Kid, cur.Kid}) {
		t.Errorf("比对模式应原样用数据库的: %v (%v)", kidsOf(got), err)
	}

	got, err = NewPublicKeySource(SourceMounted, nil, mounted, nil).LoadActivePublicKeys(t.Context())
	if err != nil || !slices.Equal(kidsOf(got), []string{cur.Kid}) {
		t.Errorf("挂载模式应只有挂载的: %v (%v)", kidsOf(got), err)
	}

	if _, ok := NewPublicKeySource(SourceDatabase, nil, mounted, nil).(*databaseKeySource); !ok {
		t.Error("数据库为准时拿到的不是数据库来源")
	}
	// 没有库时数据库来源报错, 而不是当成空集
	if _, err := NewPublicKeySource(SourceDatabase, nil, nil, nil).LoadActivePublicKeys(t.Context()); !errors.Is(err, errNoKeyStore) {
		t.Errorf("没有库时: %v", err)
	}

	// 比对模式: 数据库出错就是出错 (由缓存继续用上一份), 不拿挂载的顶替
	compare.database = &scriptedSource{results: []scriptedLoad{{err: errors.New("连不上")}}}
	if _, err := compare.LoadActivePublicKeys(t.Context()); err == nil {
		t.Error("比对模式下数据库出错却没报错")
	}
}

// TestComparingKeySource_告警 不一致: 记 Warn, 写明多了哪些、少了哪些; 同样的内容不反复记,
// 但隔一段时间再提醒; 一致: 第一次与恢复时记 Info。
func TestComparingKeySource_告警(t *testing.T) {
	cur := mustPublicKey(t, &testKey().PublicKey)
	old := mustPublicKey(t, &secondKey().PublicKey)
	extra := mustPublicKey(t, &newRSAKey(t).PublicKey)
	database := &scriptedSource{}
	logs := &logRecorder{}
	clock := newFakeClock()
	c := NewPublicKeySource(SourceCompare, nil, []PublicKey{old, cur}, logs.logger()).(*comparingKeySource)
	c.database = database
	c.now = clock.now
	load := func(keys ...PublicKey) {
		t.Helper()
		database.then(scriptedLoad{keys: keys})
		if _, err := c.LoadActivePublicKeys(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	count := func(event string) int { return len(logs.withEvent(event)) }

	load(old, cur)
	if count(eventKeySetMatch) != 1 || count(eventKeySetMismatch) != 0 {
		t.Fatalf("第一次比对一致: match %d mismatch %d", count(eventKeySetMatch), count(eventKeySetMismatch))
	}
	if same := logs.withEvent(eventKeySetMatch)[0].attrs["same_order"]; same != true {
		t.Errorf("same_order = %v", same)
	}
	load(old, cur)
	if count(eventKeySetMatch) != 1 {
		t.Error("一致的结论每次刷新都记了一遍")
	}

	load(old, cur, extra) // 数据库里多了一把
	if count(eventKeySetMismatch) != 1 {
		t.Fatalf("不一致没记告警")
	}
	rec := logs.withEvent(eventKeySetMismatch)[0]
	if got := rec.attrs["only_in_database"]; !slices.Equal(got.([]string), []string{extra.Kid}) {
		t.Errorf("only_in_database = %v", got)
	}
	if got := rec.attrs["only_in_mounted"]; len(got.([]string)) != 0 {
		t.Errorf("only_in_mounted = %v", got)
	}

	load(old, cur, extra)
	if count(eventKeySetMismatch) != 1 {
		t.Error("同样的不一致每次刷新都记了一遍")
	}
	clock.advance(repeatedLogReminder)
	load(old, cur, extra)
	if count(eventKeySetMismatch) != 2 {
		t.Error("同样的不一致过了提醒间隔也没再记")
	}
	load(cur) // 内容变了: 数据库里少了 old
	if count(eventKeySetMismatch) != 3 {
		t.Fatal("不一致的内容变了却没记")
	}
	if got := logs.withEvent(eventKeySetMismatch)[2].attrs["only_in_mounted"]; !slices.Equal(got.([]string), []string{old.Kid}) {
		t.Errorf("only_in_mounted = %v", got)
	}

	load(old, cur) // 恢复一致
	if count(eventKeySetMatch) != 2 {
		t.Error("从不一致恢复时没记一致")
	}
	for _, r := range logs.records {
		for k, v := range r.attrs {
			if s, ok := v.(string); ok && len(s) > 100 {
				t.Errorf("日志字段 %s 疑似带了公钥内容", k)
			}
		}
	}
}

// TestDatabaseKeySource_坏行留痕去重 坏行每次载入都会被跳过; 日志只在内容变化时记,
// 不变时按提醒间隔重复; 不带公钥内容。
func TestDatabaseKeySource_坏行留痕去重(t *testing.T) {
	logs := &logRecorder{}
	clock := newFakeClock()
	d := newDatabaseKeySource(nil, logs.logger())
	d.now = clock.now
	bad := []InvalidKeyRow{{Kid: "bad-1", Reason: errKidMismatch}, {Kid: "bad-2", Reason: errors.New("公钥 PEM 解码失败")}}

	d.reportInvalid(t.Context(), bad)
	if n := len(logs.withEvent(eventKeySetInvalidRow)); n != 2 {
		t.Fatalf("两行坏数据记了 %d 条", n)
	}
	rec := logs.withEvent(eventKeySetInvalidRow)[0]
	if rec.attrs["kid"] != "bad-1" || rec.attrs["reason"] != errKidMismatch.Error() {
		t.Errorf("字段 = %+v", rec.attrs)
	}
	// 登记簿没有报自己的名字时, 日志用通称
	if rec.msg != "公钥登记簿 (KeyRegistry) 里有在用的行用不了, 已跳过" {
		t.Errorf("msg = %q", rec.msg)
	}
	d.reportInvalid(t.Context(), bad)
	if n := len(logs.withEvent(eventKeySetInvalidRow)); n != 2 {
		t.Error("同样的坏行每次载入都记了一遍")
	}
	clock.advance(time.Hour)
	d.reportInvalid(t.Context(), bad)
	if n := len(logs.withEvent(eventKeySetInvalidRow)); n != 4 {
		t.Error("过了提醒间隔没再记")
	}
	d.reportInvalid(t.Context(), nil)
	d.reportInvalid(t.Context(), bad[:1])
	if n := len(logs.withEvent(eventKeySetInvalidRow)); n != 5 {
		t.Error("坏行消失又出现时没立刻记")
	}
}
