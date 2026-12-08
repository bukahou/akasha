package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	gormmysql "gorm.io/driver/mysql"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/bukahou/akasha/internal/storage/storagetest"
)

// signing_keys 的读写对着真实数据库验。开库规则见 storagetest (没配库就失败, -short 才跳过)。

func insertKeyRow(t *testing.T, db *gorm.DB, kid, publicPEM string) {
	t.Helper()
	if err := db.Exec("INSERT INTO signing_keys (kid, public_pem) VALUES (?, ?)", kid, publicPEM).Error; err != nil {
		t.Fatalf("插入 %s 失败: %v", kid, err)
	}
}

func signedWith(t *testing.T, priv any, kid string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, validClaims())
	tok.Header["kid"] = kid
	s, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("签名失败: %v", err)
	}
	return s
}

// TestReadActivePublicKeys_坏行跳过 坏行的处理只有一处: 跳过并留痕。/jwks 与验签
// 用的是同一份结果, 一行坏数据不能让所有下游都拿不到公钥 (临时库: 要断言整张表的结果)。
func TestReadActivePublicKeys_坏行跳过(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	ctx := t.Context()
	a, b, retired, cur := newRSAKey(t), newRSAKey(t), newRSAKey(t), newRSAKey(t)

	if err := RegisterPublicKey(ctx, db, mustPublicKey(t, &a.PublicKey)); err != nil {
		t.Fatal(err)
	}
	insertKeyRow(t, db, "badpem0000000001", "这不是 PEM")
	insertKeyRow(t, db, "0000000000000000", mustPublicKey(t, &b.PublicKey).PEM()) // kid 与公钥对不上
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	insertKeyRow(t, db, "ec00000000000001", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER})))
	retiredKey := mustPublicKey(t, &retired.PublicKey)
	if err := RegisterPublicKey(ctx, db, retiredKey); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE signing_keys SET retired_at = NOW() WHERE kid = ?", retiredKey.Kid).Error; err != nil {
		t.Fatal(err)
	}

	logs := &logRecorder{}
	path := writePrivateKeyFile(t, cur)
	signer, verifier, keySet, err := Open(ctx, Settings{PrivateKeyPath: path, DB: db, Logger: logs.logger()})
	m := &testKeys{Signer: signer, Verifier: verifier}
	if err != nil {
		t.Fatalf("有坏行时打不开 —— 一行坏数据拖垮了整个公钥集: %v", err)
	}
	wantKids := []string{mustPublicKey(t, &a.PublicKey).Kid, m.Kid()}
	if got := keySet.PublishedKids(); !slices.Equal(got, wantKids) {
		t.Errorf("在用公钥集 = %v, 期望 %v (按登记先后, 坏行与停用的不在内)", got, wantKids)
	}
	if got := len(keySet.PublishedKeySet().Keys); got != 2 {
		t.Errorf("/jwks 有 %d 把公钥, 期望 2", got)
	}

	// 留痕: 三行坏数据, 带 kid 与原因, 不带公钥内容
	invalid := logs.withEvent(eventKeySetInvalidRow)
	var kids []string
	for _, rec := range invalid {
		kids = append(kids, rec.attrs["kid"].(string))
		if strings.Contains(rec.attrs["reason"].(string), "BEGIN") {
			t.Errorf("坏行日志带了公钥内容: %v", rec.attrs["reason"])
		}
	}
	slices.Sort(kids)
	if want := []string{"0000000000000000", "badpem0000000001", "ec00000000000001"}; !slices.Equal(kids, want) {
		t.Errorf("坏行日志的 kid = %v, 期望 %v", kids, want)
	}

	// 验签与 /jwks 同一份: 好的旧公钥验得过; 坏行里的公钥 (kid 对不上那行) 验不过
	if _, err := m.VerifyToken(ctx, signedWith(t, a, wantKids[0])); err != nil {
		t.Errorf("在用的旧公钥签的票验不过: %v", err)
	}
	if _, err := m.VerifyToken(ctx, signedWith(t, b, "0000000000000000")); err == nil {
		t.Error("kid 与公钥对不上的那行被用来验签了")
	}
	if _, err := m.VerifyToken(ctx, signedWith(t, retired, retiredKey.Kid)); err == nil {
		t.Error("已停用的公钥还能验签")
	}
}

// TestRegisterPublicKey_多个实例同时用同一把新密钥启动 都要成功, 表里只有一行。
// 先查后插时, 后到的会撞唯一索引起不来。共用的开发库: 只动这把测试密钥自己的行。
func TestRegisterPublicKey_多个实例同时用同一把新密钥启动(t *testing.T) {
	db := storagetest.Open(t)
	priv := newRSAKey(t)
	k := mustPublicKey(t, &priv.PublicKey)
	t.Cleanup(func() {
		if err := db.Exec("DELETE FROM signing_keys WHERE kid = ?", k.Kid).Error; err != nil {
			t.Errorf("清理测试行失败: %v", err)
		}
	})
	path := writePrivateKeyFile(t, priv)

	const instances = 16
	start := make(chan struct{})
	errs := make([]error, instances)
	var wg sync.WaitGroup
	for i := range instances {
		wg.Go(func() {
			<-start
			_, _, _, errs[i] = Open(t.Context(), Settings{PrivateKeyPath: path, DB: db, Logger: (&logRecorder{}).logger()})
		})
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("第 %d 个实例起不来: %v", i, err)
		}
	}
	var n int64
	db.Raw("SELECT COUNT(*) FROM signing_keys WHERE kid = ?", k.Kid).Scan(&n)
	if n != 1 {
		t.Errorf("表里有 %d 行这把公钥, 期望 1", n)
	}

	// 已停用的行再登记一次仍是停用 (登记不会把停用的公钥悄悄恢复)
	if err := db.Exec("UPDATE signing_keys SET retired_at = ? WHERE kid = ?", time.Now().UTC(), k.Kid).Error; err != nil {
		t.Fatal(err)
	}
	if err := RegisterPublicKey(t.Context(), db, k); err != nil {
		t.Fatalf("再次登记失败: %v", err)
	}
	var retired int64
	db.Raw("SELECT COUNT(*) FROM signing_keys WHERE kid = ? AND retired_at IS NOT NULL", k.Kid).Scan(&retired)
	if retired != 1 {
		t.Error("再次登记把停用的行恢复了")
	}
}

// TestOpen_数据库不通 只认挂载的时, 数据库不通不影响 /jwks 与验签 (登记失败只留痕);
// 以数据库为准时起不来 (对照)。库是一个连不上的地址, 每条语句都会报错。
func TestOpen_数据库不通(t *testing.T) {
	broken := unreachableDB(t)
	cur, old := newRSAKey(t), newRSAKey(t)
	path := writePrivateKeyFile(t, cur)
	previous := writePublicKeysFile(t, &old.PublicKey)

	logs := &logRecorder{}
	signer, verifier, keySet, err := Open(t.Context(), Settings{
		PrivateKeyPath: path, AdditionalPublicKeysPath: previous, Source: SourceMounted, DB: broken, Logger: logs.logger(),
	})
	m := &testKeys{Signer: signer, Verifier: verifier}
	if err != nil {
		t.Fatalf("只认挂载的时数据库不通却起不来: %v", err)
	}
	if n := len(logs.withEvent(eventKeySetRegisterFailed)); n != 1 {
		t.Errorf("登记失败的留痕 %d 条, 期望 1", n)
	}
	oldKid := mustPublicKey(t, &old.PublicKey).Kid
	if got := keySet.PublishedKids(); !slices.Equal(got, []string{oldKid, m.Kid()}) {
		t.Errorf("在用公钥集 = %v", got)
	}
	if _, err := m.VerifyToken(t.Context(), signedWith(t, old, oldKid)); err != nil {
		t.Errorf("数据库不通时上一把公钥签的票验不过: %v", err)
	}
	// 没见过的 kid: 重新载入的是挂载的来源, 不碰数据库, 也就不会因为数据库报错
	keySet.unknownKidMinAge = 0
	if _, err := m.VerifyToken(t.Context(), signedWith(t, newRSAKey(t), "never-seen")); !errors.Is(err, ErrUnknownKid) {
		t.Errorf("没见过的 kid 应判未知, 得到: %v", err)
	}

	// 对照: 以数据库为准与比对模式, 登记不进去就不启动
	for _, source := range []KeySetSource{SourceDatabase, SourceCompare} {
		if _, _, _, err := Open(t.Context(), Settings{PrivateKeyPath: path, Source: source, DB: broken, Logger: logs.logger()}); err == nil {
			t.Errorf("%v: 数据库不通却启动了", source)
		}
	}
}

// unreachableDB 一个连不上的库: 地址是本机不监听的端口, 每条语句都报错。不需要测试数据库。
func unreachableDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(gormmysql.New(gormmysql.Config{
		DSN:                       "nobody:nothing@tcp(127.0.0.1:1)/akasha?timeout=1s",
		SkipInitializeWithVersion: true,
	}), &gorm.Config{DisableAutomaticPing: true, Logger: gormlogger.Discard})
	if err != nil {
		t.Fatalf("构造连不上的库失败: %v", err)
	}
	return db
}

// TestOpen_登记失败 库能读、但当前公钥登记不进去 (例如账号没有写权限): 以数据库为准与比对模式
// 不启动 —— /jwks 里会没有正在签名的那把; 只认挂载的照常启动, 只留痕。
// 共用的开发库, 插入在发出之前就被拦下, 什么都不写。
func TestOpen_登记失败(t *testing.T) {
	db := storagetest.Open(t)
	if err := db.Callback().Create().Before("gorm:create").Register("test:refuse_insert", func(tx *gorm.DB) {
		_ = tx.AddError(errors.New("测试: 拒绝写入"))
	}); err != nil {
		t.Fatal(err)
	}
	path := writePrivateKeyFile(t, newRSAKey(t))

	for _, source := range []KeySetSource{SourceDatabase, SourceCompare} {
		if _, _, _, err := Open(t.Context(), Settings{PrivateKeyPath: path, Source: source, DB: db, Logger: (&logRecorder{}).logger()}); err == nil {
			t.Errorf("%v: 当前公钥登记不进去却启动了", source)
		}
	}
	logs := &logRecorder{}
	if _, _, _, err := Open(t.Context(), Settings{PrivateKeyPath: path, Source: SourceMounted, DB: db, Logger: logs.logger()}); err != nil {
		t.Fatalf("mounted: 登记失败就起不来: %v", err)
	}
	if n := len(logs.withEvent(eventKeySetRegisterFailed)); n != 1 {
		t.Errorf("mounted: 登记失败的留痕 %d 条, 期望 1", n)
	}
}
