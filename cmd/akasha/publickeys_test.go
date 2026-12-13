package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gormmysql "gorm.io/driver/mysql"
	"gorm.io/gorm"

	"github.com/bukahou/akasha/internal/storage"
	"github.com/bukahou/akasha/internal/storage/storagetest"
	"github.com/bukahou/akasha/pkg/idp/keys"
)

func TestRunPublicKeys_用法(t *testing.T) {
	for _, args := range [][]string{nil, {"show"}, {"diff", "extra"}} {
		var out, errOut bytes.Buffer
		if code := runPublicKeys(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "用法") {
			t.Errorf("参数 %q: 退出码 %d, 期望 2 并打印用法", args, code)
		}
	}
}

func TestWriteKeySetDiff(t *testing.T) {
	invalid := []keys.InvalidKeyRow{{Kid: "bad0000000000001", Reason: errors.New("公钥 PEM 解码失败")}}
	cases := []struct {
		name string
		diff keys.KeySetDiff
		want []string
	}{
		{"一致且顺序相同", keys.KeySetDiff{MountedKids: []string{"a", "c"}, DatabaseKids: []string{"a", "c"}, SameOrder: true},
			[]string{"a  附加公钥文件第 1 把", "c  当前私钥", "只在数据库里: (无)", "✓ 一致, 顺序也相同"}},
		{"一致但顺序不同", keys.KeySetDiff{MountedKids: []string{"c", "a"}, DatabaseKids: []string{"a", "c"}},
			[]string{"✓ 一致, 但顺序不同"}},
		{"不一致", keys.KeySetDiff{MountedKids: []string{"c"}, DatabaseKids: []string{"a"}, OnlyInDatabase: []string{"a"}, OnlyInMounted: []string{"c"}},
			[]string{"只在数据库里: a", "只在挂载的里: c", "✗ 不一致", "openssl pkey -in <旧私钥> -pubout"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			writeKeySetDiff(&out, c.diff, 1, invalid)
			for _, want := range c.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("输出里没有 %q:\n%s", want, out.String())
				}
			}
			if !strings.Contains(out.String(), "bad0000000000001  公钥 PEM 解码失败") {
				t.Errorf("没列出用不了的行:\n%s", out.String())
			}
		})
	}
}

// TestRunPublicKeys_只读对比 对着真实的库跑子命令: 结论对, 且不写库 (不登记当前公钥)。
// 用新建的临时库: 要断言整张表的对比结果。
func TestRunPublicKeys_只读对比(t *testing.T) {
	db := storagetest.OpenMigratedScratchDatabase(t)
	t.Setenv("AKASHA_DB_DSN", scratchDSN(t, db))
	t.Setenv("AKASHA_DB_LOG_LEVEL", "silent")

	current, previous := newKey(t), newKey(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing-key.pem")
	der, _ := x509.MarshalPKCS8PrivateKey(current)
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	prevKey, _ := keys.NewPublicKey(&previous.PublicKey)
	curKey, _ := keys.NewPublicKey(&current.PublicKey)
	prevPath := filepath.Join(dir, "additional.pem")
	if err := os.WriteFile(prevPath, []byte(prevKey.PEM()), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AKASHA_SIGNING_KEY_PATH", keyPath)
	t.Setenv("AKASHA_ADDITIONAL_PUBLIC_KEYS_FILE", prevPath)

	run := func() (int, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := runPublicKeys([]string{"diff"}, &out, &errOut)
		if errOut.Len() > 0 {
			t.Logf("stderr: %s", errOut.String())
		}
		return code, out.String()
	}
	rows := func() int64 {
		var n int64
		db.Raw("SELECT COUNT(*) FROM signing_keys").Scan(&n)
		return n
	}

	// 库是空的: 挂载的两把都只在挂载的里; 子命令不登记当前公钥
	code, out := run()
	if code != 1 || !strings.Contains(out, "只在挂载的里: "+prevKey.Kid+", "+curKey.Kid) {
		t.Errorf("空库: 退出码 %d\n%s", code, out)
	}
	if rows() != 0 {
		t.Fatal("只读的子命令往 signing_keys 写了东西")
	}

	// 按登记先后放进库里: 一致, 顺序也相同
	for _, k := range []keys.PublicKey{prevKey, curKey} {
		if err := keys.RegisterPublicKey(t.Context(), storage.NewSigningKeyStore(db), k); err != nil {
			t.Fatal(err)
		}
	}
	if code, out := run(); code != 0 || !strings.Contains(out, "✓ 一致, 顺序也相同") {
		t.Errorf("一致时: 退出码 %d\n%s", code, out)
	}

	// 库里多一把别人的: 不一致, 指出是哪把
	stray, _ := keys.NewPublicKey(&newKey(t).PublicKey)
	if err := keys.RegisterPublicKey(t.Context(), storage.NewSigningKeyStore(db), stray); err != nil {
		t.Fatal(err)
	}
	if code, out := run(); code != 1 || !strings.Contains(out, "只在数据库里: "+stray.Kid) {
		t.Errorf("库里多一把: 退出码 %d\n%s", code, out)
	}
	if rows() != 3 {
		t.Errorf("子命令改了 signing_keys: %d 行", rows())
	}

	// 附加公钥文件不合规: 出错退出
	if err := os.WriteFile(prevPath, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := run(); code != 1 {
		t.Errorf("文件不合规: 退出码 %d, 期望 1", code)
	}
}

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// scratchDSN 指向临时库的连接串: 测试库的连接串换个库名 (用驱动自己的解析与格式化, 不拼接)。
func scratchDSN(t *testing.T, db *gorm.DB) string {
	t.Helper()
	var name string
	if err := db.Raw("SELECT DATABASE()").Scan(&name).Error; err != nil || name == "" {
		t.Fatalf("取临时库名失败: %v", err)
	}
	dialector, ok := gormmysql.Open(os.Getenv(storagetest.DSNEnv)).(*gormmysql.Dialector)
	if !ok || dialector.DSNConfig == nil {
		t.Fatalf("%s 无法解析为 MySQL 连接串", storagetest.DSNEnv)
	}
	cfg := dialector.DSNConfig.Clone()
	cfg.DBName = name
	return cfg.FormatDSN()
}
