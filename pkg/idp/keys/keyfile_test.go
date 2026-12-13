package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 附加公钥文件: 它决定下游信哪些公钥, 读错一把就是悄悄多信或少信一把。

func writeRaw(t *testing.T, raw string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "additional.pem")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadPublicKeysFile_合规的文件(t *testing.T) {
	a, b := &testKey().PublicKey, &secondKey().PublicKey
	pemA, pemB := mustPublicKey(t, a).PEM(), mustPublicKey(t, b).PEM()

	cases := map[string]struct {
		raw  string
		want []*rsa.PublicKey
	}{
		"两把, 按文件顺序":    {pemA + pemB, []*rsa.PublicKey{a, b}},
		"块之间与前后有空白":    {"\n\n  " + pemA + "\r\n\t\n" + pemB + "\n\n", []*rsa.PublicKey{a, b}},
		"空文件 = 没有附加公钥": {"", nil},
		"只有空白":         {" \n\t\r\n", nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := LoadPublicKeysFile(writeRaw(t, c.raw))
			if err != nil {
				t.Fatalf("合规的文件被拒: %v", err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("读出 %d 把, 期望 %d", len(got), len(c.want))
			}
			for i := range got {
				if !got[i].Equal(c.want[i]) {
					t.Errorf("第 %d 把不对", i+1)
				}
			}
		})
	}
}

func TestLoadPublicKeysFile_不合规的文件被拒(t *testing.T) {
	good := mustPublicKey(t, &testKey().PublicKey).PEM()
	body := strings.Split(good, "\n")[1] // 第一行 base64, 用来确认错误信息不带文件内容

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallDER, _ := x509.MarshalPKIXPublicKey(&small.PublicKey)
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&testKey().PublicKey)})
	der, _ := x509.MarshalPKIXPublicKey(&testKey().PublicKey)
	withHeader := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"Comment": "x"}, Bytes: der})
	privDER, err := x509.MarshalPKCS8PrivateKey(testKey())
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]string{
		"块前有说明文字":            "这是上一把公钥\n" + good,
		"块后有杂物":              good + "trailing",
		"写坏的 BEGIN 行后面跟一把好的": strings.Replace(good, "-----BEGIN", "----BEGIN", 1) + good,
		"块没写完":               good[:len(good)/2],
		"私钥块":                string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		"块类型不对 (内容是合法的公钥)":   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"PKCS1 公钥":           string(pkcs1),
		"不是 RSA":             string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER})),
		"1024 位":             string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: smallDER})),
		"带 PEM 头字段":          string(withHeader),
		"内容不是公钥":             "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadPublicKeysFile(writeRaw(t, raw))
			if !errors.Is(err, errPublicKeysFile) {
				t.Fatalf("不合规的文件没被拒: %v", err)
			}
			if strings.Contains(err.Error(), body) {
				t.Error("错误信息里带了文件内容")
			}
		})
	}

	t.Run("文件不存在", func(t *testing.T) {
		if _, err := LoadPublicKeysFile(filepath.Join(t.TempDir(), "missing.pem")); !errors.Is(err, errPublicKeysFile) {
			t.Fatalf("文件不存在: %v", err)
		}
	})
}

// TestMountedKeySet 顺序 = 文件里的 (从旧到新) 再接当前的; 重复的拒绝。
func TestMountedKeySet(t *testing.T) {
	cur, a, b := &testKey().PublicKey, &secondKey().PublicKey, &newRSAKey(t).PublicKey

	got, err := MountedKeySet(cur, []*rsa.PublicKey{a, b})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{mustPublicKey(t, a).Kid, mustPublicKey(t, b).Kid, mustPublicKey(t, cur).Kid}
	if kids := kidsOf(got); strings.Join(kids, ",") != strings.Join(want, ",") {
		t.Errorf("顺序 = %v, 期望 %v (文件里的在前, 当前的最后)", kids, want)
	}
	if only, err := MountedKeySet(cur, nil); err != nil || len(only) != 1 || only[0].Kid != want[2] {
		t.Errorf("没有附加公钥时应只有当前的: %v (%v)", kidsOf(only), err)
	}

	if _, err := MountedKeySet(cur, []*rsa.PublicKey{a, cur}); !errors.Is(err, errDuplicatePublicKey) {
		t.Errorf("文件里有当前私钥的公钥却没被拒: %v", err)
	}
	if _, err := MountedKeySet(cur, []*rsa.PublicKey{a, b, a}); !errors.Is(err, errDuplicatePublicKey) {
		t.Errorf("文件里同一把出现两次却没被拒: %v", err)
	}
}
