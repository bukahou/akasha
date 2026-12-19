package keys

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestGenerateSigningKey 与部署脚本同算法同长度; 生成的私钥能签, 签出的令牌公钥集认。
func TestGenerateSigningKey(t *testing.T) {
	private, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if got := private.N.BitLen(); got != SigningKeyBits || SigningKeyBits != 2048 {
		t.Fatalf("模长 %d 位, 期望 2048 (与 openssl genpkey rsa_keygen_bits:2048 相同)", got)
	}
	if err := private.Validate(); err != nil {
		t.Fatalf("生成的私钥不合法: %v", err)
	}
	keySet, err := OpenStaticKeySet(private, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(private)
	if err != nil {
		t.Fatal(err)
	}
	if !keySet.Publishes(signer.Kid()) {
		t.Errorf("公钥集 %v 里没有当前签名公钥 %s", keySet.PublishedKids(), signer.Kid())
	}
}

// TestPrivateKey_写出再读回 写出的是 PKCS#8 PEM (与部署脚本的文件同形), 读回的是同一把;
// 文件形态也能经 LoadPrivateKey 读 (两种来源可以互换)。
func TestPrivateKey_写出再读回(t *testing.T) {
	private := newRSAKey(t)
	raw, err := MarshalPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("写出的不是单个 PKCS#8 PEM 块")
	}
	back, err := ParsePrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !back.Equal(private) {
		t.Error("读回的私钥与写出的不同")
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if fromFile, err := LoadPrivateKey(path); err != nil || !fromFile.Equal(private) {
		t.Errorf("同样的内容经文件读不回来: %v", err)
	}

	// PKCS#1 也收 (老式 openssl genrsa 的产物)
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(private)})
	if k, err := ParsePrivateKey(pkcs1); err != nil || !k.Equal(private) {
		t.Errorf("PKCS#1 读不回来: %v", err)
	}
	for name, raw := range map[string][]byte{
		"不是 PEM":  []byte("not a key"),
		"内容坏了":    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		"空":       nil,
		"私钥为空的写出": nil,
	} {
		if name == "私钥为空的写出" {
			if _, err := MarshalPrivateKey(nil); err == nil {
				t.Errorf("%s: 没有报错", name)
			}
			continue
		}
		if _, err := ParsePrivateKey(raw); err == nil {
			t.Errorf("%s: 读成功了", name)
		}
	}
}

// TestPublicKeys_写出再读回 公钥集写成附加公钥文件的格式, 读回顺序与内容不变; 读的校验与附加公钥文件相同。
func TestPublicKeys_写出再读回(t *testing.T) {
	a, b := newRSAKey(t), newRSAKey(t)
	raw, err := MarshalPublicKeys([]*rsa.PublicKey{&a.PublicKey, &b.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParsePublicKeys(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(back) != 2 || !back[0].Equal(&a.PublicKey) || !back[1].Equal(&b.PublicKey) {
		t.Fatalf("读回 %d 把, 内容或顺序不对", len(back))
	}
	// 同样的字节作为附加公钥文件也读得回来
	path := filepath.Join(t.TempDir(), "additional.pem")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if fromFile, err := LoadPublicKeysFile(path); err != nil || len(fromFile) != 2 {
		t.Errorf("作为附加公钥文件读: %d 把 (%v)", len(fromFile), err)
	}
	if empty, err := MarshalPublicKeys(nil); err != nil || len(empty) != 0 {
		t.Errorf("空列表写出 %q (%v)", empty, err)
	}
	if keys, err := ParsePublicKeys([]byte("  \n")); err != nil || len(keys) != 0 {
		t.Errorf("只有空白: %d 把 (%v)", len(keys), err)
	}
	if _, err := MarshalPublicKeys([]*rsa.PublicKey{nil}); err == nil {
		t.Error("写出空公钥没有报错")
	}
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	shortRaw, err := MarshalPublicKeys([]*rsa.PublicKey{&short.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicKeys(shortRaw); err == nil {
		t.Error("1024 位的公钥被读进来了")
	}
}

// TestOpenStaticKeySet 当前私钥的公钥 + 给定的附加公钥, 附加的在前; 与当前公钥重复的拒绝。
func TestOpenStaticKeySet(t *testing.T) {
	current, previous := newRSAKey(t), newRSAKey(t)
	keySet, err := OpenStaticKeySet(current, []*rsa.PublicKey{&previous.PublicKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := NewPublicKey(&current.PublicKey)
	prev, _ := NewPublicKey(&previous.PublicKey)
	if got := keySet.PublishedKids(); !slices.Equal(got, []string{prev.Kid, cur.Kid}) {
		t.Errorf("公钥集 = %v, 期望 [上一把, 当前]", got)
	}
	if _, err := OpenStaticKeySet(current, []*rsa.PublicKey{&current.PublicKey}, nil); err == nil {
		t.Error("附加公钥里有当前公钥, 没有报错")
	}
	if _, err := OpenStaticKeySet(nil, nil, nil); err == nil {
		t.Error("私钥为空没有报错")
	}
}
