package client

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// sha256Of("abc") 的已知值 (FIPS 180-2 附录 B.1)。
const sha256ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

func TestSHA256SecretHash(t *testing.T) {
	if got := SHA256SecretHash("abc"); got != "sha256:"+sha256ABC {
		t.Errorf("SHA256SecretHash(abc) = %q", got)
	}
	if !isSHA256SecretHash(SHA256SecretHash("any secret")) {
		t.Error("生成的哈希应当被认作 SHA-256 存法")
	}
}

// TestIsSecretHash 两种存法都认; 明文 (含 64 位十六进制的明文) 与写歪了的 SHA-256 都不认。
func TestIsSecretHash(t *testing.T) {
	for name, h := range map[string]string{
		"bcrypt":  devBcrypt,
		"sha256":  "sha256:" + sha256ABC,
		"sha256b": "sha256:" + strings.Repeat("0", 64),
	} {
		if !isSecretHash(h) {
			t.Errorf("%s: 合法的哈希被拒: %q", name, h)
		}
	}
	for name, h := range map[string]string{
		"64 位十六进制明文 (没有前缀)": sha256ABC,
		"大写十六进制":            "sha256:" + strings.ToUpper(sha256ABC),
		"前缀大写":              "SHA256:" + sha256ABC,
		"少一位":               "sha256:" + sha256ABC[:63],
		"多一位":               "sha256:" + sha256ABC + "0",
		"不是十六进制":            "sha256:" + strings.Repeat("g", 64),
		"前缀后面是空的":           "sha256:",
		"明文":                "my-plaintext-secret-oops",
	} {
		if isSecretHash(h) {
			t.Errorf("%s: 被当成了哈希: %q", name, h)
		}
	}
}

// TestVerifySecret_两种存法 同一个 secret, 两种存法核对结果相同。
func TestVerifySecret_两种存法(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef-correct"
	for name, hash := range map[string]string{
		"bcrypt": mustBcrypt(t, secret),
		"sha256": SHA256SecretHash(secret),
	} {
		c := &Client{ClientID: "app", ClientType: TypeConfidential, SecretHash: hash}
		if err := c.VerifySecret(secret); err != nil {
			t.Errorf("%s: 正确的 secret 被拒: %v", name, err)
		}
		for _, wrong := range []string{"", "wrong", secret + "x", secret[:len(secret)-1], strings.TrimPrefix(hash, "sha256:"), hash} {
			if err := c.VerifySecret(wrong); !errors.Is(err, ErrSecretMismatch) {
				t.Errorf("%s: 错误的 secret %q 应当 ErrSecretMismatch, 实际 %v", name, wrong, err)
			}
		}
	}
}

func TestVerifySecret_公开客户端(t *testing.T) {
	c := &Client{ClientID: "cli", ClientType: TypePublic}
	if err := c.VerifySecret(""); err != nil {
		t.Errorf("public 不带 secret 应通过: %v", err)
	}
	if err := c.VerifySecret("sneaky"); !errors.Is(err, ErrSecretNotAllowed) {
		t.Errorf("public 带 secret 应 ErrSecretNotAllowed, 实际 %v", err)
	}
}

// TestLoadFile_两种存法都认 加载 (= 启动与 validate-clients) 认 SHA-256 存法, 写歪的照样拒。
func TestLoadFile_两种存法都认(t *testing.T) {
	yamlWith := func(hash string) string {
		return `
clients:
  - client_id: a
    client_type: confidential
    name: x
    secret_hash: "` + hash + `"
    redirect_uris: ["https://a.example/cb"]`
	}
	for _, hash := range []string{devBcrypt, "sha256:" + sha256ABC} {
		if _, err := NewRegistryFromFile(writeYAML(t, yamlWith(hash))); err != nil {
			t.Errorf("%q 应当能加载: %v", hash, err)
		}
	}
	for _, hash := range []string{sha256ABC, "sha256:" + strings.ToUpper(sha256ABC)} {
		if _, err := NewRegistryFromFile(writeYAML(t, yamlWith(hash))); !errors.Is(err, errSecretHashFormat) {
			t.Errorf("%q 应当 errSecretHashFormat, 实际 %v", hash, err)
		}
	}
}

// mustBcrypt 测试用的 bcrypt 哈希 (最低成本, 只为快)。
func mustBcrypt(t *testing.T, secret string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}
