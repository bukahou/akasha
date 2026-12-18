package keys

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
)

// 给自己保管密钥的应用用的工具: 首次启动时生成签名私钥, 把私钥与在用公钥集写成字节
// (应用加密后存进自己的库), 启动时再读回来。文件形态与部署脚本、附加公钥文件相同,
// 两种来源可以互换。

// SigningKeyBits 新生成的签名私钥的模长 (位)。与部署脚本 (openssl genpkey, rsa_keygen_bits:2048) 相同。
const SigningKeyBits = 2048

// privateKeyPEMType 写出私钥时的 PEM 块类型 (PKCS#8; openssl genpkey 的产出也是它)。
const privateKeyPEMType = "PRIVATE KEY"

// GenerateSigningKey 生成一把新的签名私钥 (RSA, SigningKeyBits 位)。
func GenerateSigningKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, SigningKeyBits)
}

// MarshalPrivateKey 私钥 → PEM (PKCS#8)。结果就是私钥本身: 调用方负责加密保存, 不写日志。
func MarshalPrivateKey(private *rsa.PrivateKey) ([]byte, error) {
	if private == nil {
		return nil, errors.New("私钥为空")
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, fmt.Errorf("序列化签名私钥失败: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: privateKeyPEMType, Bytes: der}), nil
}

// ParsePrivateKey PEM → 签名私钥 (PKCS#8 或 PKCS#1, 必须是 RSA)。LoadPrivateKey 读文件后也用它。
// 错误信息只带原因, 不带内容。
func ParsePrivateKey(raw []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("签名私钥 PEM 解码失败")
	}

	// PKCS8 是现代默认格式 (openssl genpkey 的产出, MarshalPrivateKey 也写它);
	// PKCS1 是老式 openssl genrsa 的产物 —— 两种都收, 免得换台机器生成的密钥装不进来
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if k1, err1 := x509.ParsePKCS1PrivateKey(block.Bytes); err1 == nil {
			parsed = k1
		} else {
			return nil, fmt.Errorf("解析签名私钥失败: %w", err)
		}
	}
	// PKCS8 能装 RSA/ECDSA/Ed25519 等多种密钥, 断言确保拿到的确实是 RSA
	// (配了把 EC 密钥进来会在这里被拦下, 而不是等第一次签名时 panic)
	private, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("签名私钥不是 RSA 类型")
	}
	return private, nil
}

// MarshalPublicKeys 公钥 → 依次排列的 PEM 公钥块 (PKIX), 与附加公钥文件的格式相同 (见 LoadPublicKeysFile)。
// 空列表得到空串。用来保存除当前私钥之外还要公布并认可的公钥 (轮换后的上一把等)。
func MarshalPublicKeys(publicKeys []*rsa.PublicKey) ([]byte, error) {
	var out []byte
	for i, pub := range publicKeys {
		if pub == nil {
			return nil, fmt.Errorf("第 %d 把公钥为空", i+1)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("第 %d 把公钥: 序列化失败: %w", i+1, err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: publicKeyPEMType, Bytes: der})...)
	}
	return out, nil
}

// ParsePublicKeys 读回 MarshalPublicKeys 的结果, 校验与附加公钥文件相同 (只认 PUBLIC KEY 块、RSA、
// 模长至少 2048 位, 块之间只许有空白)。只有空白 = 没有公钥。
func ParsePublicKeys(raw []byte) ([]*rsa.PublicKey, error) {
	return parsePublicKeysPEM(raw)
}

// OpenStaticKeySet 只由调用方给定的在用公钥集: private 的公钥, 加上 additional (除它之外还要公布并
// 认可的公钥, 按从旧到新排)。不登记、不读任何存储, 不做 I/O; additional 里有与 private 的公钥相同、
// 或彼此相同的公钥时返回错误。自己保管密钥的应用用它得到 Config.PublicKeys。
func OpenStaticKeySet(private *rsa.PrivateKey, additional []*rsa.PublicKey, logger *slog.Logger) (*ActiveKeySet, error) {
	if private == nil {
		return nil, errors.New("私钥为空")
	}
	mounted, err := MountedKeySet(&private.PublicKey, additional)
	if err != nil {
		return nil, err
	}
	return OpenActiveKeySet(context.Background(), NewPublicKeySource(SourceMounted, nil, mounted, logger), logger)
}
