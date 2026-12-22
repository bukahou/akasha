package keys

import (
	"bytes"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// minPublicKeyBits 在用公钥集里每把公钥的最短模长 (附加公钥文件与登记簿同一条)。
// 这些公钥直接成为信任根: 一把太短、能被分解的公钥, 等于把签发能力交给了能分解它的人。
const minPublicKeyBits = 2048

func checkPublicKeyBits(pub *rsa.PublicKey) error {
	if bits := pub.N.BitLen(); bits < minPublicKeyBits {
		return fmt.Errorf("模长 %d 位, 至少要 %d 位", bits, minPublicKeyBits)
	}
	return nil
}

// publicKeyPEMType 文件里唯一认的块类型 (PKIX; openssl pkey -pubout 的产出,
// 也是 signing_keys.public_pem 的形式)。
const publicKeyPEMType = "PUBLIC KEY"

var (
	errPublicKeysFile     = errors.New("附加公钥文件不合法")
	errDuplicatePublicKey = errors.New("挂载的公钥集里有重复的公钥")
)

// LoadPublicKeysFile 读取附加公钥文件: 零到多个 PEM 公钥块, 依次排列。
//
// 附加公钥 = 除当前私钥的公钥之外, 还要公布并认可的公钥: 轮换后的上一把 (它签的令牌还没过期),
// 或轮换前预先公布的下一把 (让下游先缓存上)。只有空白的文件 = 没有附加公钥。其余任何不合规都返回错误, 调用方据此拒绝启动 ——
// 这个文件决定下游信哪些公钥, 读错一把就是悄悄多信或少信一把:
//   - 块与块之间、块前后只允许空白 (一个写坏的 BEGIN 行会被 pem 当作前置说明悄悄跳过)
//   - 块类型只认 PUBLIC KEY, 不带 PEM 头字段
//   - 必须是 RSA 公钥, 模长至少 minPublicKeyBits
//
// 错误信息只带第几把与原因, 不带文件内容。
func LoadPublicKeysFile(path string) ([]*rsa.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errPublicKeysFile, err)
	}
	keys, err := parsePublicKeysPEM(raw)
	if err != nil {
		return nil, fmt.Errorf("%w (%s): %w", errPublicKeysFile, path, err)
	}
	return keys, nil
}

func parsePublicKeysPEM(raw []byte) ([]*rsa.PublicKey, error) {
	var out []*rsa.PublicKey
	rest := raw
	for n := 1; ; n++ {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			return out, nil
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, fmt.Errorf("第 %d 把公钥之前有不是 PEM 块的内容", n)
		}
		block, after := pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("第 %d 把公钥: PEM 解码失败", n)
		}
		if block.Type != publicKeyPEMType {
			return nil, fmt.Errorf("第 %d 把公钥: 块类型是 %q, 只认 %q", n, block.Type, publicKeyPEMType)
		}
		if len(block.Headers) > 0 {
			return nil, fmt.Errorf("第 %d 把公钥: 不应带 PEM 头字段", n)
		}
		pub, err := parsePKIXRSAPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("第 %d 把公钥: %w", n, err)
		}
		if err := checkPublicKeyBits(pub); err != nil {
			return nil, fmt.Errorf("第 %d 把公钥: %w", n, err)
		}
		out = append(out, pub)
		rest = after
	}
}

// MountedKeySet 挂载的公钥集: 附加公钥文件里的公钥 (文件顺序), 然后是当前私钥推出的公钥。
//
// 文件里的公钥按登记先后 (从旧到新) 排时, 这个顺序与数据库为准时的顺序一致:
// 切换模式前后 /jwks 才能逐字节相同。
// 文件里有与当前公钥相同、或彼此相同的公钥时返回错误 (多半是轮换时忘了换私钥, 或复制重了)。
func MountedKeySet(current *rsa.PublicKey, additional []*rsa.PublicKey) ([]PublicKey, error) {
	cur, err := NewPublicKey(current)
	if err != nil {
		return nil, err
	}
	seen := map[string]int{} // kid → 文件里第几把
	out := make([]PublicKey, 0, len(additional)+1)
	for i, pub := range additional {
		k, err := NewPublicKey(pub)
		if err != nil {
			return nil, err
		}
		if k.Kid == cur.Kid {
			return nil, fmt.Errorf("%w: 附加公钥文件里第 %d 把就是当前私钥的公钥 (kid %s)", errDuplicatePublicKey, i+1, k.Kid)
		}
		if first, dup := seen[k.Kid]; dup {
			return nil, fmt.Errorf("%w: 附加公钥文件里第 %d 把与第 %d 把相同 (kid %s)", errDuplicatePublicKey, i+1, first, k.Kid)
		}
		seen[k.Kid] = i + 1
		out = append(out, k)
	}
	return append(out, cur), nil
}
