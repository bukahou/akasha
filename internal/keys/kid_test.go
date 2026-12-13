package keys

import (
	"crypto/rsa"
	"math/big"
	"testing"
)

// TestKid_FixedVectors 固定公钥 → 固定 kid, 期望值写成字面量。
//
// kid = SHA-256(公钥的 DER 编码 SubjectPublicKeyInfo) 的前 8 字节, 十六进制。已签出的令牌头部带着它,
// signing_keys 里按它登记, 下游按它从 /jwks 找公钥: 算法或编码变了一个字节, 同一把密钥的 kid 就变,
// 已登记的行与在途的令牌都对不上。公钥用固定的模数与指数构造 (模数是编造的, 不对应任何私钥)。
//
// 期望值的复算 (不经被测代码): 按 RFC 5280 §4.1 与 RFC 8017 附录 A.1.1 手工拼 DER ——
// SEQUENCE { SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }, BIT STRING { 0 个未用位,
// SEQUENCE { INTEGER n, INTEGER e } } }, INTEGER 取最短的大端字节、最高位为 1 时前补 0x00 ——
// 再用 Python 的 hashlib.sha256 取前 8 字节。前三把与 op 包 testdata/jwks-baseline.txt 里的 kid 相同。
func TestKid_FixedVectors(t *testing.T) {
	two2047 := new(big.Int).Lsh(big.NewInt(1), 2047)
	two2048 := new(big.Int).Lsh(big.NewInt(1), 2048)
	cases := []struct {
		name string
		n    *big.Int
		e    int
		want string
	}{
		{"2^2047+1, e=65537", new(big.Int).Add(two2047, big.NewInt(1)), 65537, "e69d5956f0a1ff8d"},
		{"2^2047+3, e=65537", new(big.Int).Add(two2047, big.NewInt(3)), 65537, "99c2942b43836b83"},
		{"2^2047+5, e=3", new(big.Int).Add(two2047, big.NewInt(5)), 3, "0f1ffc1fbc1d1acc"},
		{"2^2048-159, e=65537", new(big.Int).Sub(two2048, big.NewInt(159)), 65537, "2023d740e3a19875"},
	}
	for _, c := range cases {
		k, err := NewPublicKey(&rsa.PublicKey{N: c.n, E: c.e})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if k.Kid != c.want {
			t.Errorf("%s: kid = %s, 期望 %s", c.name, k.Kid, c.want)
		}
	}
}
