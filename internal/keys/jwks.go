package keys

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
)

// JWK RFC 7517 单条公钥。
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKSet RFC 7517 公钥集 (/jwks 响应体)。
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// buildJWKSet 把在用公钥集序列化成 JWKS (下游应用验签的数据源), 顺序不变。
func buildJWKSet(list []PublicKey) *JWKSet {
	set := &JWKSet{Keys: make([]JWK, 0, len(list))}
	for _, k := range list {
		set.Keys = append(set.Keys, JWK{
			Kty: "RSA",
			Use: "sig",
			Alg: "RS256",
			Kid: k.Kid,
			N:   base64.RawURLEncoding.EncodeToString(k.Key.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.Key.E)).Bytes()),
		})
	}
	return set
}

// parsePublicPEM 解析一把 PKIX PEM 公钥, 必须是 RSA。错误信息不带公钥内容。
func parsePublicPEM(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("公钥 PEM 解码失败")
	}
	return parsePKIXRSAPublicKey(block.Bytes)
}

func parsePKIXRSAPublicKey(der []byte) (*rsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("公钥不是 RSA 类型")
	}
	return pub, nil
}
