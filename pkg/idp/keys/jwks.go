package keys

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4"
)

// JWK RFC 7517 单条公钥。
//
// 字段的先后就是 /jwks 输出里的先后 (encoding/json 按结构体字段顺序输出)。
// 下游会缓存 /jwks, 输出的字节随实现变化没有好处, 所以形状由这个结构体固定,
// 取值 (n、e 的编码) 交给 go-jose。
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
func buildJWKSet(list []PublicKey) (*JWKSet, error) {
	set := &JWKSet{Keys: make([]JWK, 0, len(list))}
	for _, k := range list {
		jwk, err := jwkFromPublicKey(k)
		if err != nil {
			return nil, err
		}
		set.Keys = append(set.Keys, jwk)
	}
	return set, nil
}

// jwkFromPublicKey 一把 RSA 公钥 → JWK (RFC 7517 / RFC 7518 §6.3.1)。
// 由 go-jose 序列化, 再按 JWK 的字段顺序取回各项。
func jwkFromPublicKey(k PublicKey) (JWK, error) {
	raw, err := json.Marshal(jose.JSONWebKey{
		Key:       k.Key,
		KeyID:     k.Kid,
		Algorithm: string(jose.RS256),
		Use:       "sig",
	})
	if err != nil {
		return JWK{}, fmt.Errorf("公钥 %s 转成 JWK 失败: %w", k.Kid, err)
	}
	var jwk JWK
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return JWK{}, fmt.Errorf("公钥 %s 转成 JWK 失败: %w", k.Kid, err)
	}
	return jwk, nil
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
