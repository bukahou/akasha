package clientmeta

import (
	"strings"
	"testing"

	"github.com/bukahou/akasha/internal/client"
)

const testDocURL = "https://client.example.test/oauth/doc"

// validDoc 一份合格的文档, 各测试在它上面改一处。
const validDoc = `{
  "client_id": "https://client.example.test/oauth/doc",
  "client_name": "Example Client",
  "redirect_uris": ["http://localhost/callback", "http://127.0.0.1/callback", "https://app.example.test/cb"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none",
  "logo_uri": "https://client.example.test/logo.png",
  "client_uri": "https://client.example.test/"
}`

func TestClientFromDocument_合格(t *testing.T) {
	c, ferr := clientFromDocument(testDocURL, []byte(validDoc))
	if ferr != nil {
		t.Fatalf("合格的文档被拒: %v", ferr)
	}
	if c.ClientID != testDocURL || !c.IsPublic() || !c.FromMetadataDocument || c.SkipConsent {
		t.Errorf("认出的客户端不对: %+v", c)
	}
	// 名字是主机 (用户据它判断是谁); 自称的名字另放
	if c.Name != "client.example.test" || c.ClaimedName != "Example Client" {
		t.Errorf("名字 %q / 自称 %q", c.Name, c.ClaimedName)
	}
	if len(c.RedirectURIs) != 3 {
		t.Errorf("回调地址 %v", c.RedirectURIs)
	}
	// 公开客户端: localhost 回调忽略端口
	if err := c.ValidateRedirectURI("http://localhost:53682/callback"); err != nil {
		t.Errorf("localhost 回调没忽略端口: %v", err)
	}
	// 最少的写法: 没写 grant_types / response_types / 认证方式时按默认值 (authorization_code / code / none)
	minimal := `{"client_id":"` + testDocURL + `","client_name":"x","redirect_uris":["https://app.example.test/cb"]}`
	if _, ferr := clientFromDocument(testDocURL, []byte(minimal)); ferr != nil {
		t.Errorf("最少的写法被拒: %v", ferr)
	}
	// 认证方式列表里有 none 与本服务不支持的 private_key_jwt: 选 none, 不当错误 (§5)
	listed := strings.Replace(validDoc, `"token_endpoint_auth_method": "none"`,
		`"token_endpoint_auth_methods_supported": ["private_key_jwt", "none"], "jwks_uri": "https://client.example.test/jwks"`, 1)
	if _, ferr := clientFromDocument(testDocURL, []byte(listed)); ferr != nil {
		t.Errorf("列表里有 none 的文档被拒: %v", ferr)
	}
}

// TestClientFromDocument_不合格 每条规则一个反例, 断言是哪一类失败。
func TestClientFromDocument_不合格(t *testing.T) {
	replace := func(old, new string) string {
		if !strings.Contains(validDoc, old) {
			t.Fatalf("模板里没有 %q", old)
		}
		return strings.Replace(validDoc, old, new, 1)
	}
	cases := map[string]struct {
		body, reason string
	}{
		"client_id 不同":               {replace(`"client_id": "https://client.example.test/oauth/doc"`, `"client_id": "https://client.example.test/oauth/other"`), reasonMismatch},
		"client_id 只差结尾斜杠":           {replace(`"client_id": "https://client.example.test/oauth/doc"`, `"client_id": "https://client.example.test/oauth/doc/"`), reasonMismatch},
		"client_id 大小写不同":            {replace(`"client_id": "https://client.example.test/oauth/doc"`, `"client_id": "https://CLIENT.example.test/oauth/doc"`), reasonMismatch},
		"client_id 缺失":               {replace(`"client_id": "https://client.example.test/oauth/doc",`, ``), reasonInvalid},
		"client_id 键名大小写不同":          {replace(`"client_id"`, `"Client_ID"`), reasonInvalid},
		"client_id 重复":               {replace(`"client_name"`, `"client_id": "https://client.example.test/oauth/doc", "client_name"`), reasonInvalidJSON},
		"client_id 不是字符串":            {replace(`"client_id": "https://client.example.test/oauth/doc"`, `"client_id": 1`), reasonInvalid},
		"client_name 缺失":             {replace(`"client_name": "Example Client",`, ``), reasonInvalid},
		"client_name 为空":             {replace(`"Example Client"`, `"  "`), reasonInvalid},
		"client_name 控制字符":           {replace(`"Example Client"`, `"Example\u0007Client"`), reasonInvalid},
		"client_name 双向控制符":          {replace(`"Example Client"`, `"Example‮Client"`), reasonInvalid},
		"client_name 过长":             {replace(`"Example Client"`, `"`+strings.Repeat("名", maxClaimedNameRunes+1)+`"`), reasonInvalid},
		"redirect_uris 缺失":           {replace(`"redirect_uris": ["http://localhost/callback", "http://127.0.0.1/callback", "https://app.example.test/cb"],`, ``), reasonInvalid},
		"redirect_uris 为空":           {replace(`["http://localhost/callback", "http://127.0.0.1/callback", "https://app.example.test/cb"]`, `[]`), reasonInvalid},
		"redirect_uris 不是数组":         {replace(`["http://localhost/callback", "http://127.0.0.1/callback", "https://app.example.test/cb"]`, `"https://app.example.test/cb"`), reasonInvalid},
		"回调是 http 公网地址":              {replace(`"https://app.example.test/cb"`, `"http://app.example.test/cb"`), reasonInvalid},
		"回调带 fragment":               {replace(`"https://app.example.test/cb"`, `"https://app.example.test/cb#x"`), reasonInvalid},
		"回调是自定义协议":                   {replace(`"https://app.example.test/cb"`, `"javascript:alert(1)"`), reasonInvalid},
		"回调超过列宽":                     {replace(`"https://app.example.test/cb"`, `"https://app.example.test/`+strings.Repeat("a", client.MaxRedirectURILength)+`"`), reasonInvalid},
		"带 client_secret":            {replace(`"grant_types"`, `"client_secret": "s", "grant_types"`), reasonInvalid},
		"带 client_secret_expires_at": {replace(`"grant_types"`, `"client_secret_expires_at": 0, "grant_types"`), reasonInvalid},
		"认证方式是共享密钥":                  {replace(`"token_endpoint_auth_method": "none"`, `"token_endpoint_auth_method": "client_secret_basic"`), reasonInvalid},
		"认证方式列表含共享密钥":                {replace(`"token_endpoint_auth_method": "none"`, `"token_endpoint_auth_methods_supported": ["none", "client_secret_post"]`), reasonInvalid},
		"认证方式是 private_key_jwt":      {replace(`"token_endpoint_auth_method": "none"`, `"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://client.example.test/jwks"`), reasonUnsupported},
		"认证方式列表没有 none":              {replace(`"token_endpoint_auth_method": "none"`, `"token_endpoint_auth_methods_supported": ["private_key_jwt"]`), reasonUnsupported},
		"两项都写而前者不在后者里":               {replace(`"token_endpoint_auth_method": "none"`, `"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_methods_supported": ["none"]`), reasonInvalid},
		"jwks 与 jwks_uri 并存":         {replace(`"grant_types"`, `"jwks": {"keys": []}, "jwks_uri": "https://client.example.test/jwks", "grant_types"`), reasonInvalid},
		"没有 authorization_code":      {replace(`["authorization_code", "refresh_token"]`, `["client_credentials"]`), reasonUnsupported},
		"response_types 没有 code":     {replace(`"response_types": ["code"]`, `"response_types": ["token"]`), reasonUnsupported},
		"不是对象":                       {`["https://client.example.test/oauth/doc"]`, reasonInvalidJSON},
		"对象之后还有内容":                   {validDoc + `{}`, reasonInvalidJSON},
		"JSON 写坏":                    {validDoc[:len(validDoc)-2], reasonInvalidJSON},
		"空":                          {``, reasonInvalidJSON},
	}
	for name, tc := range cases {
		c, ferr := clientFromDocument(testDocURL, []byte(tc.body))
		if ferr == nil {
			t.Errorf("%s: 文档被接受了: %+v", name, c)
			continue
		}
		if ferr.reason != tc.reason {
			t.Errorf("%s: 失败类别 %q (%v), 期望 %q", name, ferr.reason, ferr, tc.reason)
		}
		if ferr.transient {
			t.Errorf("%s: 文档不合格不是暂时性的失败", name)
		}
	}
}
