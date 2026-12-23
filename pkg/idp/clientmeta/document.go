package clientmeta

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bukahou/akasha/pkg/idp/client"
)

// 说明文档的限制。
const (
	// maxClaimedNameRunes 自称的名字最多多少个字符 (只当展示用)
	maxClaimedNameRunes = 100
	// maxRedirectURIs 一份文档最多登记多少个回调地址
	maxRedirectURIs = 20
)

// 本服务认的客户端认证方式: 按网址认的客户端没有共享密钥 (§4.1), 本服务也不支持
// private_key_jwt —— 只剩 none (公开客户端, 靠 PKCE)。
const authMethodNone = "none"

// sharedSecretMethods 共享密钥类的认证方式: 文档里一律不许出现 (§4.1 MUST NOT)。
var sharedSecretMethods = []string{"client_secret_post", "client_secret_basic", "client_secret_jwt"}

// clientFromDocument 校验取到的说明文档, 认出客户端。docURL 是取它的网址 (= client_id)。
//
// 校验 (draft-ietf-oauth-client-id-metadata-document §4、§5、§6; MCP 规范要求的必填项):
//   - 一个 JSON 对象, 键不得重复 (重复时各解析器取哪一个不一定), 键名大小写逐字
//   - client_id 与取它的网址逐字相同
//   - client_name 必填, 只当展示用 (同意页标明是对方自称的)
//   - redirect_uris 必填, 每一条与 clients.yaml 的回调同一套规则 (client.CheckRedirectURI)
//   - 不得带 client_secret / client_secret_expires_at; 认证方式只能是 none; 带了共享密钥类的
//     认证方式、或 jwks 与 jwks_uri 同时出现, 文档不合规矩
//   - grant_types (没写 = authorization_code) 要含 authorization_code; response_types
//     (没写 = code) 要含 code; 别的取值本服务不支持, 忽略
//
// 文档里的别的字段 (logo_uri、client_uri 等) 一律不读, 更不去取其中的网址。
func clientFromDocument(docURL string, body []byte) (*client.Client, *fetchError) {
	fields, err := decodeObject(body)
	if err != nil {
		return nil, &fetchError{reason: reasonInvalidJSON, err: err}
	}
	invalid := func(format string, args ...any) *fetchError {
		return &fetchError{reason: reasonInvalid, err: fmt.Errorf(format, args...)}
	}
	unsupported := func(format string, args ...any) *fetchError {
		return &fetchError{reason: reasonUnsupported, err: fmt.Errorf(format, args...)}
	}

	var clientID string
	if !getString(fields, "client_id", &clientID) {
		return nil, invalid("client_id 缺失或不是字符串")
	}
	if clientID != docURL {
		return nil, &fetchError{reason: reasonMismatch, err: errors.New("文档里的 client_id 与取它的网址不同")}
	}

	var name string
	if !getString(fields, "client_name", &name) {
		return nil, invalid("client_name 缺失或不是字符串")
	}
	if err := checkClaimedName(name); err != nil {
		return nil, invalid("client_name %v", err)
	}

	var redirects []string
	if !getStrings(fields, "redirect_uris", &redirects) || len(redirects) == 0 {
		return nil, invalid("redirect_uris 缺失、为空或不是字符串数组")
	}
	if len(redirects) > maxRedirectURIs {
		return nil, invalid("redirect_uris 超过 %d 条", maxRedirectURIs)
	}
	for _, u := range redirects {
		if len(u) > client.MaxRedirectURILength {
			return nil, invalid("回调地址超过 %d 字节", client.MaxRedirectURILength)
		}
		if err := client.CheckRedirectURI(u); err != nil {
			return nil, invalid("回调地址 %q: %v", u, err)
		}
	}

	// 共享密钥: 文档是公开的, 放进去的密钥谁都看得到 (§4.1)
	for _, key := range []string{"client_secret", "client_secret_expires_at"} {
		if _, ok := fields[key]; ok {
			return nil, invalid("不得带 %s", key)
		}
	}
	if _, jwks := fields["jwks"]; jwks {
		if _, uri := fields["jwks_uri"]; uri {
			return nil, invalid("jwks 与 jwks_uri 不得同时出现")
		}
	}
	var methods []string
	if raw, ok := fields["token_endpoint_auth_methods_supported"]; ok {
		if !decodeStrings(raw, &methods) {
			return nil, invalid("token_endpoint_auth_methods_supported 不是字符串数组")
		}
		for _, m := range methods {
			if slices.Contains(sharedSecretMethods, m) {
				return nil, invalid("认证方式不得是共享密钥类 (%s)", m)
			}
		}
		if !slices.Contains(methods, authMethodNone) {
			return nil, unsupported("认证方式里没有 none, 本服务只支持 none")
		}
	}
	if raw, ok := fields["token_endpoint_auth_method"]; ok {
		var method string
		if err := json.Unmarshal(raw, &method); err != nil {
			return nil, invalid("token_endpoint_auth_method 不是字符串")
		}
		if slices.Contains(sharedSecretMethods, method) {
			return nil, invalid("认证方式不得是共享密钥类 (%s)", method)
		}
		// 两项都写了时, 前者必须在后者里 (§5)
		if methods != nil && !slices.Contains(methods, method) {
			return nil, invalid("token_endpoint_auth_method 不在 token_endpoint_auth_methods_supported 里")
		}
		if method != authMethodNone {
			return nil, unsupported("认证方式 %s 本服务不支持, 只支持 none", method)
		}
	}

	// 没写时的默认值按 RFC 7591 §2
	grantTypes, responseTypes := []string{"authorization_code"}, []string{"code"}
	if raw, ok := fields["grant_types"]; ok && !decodeStrings(raw, &grantTypes) {
		return nil, invalid("grant_types 不是字符串数组")
	}
	if raw, ok := fields["response_types"]; ok && !decodeStrings(raw, &responseTypes) {
		return nil, invalid("response_types 不是字符串数组")
	}
	// 没写 refresh_token 的照样给续期令牌: 不认得它的客户端会忽略, 而漏写了的不必每小时重新连接一次
	if !slices.Contains(grantTypes, "authorization_code") {
		return nil, unsupported("grant_types 里没有 authorization_code")
	}
	if !slices.Contains(responseTypes, "code") {
		return nil, unsupported("response_types 里没有 code")
	}

	return &client.Client{
		ClientID:             docURL,
		ClientType:           client.TypePublic,
		Name:                 displayHost(docURL),
		ClaimedName:          name,
		RedirectURIs:         redirects,
		FromMetadataDocument: true,
	}, nil
}

// checkClaimedName 自称的名字: 非空、合法 UTF-8、不含控制字符、不超过 maxClaimedNameRunes 个字符。
// 不合格就拒绝, 不替对方截断或删字 —— 改过的名字已经不是对方写的那个了。
func checkClaimedName(name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("为空")
	}
	if !utf8.ValidString(name) {
		return errors.New("不是合法的 UTF-8")
	}
	if utf8.RuneCountInString(name) > maxClaimedNameRunes {
		return fmt.Errorf("超过 %d 个字符", maxClaimedNameRunes)
	}
	for _, r := range name {
		// 控制字符与双向文字控制符 (可把显示顺序倒过来冒充别的名字)
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return errors.New("含控制字符")
		}
	}
	return nil
}

// decodeObject 把文档解析成「键 → 原始值」: 必须恰好是一个 JSON 对象, 键不得重复, 之后不得有别的内容。
//
// 不直接解析进结构体: encoding/json 对键名不分大小写 ("CLIENT_ID" 也会填进 client_id),
// 重复的键静默取后一个。这里键名逐字比对、重复即拒绝。
func decodeObject(body []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("不是 JSON 对象")
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("键不是字符串")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("键 %q 重复", key)
		}
		fields[key] = raw
	}
	if _, err := dec.Token(); err != nil { // 收尾的 '}'
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("JSON 对象之后还有内容")
	}
	return fields, nil
}

// getString 取一个字符串字段; 缺失或类型不对返回 false。
func getString(fields map[string]json.RawMessage, key string, out *string) bool {
	raw, ok := fields[key]
	return ok && json.Unmarshal(raw, out) == nil && !bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// getStrings 取一个字符串数组字段; 缺失或类型不对返回 false。
func getStrings(fields map[string]json.RawMessage, key string, out *[]string) bool {
	raw, ok := fields[key]
	return ok && decodeStrings(raw, out)
}

// decodeStrings 原始值是字符串数组 (不收 null)。
func decodeStrings(raw json.RawMessage, out *[]string) bool {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return false
	}
	*out = list
	return true
}
