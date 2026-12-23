package mcpaccess

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// Call 一条 JSON-RPC 消息要做什么。
type Call struct {
	// Method 消息的 method, 如 "tools/call"
	Method string
	// Name 具体是哪一个: tools/call 与 prompts/get 的 params.name, resources/read、resources/subscribe 与
	// resources/unsubscribe 的 params.uri; 其余的方法为空
	Name string
}

// noCall 没有 method 的消息: 程序对服务端的回答。
var noCall = Call{}

// # 为什么看正文, 不看 Mcp-Method 与 Mcp-Name 两个请求头
//
// 两个头说的是正文里已经有的事。旧版协议的程序不发它们; 它们也可以和正文不一致, 而执行时看的是正文 —— 官方开发包只对
// 新版协议的请求核对两者一致, 旧版的不看。按头放行, 就能拿着「读」的名义去「改」。
//
// 同一份正文, 下游的解析可能取到另一个值 (键重复时取第一个还是最后一个、键认不认大小写、后面跟着别的东西管不管)。
// 所以看不准的一律当成看不懂, 不交给下游去猜。

var errUnreadableCall = errors.New("不是看得懂的 JSON-RPC 消息")

// parseCalls 正文里的消息, 一条或一批。
func parseCalls(body []byte) ([]Call, error) {
	if !utf8.Valid(body) || !json.Valid(body) {
		return nil, errUnreadableCall
	}
	var messages []json.RawMessage // 从空的开始: 里面已经有 body 的话, 解析会写回它底下的那块内存
	if bytes.TrimLeft(body, " \t\r\n")[0] != '[' {
		messages = append(messages, body)
	} else if err := json.Unmarshal(body, &messages); err != nil {
		return nil, errUnreadableCall
	}
	calls := make([]Call, 0, len(messages))
	for _, message := range messages {
		call, err := parseCall(message)
		if err != nil {
			return nil, err
		}
		calls = append(calls, call)
	}
	return calls, nil
}

func parseCall(message json.RawMessage) (Call, error) {
	top, err := members(message, "method", "params")
	if err != nil {
		return Call{}, err
	}
	var call Call
	if call.Method, err = stringOf(top["method"]); err != nil {
		return Call{}, err
	}
	var key string
	switch call.Method {
	case "tools/call", "prompts/get":
		key = "name"
	case "resources/read", "resources/subscribe", "resources/unsubscribe":
		key = "uri"
	default:
		return call, nil
	}
	if top["params"] == nil {
		return call, nil
	}
	params, err := members(top["params"], key)
	if err != nil {
		return Call{}, err
	}
	call.Name, err = stringOf(params[key])
	return call, err
}

// members 一个 JSON 对象里叫 names 的成员。不是对象、同一个键出现两次、或有键只差大小写时返回错误。
func members(object json.RawMessage, names ...string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(object))
	if open, err := dec.Token(); err != nil || open != json.Delim('{') {
		return nil, errUnreadableCall
	}
	found := map[string]json.RawMessage{}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return nil, errUnreadableCall
		}
		key, _ := token.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, errUnreadableCall
		}
		for _, name := range names {
			if !strings.EqualFold(key, name) {
				continue
			}
			if key != name || found[name] != nil {
				return nil, errUnreadableCall
			}
			found[name] = value
		}
	}
	return found, nil
}

// stringOf 一个字符串成员; 没有这个成员 = 空串。
func stringOf(value json.RawMessage) (string, error) {
	if value == nil {
		return "", nil
	}
	var s *string
	if err := json.Unmarshal(value, &s); err != nil || s == nil {
		return "", errUnreadableCall
	}
	return *s, nil
}
