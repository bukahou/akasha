package localaccount

import (
	"context"
	"errors"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/account"
)

func TestNewAccounts_只给Users也能构造(t *testing.T) {
	a, err := NewAccounts(Config{Users: stubUsers{}})
	if err != nil {
		t.Fatal(err)
	}
	if a.SignIn == nil || a.StepUp == nil || a.Admin == nil || a.Deletion == nil {
		t.Fatal("门面的各组都应在")
	}
	if a.Sessions != nil {
		t.Fatal("没给 Config.Sessions 时会话这一整块应为 nil")
	}
	if a.hasher != nil || a.codes != nil || a.flows != nil {
		t.Fatal("没开的功能不该构造它的部件")
	}
	b, err := NewAccounts(Config{Users: stubUsers{}, Flows: stubFlows{}, Messages: stubSender{}})
	if err != nil || b.flows == nil {
		t.Fatalf("给了 Flows 就应构造流程状态机: %v", err)
	}
}

func TestNewAccounts_开了的功能要的东西都要给(t *testing.T) {
	pw := Policy{Password: fastPasswordPolicy()}
	full := Config{
		Users: stubUsers{}, Identifiers: stubIdentifiers{}, Passwords: stubPasswords{}, LoginCounters: stubCounters{},
		Codes: stubCodes{}, Keys: KeyRing{Codes: KeySet{Current: testCodeKey}}, Policy: pw,
	}
	if _, err := NewAccounts(full); err != nil {
		t.Fatalf("配齐了的应当能构造: %v", err)
	}
	cases := map[string]func(c *Config){
		"缺 Users":              func(c *Config) { c.Users = nil },
		"开口令却没给 Identifiers":   func(c *Config) { c.Identifiers = nil },
		"开口令却没给 LoginCounters": func(c *Config) { c.LoginCounters = nil },
		"开发码却没给密钥":             func(c *Config) { c.Keys = KeyRing{} },
		"密钥太短":                 func(c *Config) { c.Keys.Codes.Current = []byte("short") },
		"旧密钥太短":                func(c *Config) { c.Keys.Codes.Previous = [][]byte{[]byte("short")} },
		"开发码却没有计数存储":           func(c *Config) { c.LoginCounters, c.Passwords = nil, nil },
		"开放注册却没给 Creator":      func(c *Config) { c.Policy.Registration = RegistrationOpen },
		"只能管理员建号却没给 Creator":   func(c *Config) { c.Policy.Registration = RegistrationAdminOnly },
		"要验证邮箱的待办却没给 Flows":    func(c *Config) { c.Policy.RequireVerifiedEmail = true },
		"应用的待办钩子却没给 Flows": func(c *Config) {
			c.Hooks.RequiredActions = func(context.Context, *account.User, Authentication) ([]RequiredAction, error) { return nil, nil }
		},
		"必须开第二因素却没给 Flows":       func(c *Config) { c.Policy.SecondFactor = SecondFactorRequired },
		"给了 LongCodes 却没给 Codes": func(c *Config) { c.LongCodes = c.Codes; c.Codes = nil; c.Keys = KeyRing{} },
		"策略不合法 (口令最短 6)":         func(c *Config) { c.Policy.Password.MinLength = 6 },
		"登录退避参数不合法 (封顶小于阈值)":     func(c *Config) { c.Policy.Login.Ceiling = 5 },
		"发码窗口不合法 (生效的窗口时长为 0)":   func(c *Config) { c.Policy.Send.Global = SendWindow{Limit: 5} },
	}
	for name, mutate := range cases {
		c := full
		c.Keys = KeyRing{Codes: KeySet{Current: testCodeKey}}
		mutate(&c)
		if _, err := NewAccounts(c); !errors.Is(err, CodeMisconfigured) {
			t.Errorf("%s: 期望 misconfigured, 得到 %v", name, err)
		}
	}
	legacy := full
	legacy.Keys = KeyRing{Codes: KeySet{Current: []byte("pepper-of-16byte")}}
	if _, err := NewAccounts(legacy); err != nil {
		t.Fatalf("16 字节的旧 pepper 应能原样放进来: %v", err)
	}
	reg := full
	reg.Creator, reg.Policy.Registration = stubCreator{}, RegistrationOpen
	if _, err := NewAccounts(reg); err != nil {
		t.Fatalf("开放注册配齐了应当能构造: %v", err)
	}
}
