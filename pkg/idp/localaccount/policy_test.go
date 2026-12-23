package localaccount

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount/messages"
)

// 默认值与设计稿 §3.7 的表逐项对上。
func TestDefaultPolicy_与设计的默认值一致(t *testing.T) {
	p := DefaultPolicy()
	checks := []struct {
		name string
		ok   bool
	}{
		{"口令最短 8、最长 128", p.Password.MinLength == 8 && p.Password.MaxLength == 128},
		{"常用口令表默认比对", !p.Password.AllowCommonPasswords},
		{"泄露库默认不查 (不检查的实现)", p.Password.Breach != nil && p.Password.Breach.Kind() == "noop"},
		{"泄露命中默认警告放行", !p.Password.RejectBreached},
		{"argon2id 19 MiB / t=2 / p=1", p.Password.Argon2Memory == 19*1024 && p.Password.Argon2Time == 2 && p.Password.Argon2Threads == 1},
		{"bcrypt 存量补齐到 10", p.Password.LegacyBcryptCost == 10},
		{"口令哈希排队 5 秒", p.Password.HashQueueTimeout == 5*time.Second && p.Password.HashConcurrency >= 1},
		{"登录失败: 阈值 10、封顶 20、每 5 分钟衰减 1", p.Login.Threshold == 10 && p.Login.Ceiling == 20 && p.Login.DecayInterval == 5*time.Minute},
		{"来源维度默认开", p.Login.SourceDimension == SourceDimensionOn},
		{"验证码 10 分钟、5 次", p.Codes.TTL == 10*time.Minute && p.Codes.MaxAttempts == 5},
		{"码失败跨重发累计 10 次 / 24 小时", p.Codes.FailureLimit == 10 && p.Codes.FailureWindow == 24*time.Hour},
		{"设定码 24 小时", p.Codes.SetupTTL == 24*time.Hour},
		{"地址每天合计 10 次", p.Send.PerAddressDaily.Limit == 10 && p.Send.PerAddressDaily.Window == 24*time.Hour},
		{"地址 10 分钟 3 次、间隔 60 秒", p.Send.PerAddress == SendWindow{Limit: 3, Window: 10 * time.Minute, Cooldown: time.Minute}},
		{"同一个账号在登录过的设备上每天合计 20 次", p.Send.PerAccountOnDevicesDaily == SendWindow{Limit: 20, Window: 24 * time.Hour}},
		{"来源每小时 20 次", p.Send.PerSource == SendWindow{Limit: 20, Window: time.Hour}},
		{"近期认证窗口 10 分钟", p.ReauthWindow == 10*time.Minute},
		{"流程 10 分钟", p.Flows.TTL == 10*time.Minute},
		{"会话 refresh 30 天滚动、总时长 90 天、默认无宽限", p.Sessions.RefreshTTL == 30*24*time.Hour && p.Sessions.MaxLifetime == 90*24*time.Hour && p.Sessions.RefreshReuseGrace == 0},
		{"第二因素默认由用户自己决定", p.SecondFactor == SecondFactorOptional},
		{"注册默认关闭", p.Registration == RegistrationClosed},
		{"异步投递 30 秒", p.SendTimeout == 30*time.Second},
		{"同时在投递中最多 64 封", p.SendConcurrency == 64},
		{"默认只用用户名登录且必填", slices.Equal(p.Identifiers, []IdentifierKind{IdentifierUsername}) && p.UsernameRequired},
		{"用户名 3–32", p.Username.MinLength == 3 && p.Username.MaxLength == 32},
		{"通知默认全发", len(p.Notify.Off) == 0},
	}
	for _, c := range checks {
		if !c.ok {
			t.Errorf("默认值不对: %s", c.name)
		}
	}
	if PasswordOnlyPolicy().Password.MinLength != 15 {
		t.Error("只用口令的预设最短 15")
	}
}

func TestPolicy_不合法的设置在构造时报错(t *testing.T) {
	cases := map[string]Policy{
		"口令最短低于 8":    {Password: PasswordPolicy{MinLength: 7}},
		"不可关的通知被关掉":   {Notify: NotifyPolicy{Off: []messages.Notice{messages.NoticeRecoveryCompleted}}},
		"关掉旧地址的改邮箱通知": {Notify: NotifyPolicy{Off: []messages.Notice{messages.NoticeEmailChanged}}},
		"设了口令的通知不可关":  {Notify: NotifyPolicy{Off: []messages.Notice{messages.NoticePasswordSet}}},
		"不认识的通知":      {Notify: NotifyPolicy{Off: []messages.Notice{"nope"}}},
		"只用用户名却不必填":   {Identifiers: []IdentifierKind{IdentifierUsername}},
		"空的标识清单":      {Identifiers: []IdentifierKind{}},
		"不认识的标识":      {Identifiers: []IdentifierKind{"phone"}},
		"不认识的注册方式":    {Registration: "maybe"},
		"负的宽限期":       {Sessions: SessionPolicy{RefreshReuseGrace: -time.Second}},
		"总时长短于滚动期":    {Sessions: SessionPolicy{RefreshTTL: 48 * time.Hour, MaxLifetime: 24 * time.Hour}},
		"负的近期认证窗口":    {ReauthWindow: -time.Minute},
		"不认识的来源维度设置":  {Login: LoginPolicy{SourceDimension: "maybe"}},
		"负的投递上限":      {SendConcurrency: -1},
	}
	for name, p := range cases {
		if _, err := p.resolve(); !errors.Is(err, errPolicy) {
			t.Errorf("%s: 期望策略不合法, 得到 %v", name, err)
		}
	}
	ok := Policy{Notify: NotifyPolicy{Off: []messages.Notice{messages.NoticePasswordChanged}}, Identifiers: []IdentifierKind{IdentifierEmail}}
	if _, err := ok.resolve(); err != nil {
		t.Fatalf("可关的通知可以关、只用邮箱登录可以不要用户名: %v", err)
	}
}

func TestNoticeMandatory(t *testing.T) {
	for _, n := range []messages.Notice{messages.NoticeRecoveryCompleted, messages.NoticeEmailChanged, messages.NoticePasswordSet, messages.NoticePasskeyAdded, messages.NoticeSecondFactorEnabled} {
		if !NoticeMandatory(n) {
			t.Errorf("%s 应不可关", n)
		}
	}
	for _, n := range []messages.Notice{messages.NoticePasswordChanged, messages.NoticeSetupIssued, messages.NoticeAccountDeleted} {
		if NoticeMandatory(n) {
			t.Errorf("%s 应可关", n)
		}
	}
}

func TestSendLimitsOf_负数是不生效(t *testing.T) {
	l, err := sendLimitsOf(SendPolicy{Global: SendWindow{Limit: -1}, PerSource: SendWindow{Limit: 5, Window: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	if l.Global.Limit != 0 || l.PerSource.Limit != 5 {
		t.Fatalf("得到 %+v", l)
	}
}
