package localaccount_test

import (
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 靠过期删数据的存储 (Redis 那样) 报出它留多久。
type expiringCounters struct {
	localaccount.CounterStore
	ttl time.Duration
}

func (c expiringCounters) CounterRetention() time.Duration { return c.ttl }

type expiringEpochs struct {
	localaccount.EpochStore
	ttl time.Duration
}

func (e expiringEpochs) EpochRetention() time.Duration { return e.ttl }

// 存储的过期短于策略要的保留期: 构造即失败 (配够了照常构造)。保留期跟着策略走: 窗口调长了, 原来够的过期也不够了;
// 来源维度的封顶比账号维度高, 衰减完要更久, 也算在里面。
func TestNewAccounts_存储的过期要够长(t *testing.T) {
	cases := []struct {
		name              string
		counterTTL, epoch time.Duration
		policy            func(*localaccount.Policy)
		wantMisconfigured bool
	}{
		{"默认策略, 存储的默认过期 (48 小时、91 天)", 48 * time.Hour, 91 * 24 * time.Hour, nil, false},
		{"计数的过期短了", 47 * time.Hour, 91 * 24 * time.Hour, nil, true},
		{"纪元的过期短了", 48 * time.Hour, 90 * 24 * time.Hour, nil, true},
		{"会话总时长调长了, 纪元的默认过期不够", 48 * time.Hour, 91 * 24 * time.Hour,
			func(p *localaccount.Policy) { p.Sessions.MaxLifetime = 180 * 24 * time.Hour }, true},
		{"码的累计失败窗口调长了, 计数的默认过期不够", 48 * time.Hour, 91 * 24 * time.Hour,
			func(p *localaccount.Policy) { p.Codes.FailureWindow = 72 * time.Hour }, true},
		{"窗口都调短了: 来源维度衰减完 (60 × 5 分钟) + 1 天 = 29 小时", 28 * time.Hour, 91 * 24 * time.Hour, shortWindows, true},
		{"设备上的合计那一份调到 48 小时", 48 * time.Hour, 91 * 24 * time.Hour,
			func(p *localaccount.Policy) {
				p.Send.PerAccountOnDevicesDaily = localaccount.SendWindow{Limit: 20, Window: 48 * time.Hour}
			}, true},
		{"窗口都调短了, 计数的过期够 29 小时", 29 * time.Hour, 91 * 24 * time.Hour, shortWindows, false},
	}
	for _, c := range cases {
		_, err := tryHarness(t, func(cfg *localaccount.Config) {
			cfg.LoginCounters = expiringCounters{cfg.LoginCounters, c.counterTTL}
			cfg.Epochs = expiringEpochs{cfg.Epochs, c.epoch}
			if c.policy != nil {
				c.policy(&cfg.Policy)
			}
		})
		if got := localaccount.CodeOf(err) == localaccount.CodeMisconfigured; got != c.wantMisconfigured {
			t.Errorf("%s: 构造结果 %v", c.name, err)
		}
	}
}

func shortWindows(p *localaccount.Policy) {
	p.Codes.FailureWindow = time.Hour
	p.Send.PerAddress.Window, p.Send.PerAddressDaily.Window = time.Hour, time.Hour
	p.Send.PerSource.Window, p.Send.Global.Window = time.Hour, time.Hour
	p.Send.PerAccountOnDevicesDaily.Window = time.Hour
}
