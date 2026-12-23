package op

import (
	"strings"
	"testing"
	"time"
)

func TestTTLConfig_边界(t *testing.T) {
	good := TTLConfig{IDToken: time.Second, AccessToken: 24 * time.Hour, Refresh: 90 * 24 * time.Hour, AuthCode: 10 * time.Minute, RefreshMaxLifetime: 365 * 24 * time.Hour}
	if err := good.Validate(); err != nil {
		t.Fatalf("正好在边界上: %v", err)
	}
	for name, change := range map[string]func(*TTLConfig){
		"IDToken 不到 1 秒":        func(c *TTLConfig) { c.IDToken = time.Second - 1 },
		"AccessToken 太长":        func(c *TTLConfig) { c.AccessToken = 24*time.Hour + 1 },
		"AccessToken 不到 1 秒":    func(c *TTLConfig) { c.AccessToken = time.Millisecond },
		"Refresh 没给":            func(c *TTLConfig) { c.Refresh = 0 },
		"AuthCode 太长":           func(c *TTLConfig) { c.AuthCode = 10*time.Minute + 1 },
		"AuthCode 是负的":          func(c *TTLConfig) { c.AuthCode = -time.Minute },
		"RefreshMaxLifetime 没给": func(c *TTLConfig) { c.RefreshMaxLifetime = 0 },
	} {
		c := good
		change(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), strings.Fields(name)[0]) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
