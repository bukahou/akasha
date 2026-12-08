package main

import (
	"strings"
	"testing"

	"github.com/bukahou/akasha/internal/keys"
)

// setValidEnv 一份能通过全部校验的环境 (占位值, 一眼即假)。
func setValidEnv(t *testing.T) {
	t.Helper()
	for key, value := range map[string]string{
		"AKASHA_ISSUER":               "https://akasha.example.test",
		"AKASHA_DB_DSN":               "user:password@tcp(127.0.0.1:3306)/akasha",
		"AKASHA_CLIENTS_FILE":         "./clients.yaml",
		"AKASHA_PAIRWISE_SALT":        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"AKASHA_GOOGLE_CLIENT_ID":     "placeholder-client-id",
		"AKASHA_GOOGLE_CLIENT_SECRET": "placeholder-client-secret",
		"AKASHA_PUBLIC_KEY_SOURCE":    "",
	} {
		t.Setenv(key, value)
	}
}

// TestLoadSettings_公钥集来源 不配 = 以数据库为准 (与以前相同); 三种写法都认; 写错拒绝启动
// (validate-config 与启动共用同一个函数, 所以 validate-config 也会报)。
func TestLoadSettings_公钥集来源(t *testing.T) {
	setValidEnv(t)
	t.Setenv("AKASHA_PUBLIC_KEY_SOURCE", "")
	// 空串在 env 库里等于没配, 取默认值
	s, err := loadSettings()
	if err != nil {
		t.Fatalf("合法配置被拒: %v", err)
	}
	if s.keySource != keys.SourceDatabase {
		t.Errorf("不配时是 %v, 期望 database", s.keySource)
	}

	for value, want := range map[string]keys.KeySetSource{"database": keys.SourceDatabase, "compare": keys.SourceCompare, "mounted": keys.SourceMounted} {
		t.Setenv("AKASHA_PUBLIC_KEY_SOURCE", value)
		s, err := loadSettings()
		if err != nil || s.keySource != want {
			t.Errorf("%q → %v (%v)", value, s, err)
		}
	}

	t.Setenv("AKASHA_PUBLIC_KEY_SOURCE", "file")
	if _, err := loadSettings(); err == nil || !strings.Contains(err.Error(), "AKASHA_PUBLIC_KEY_SOURCE") {
		t.Errorf("写错的取值: %v, 期望拒绝并指出变量名", err)
	}
}
