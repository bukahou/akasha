package localaccount

import (
	"strings"
	"testing"
)

// 码的附带数据最长多少写在存储接口的说明里 (应用按它定列宽): 往里加东西时要一起改那个数。
func TestCodePayload_最长多少(t *testing.T) {
	mark := passwordMark("$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g")
	if mark == "" {
		t.Fatal("这串应当认得出 (这条测试的前提)")
	}
	address := strings.Repeat("a", maxEmailBytes)
	longest := len(recoveryPayload(mark, address))
	for _, reason := range []SetupReason{SetupInvite, SetupReset} {
		longest = max(longest, len(setupPayload(reason, mark, address)))
	}
	if longest != MaxCodePayloadBytes {
		t.Fatalf("附带数据最长 %d 字节, 接口的说明写的是 %d", longest, MaxCodePayloadBytes)
	}
}
