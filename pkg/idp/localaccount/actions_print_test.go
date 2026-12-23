package localaccount_test

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 待办的结果里有口令、码与设备凭据: 怎么打印、写进哪种日志都只看得到是哪一项。
func TestActionResult_打印只说是哪一项(t *testing.T) {
	for _, r := range []localaccount.ActionResult{
		localaccount.NewPassword("secret-passphrase").WithDevice("secret-device"),
		localaccount.EmailCode("secret-code").WithDevice("secret-device"),
	} {
		var log strings.Builder
		slog.New(slog.NewTextHandler(&log, nil)).Info("x", "result", r)
		slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "result", r)
		printed := []string{fmt.Sprint(r), fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", r), fmt.Sprintf("%s %q", r, r), fmt.Sprintf("%+v", []any{r}), log.String()}
		for i, p := range printed {
			if strings.Contains(p, "secret") || !strings.Contains(p, "change_password") && !strings.Contains(p, "verify_email") {
				t.Errorf("第 %d 种: %s", i+1, p)
			}
		}
	}
}
