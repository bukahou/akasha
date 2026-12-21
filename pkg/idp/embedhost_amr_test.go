package idp_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp"
)

// checkAMR 应用给的认证方式: 不合法的不签; 合法的照常签授权码 (amr 进 id_token 由 op 的测试与示例应用的
// 「用口令登录」黑盒套件核对)。
func (h *embeddedHost) checkAMR(t *testing.T) {
	ctx := t.Context()
	user := h.newAppUser(t, "amr")
	for name, amr := range map[string][]string{"含空格": {"pwd otp"}, "重复": {"pwd", "pwd"}, "空值": {""}} {
		handle := h.park(t, h.target.Login, "")
		if _, err := h.engine.ContinueAuthorize(ctx, handle, idp.Authenticated{UserID: user, At: time.Now(), AMR: amr}); !errors.Is(err, idp.ErrBadAMR) {
			t.Errorf("amr %s: %v, 期望 ErrBadAMR", name, err)
		}
	}
	handle := h.park(t, h.target.Login, "")
	res, err := h.engine.ContinueAuthorize(ctx, handle, idp.Authenticated{UserID: user, At: time.Now(), AMR: []string{"pwd", "mfa"}})
	if err != nil || !strings.Contains(res.RedirectURL, "code=") {
		t.Errorf("合法的 amr: %+v %v, 期望签出授权码", res, err)
	}
}
