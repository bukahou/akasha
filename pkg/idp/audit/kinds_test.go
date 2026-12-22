package audit

import (
	"slices"
	"testing"
)

// 迁来的事件的名字是外部告警规则的匹配键: 改名不会让任何别的测试变红、编译照过、日志照发,
// 只是那条规则永远不再命中。所以在这里把值本身写死一份。要换语义请加新的种类, 不要改这里。
func TestKinds_迁来的旧名不变(t *testing.T) {
	frozen := map[Kind]string{
		LoginAllowed:                      "login.allowed",
		LoginDenied:                       "login.denied",
		LoginLocked:                       "login.locked",
		LoginIPBlocked:                    "login.ip_blocked",
		LoginIPSourceUnavailable:          "login.ip_source_unavailable",
		LoginIPStoreUnavailable:           "login.ip_store_unavailable",
		LoginAccountStoreUnavailable:      "login.account_store_unavailable",
		SessionReplayDetected:             "session.replay_detected",
		SessionRefreshRejected:            "session.refresh_rejected",
		SessionAccountInactive:            "session.account_inactive",
		SessionRevocationCheckUnavailable: "session.revocation_check_unavailable",
		SessionRevocationWriteFailed:      "session.revocation_write_failed",
		PasswordBreached:                  "password.breached",
		PasswordBreachCheckUnavailable:    "password.breach_check_unavailable",
		PasswordChanged:                   "password.changed",
		PasswordInitialized:               "password.initialized",
		PasswordRevokeFailed:              "password.revoke_failed",
		PasswordReset:                     "password.reset",
		VerificationThrottled:             "verification.throttled",
		VerificationThrottleUnavailable:   "verification.throttle_unavailable",
		VerificationIPUnavailable:         "verification.ip_unavailable",
		VerificationSendFailed:            "verification.send_failed",
		VerificationCodeMismatch:          "verification.code_mismatch",
		VerificationExhausted:             "verification.exhausted",
		VerificationConsumeFailed:         "verification.consume_failed",
		AccountRegistered:                 "account.registered",
		RecoveryAddressChanged:            "recovery.address_changed",
		EmailChanged:                      "email.changed",
		EmailNotifyFailed:                 "email.notify_failed",
	}
	if len(frozen) != 29 {
		t.Fatalf("迁来的旧名应有 29 个 (原来 31 个, 两个不再发出的已去掉), 这里列了 %d 个", len(frozen))
	}
	for k, want := range frozen {
		if string(k) != want {
			t.Errorf("事件名被改成了 %q (原 %q): 外部告警规则会静默失效", string(k), want)
		}
	}
	all := map[Kind]bool{}
	for _, k := range AllKinds() {
		all[k] = true
	}
	for k := range frozen {
		if !all[k] {
			t.Errorf("%s 不在 AllKinds 里", k)
		}
	}
}

// 新起的名字同样是告警规则与文档里的匹配键。
func TestKinds_旧凭证被拒的名字(t *testing.T) {
	if got := string(PasswordStaleCredentialRejected); got != "password.stale_credential_rejected" {
		t.Errorf("事件名 %q", got)
	}
	if !slices.Contains(AllKinds(), PasswordStaleCredentialRejected) {
		t.Error("不在 AllKinds 里")
	}
}

func TestAllKinds_不重复且都有名字(t *testing.T) {
	seen := map[Kind]bool{}
	for _, k := range AllKinds() {
		if k == "" || seen[k] {
			t.Errorf("重复或为空: %q", k)
		}
		seen[k] = true
	}
}

func TestKinds_Degraded(t *testing.T) {
	degraded := map[Kind]bool{
		LoginIPSourceUnavailable: true, LoginIPStoreUnavailable: true, LoginAccountStoreUnavailable: true,
		SessionRevocationCheckUnavailable: true, SessionRevocationWriteFailed: true,
		PasswordBreachCheckUnavailable: true, PasswordLegacyCostAboveTarget: true,
		VerificationThrottleUnavailable: true, VerificationIPUnavailable: true, RecoveryLinkInvalid: true,
		ChallengeUnavailable: true, BackgroundTaskPanicked: true,
	}
	for _, k := range AllKinds() {
		if got := k.Degraded(); got != degraded[k] {
			t.Errorf("%s.Degraded() = %v, 期望 %v", k, got, degraded[k])
		}
	}
	// 防护正在生效的不算降级
	for _, k := range []Kind{LoginIPBlocked, LoginLocked, SessionReplayDetected, VerificationThrottled, PasswordStaleCredentialRejected} {
		if k.Degraded() {
			t.Errorf("%s 是防护在生效, 不是降级", k)
		}
	}
}
