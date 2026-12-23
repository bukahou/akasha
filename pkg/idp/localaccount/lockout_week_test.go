package localaccount_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bukahou/akasha/pkg/idp/localaccount"
)

// 对方知道登录名与邮箱, 连着 7 天: 账号维度一直打满, 发信名额一有就用光, 6 位码一发就试废。

type siege struct {
	*harness
	password string
	tick     int
	// register 对方不替他申请找回 (那会让信箱里多一个能用的链接), 改拿他的邮箱去注册, 用光那边的名额
	register bool
}

// attack 对方在这五分钟里做的: 总在本人之前动手, 每次换一个来源。
func (s *siege) attack() {
	s.from(fmt.Sprintf("198.51.100.%d", s.tick%250), func() {
		wrong := 1
		if s.tick%12 == 0 {
			wrong = s.a.ThrottleRules().Ceiling
		}
		for range wrong {
			_, _ = s.signIn("alice", "wrong passphrase")
		}
		if s.register {
			_ = s.harness.register("zed", aliceMail)
		} else {
			_ = s.startOn("", aliceMail)
		}
		s.wait()
		for range s.a.Policy().Codes.MaxAttempts {
			_, _ = s.recover(aliceMail, "000000", strongPassword)
		}
	})
}

// week 跑 7 天, 每五分钟对方先动手; 每小时的第 35 分钟轮到本人 (第一个小时不算: 对方还没堵满)。
func (s *siege) week(owner func(hour int)) {
	for s.tick = 0; s.tick < 7*24*12; s.tick++ {
		s.attack()
		if hour := s.tick / 12; s.tick%12 == 7 && hour > 0 {
			owner(hour)
			s.wait()
		}
		s.clk.advance(5 * time.Minute)
	}
}

func newSiege(t *testing.T, mutate ...func(c *localaccount.Config)) *siege {
	h := newHarness(t, mutate...)
	h.user("alice", aliceMail, strongPassword)
	return &siege{harness: h, password: strongPassword}
}

func (s *siege) nextPassword(hour int) string {
	return fmt.Sprintf("the owner's passphrase no. %d", hour)
}

// 登录过的设备: 每小时都登得进; 每天走一次找回也走得通。
func TestLockout_七天里登录过的设备(t *testing.T) {
	s := newSiege(t, withDevices, withLinks)
	held := s.device("alice", s.password)
	logins, recoveries := 0, 0
	s.week(func(hour int) {
		step, err := s.signInOn(held, "alice", s.password)
		if err != nil {
			t.Fatalf("第 %d 小时登录: %v", hour, err)
		}
		held, logins = step.Device, logins+1
		if hour%24 != 5 {
			return
		}
		if err := s.startOn(held, aliceMail); err != nil {
			t.Fatalf("第 %d 小时申请找回: %v", hour, err)
		}
		next := s.nextPassword(hour)
		if step, err = s.recoverOn(held, aliceMail, s.codeFor(aliceMail), next); err != nil {
			t.Fatalf("第 %d 小时完成找回: %v", hour, err)
		}
		held, s.password, recoveries = step.Device, next, recoveries+1
	})
	if logins != 7*24-1 || recoveries != 7 {
		t.Errorf("登录 %d 次, 找回 %d 次", logins, recoveries)
	}
}

// 新设备 (没有凭据): 直接登录被限。对方替他申请找回的, 自己再申请就被限, 凭信箱里对方替他要来的链接; 对方拿他的邮箱去注册的,
// 自己申请得到。两种打法下每天都换得了口令、登得进去。
func TestLockout_七天里的新设备(t *testing.T) {
	for name, register := range map[string]bool{"对方替他申请找回": false, "对方拿他的邮箱去注册": true} {
		t.Run(name, func(t *testing.T) { newDeviceUnderSiege(t, register) })
	}
}

func newDeviceUnderSiege(t *testing.T, register bool) {
	s := newSiege(t, withDevices, withLinks)
	s.register = register
	done := 0
	s.week(func(hour int) {
		if day := hour / 24; hour%24 != 1+(day*5)%23 {
			return
		}
		_, err := s.signIn("alice", s.password)
		wantCode(t, err, localaccount.CodeThrottled)
		if err := s.startOn("", aliceMail); (err == nil) != register {
			t.Fatalf("第 %d 小时申请找回: %v", hour, err)
		}
		s.wait()
		next := s.nextPassword(hour)
		step, err := s.recoverByLink(linkToken(t, s.lastRecovery()), next)
		if err != nil {
			t.Fatalf("第 %d 小时凭链接换口令: %v", hour, err)
		}
		if _, err := s.signInOn(step.Device, "alice", next); err != nil {
			t.Fatalf("第 %d 小时换完之后登录: %v", hour, err)
		}
		s.password, done = next, done+1
	})
	if done != 7 {
		t.Errorf("换了 %d 次", done)
	}
}

// 对照: 没给 Keys.Devices、没配链接, 同样的 7 天里, 本人每小时试一次登录与找回, 一次都不成。
func TestLockout_七天的对照(t *testing.T) {
	s := newSiege(t)
	tries := 0
	s.week(func(hour int) {
		tries++
		if _, err := s.signIn("alice", s.password); err == nil {
			t.Errorf("第 %d 小时登录成了", hour)
		}
		if err := s.a.Recovery.Start(context.Background(), localaccount.RecoveryStart{Address: aliceMail}); err == nil {
			if _, err := s.recover(aliceMail, s.codeFor(aliceMail), s.nextPassword(hour)); err == nil {
				t.Errorf("第 %d 小时找回成了", hour)
			}
		}
	})
	if tries != 7*24-1 {
		t.Errorf("只试了 %d 次", tries)
	}
}
