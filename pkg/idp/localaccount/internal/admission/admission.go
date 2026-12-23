// Package admission 准入: 本地注册与上游首次建号共用的「这个人准不准建号」。
//
// 匹配只支持精确的邮箱域名, 与「全放行 / 全拒绝」两种显式选择: 匹配器是安全缺陷的产地,
// 要更复杂的规则, 应用写自己的 Admission 实现。
package admission

import (
	"context"
	"errors"
	"strings"
)

// ErrDenied 准入拒绝。
var ErrDenied = errors.New("准入拒绝")

// Request 准入判定的输入: 只带两条入口都有的东西 (不依赖验证码、发信这类注册特有的上下文,
// 否则上游首登那条路走不通)。
type Request struct {
	// Email 本地注册时是用户填的; 上游首登时是上游给的 (可能为空)。
	Email string
	// Provider 空串 = 本地注册; 否则是上游名。
	Provider string
	// Subject 上游首登时上游给的编号; 本地注册为空。
	Subject string
}

// Admission 准入判定; 返回 nil 表示放行。
type Admission interface {
	Admit(ctx context.Context, req Request) error
}

// All 显式选择「谁都能注册」。它必须存在: 只给白名单的话, 本来就开放的部署会被迫写一条通配,
// 而一条通配在配置里长得像一条真白名单。
func All() Admission { return admitAll{} }

type admitAll struct{}

func (admitAll) Admit(context.Context, Request) error { return nil }

// None 拒绝一切, 等价于注册关闭。
func None() Admission { return admitNone{} }

type admitNone struct{}

func (admitNone) Admit(context.Context, Request) error { return ErrDenied }

// EmailDomains 只放行邮箱域名命中名单的请求 (大小写不敏感)。空名单 = 拒绝所有:
// 空集合上的「命中」永远为假, 把它解释成放行会让「配置写漏了」变成「门大开着」。
func EmailDomains(domains ...string) Admission {
	norm := make([]string, 0, len(domains))
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d), "@")))
		if d != "" {
			norm = append(norm, d)
		}
	}
	return admitDomains{domains: norm}
}

type admitDomains struct{ domains []string }

func (a admitDomains) Admit(_ context.Context, req Request) error {
	at := strings.LastIndex(req.Email, "@")
	if at < 0 {
		return ErrDenied
	}
	got := strings.ToLower(req.Email[at+1:])
	for _, d := range a.domains {
		if got == d {
			return nil
		}
	}
	return ErrDenied
}
