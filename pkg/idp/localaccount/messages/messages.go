// Package messages 本地账号模块要发的信: 结构化的内容与两个封闭的枚举。库只给内容, 不投递 ——
// 投递 (SMTP、队列、短信) 是应用的 MessageSender 的事; 应用也可以只用结构化字段、完全用自己的模板。
package messages

import "time"

// Purpose 发码的用途 (封闭枚举; 字符串值稳定, 也是验证码 HMAC 输入的一部分, 改了在途的码就认不出)。
type Purpose string

const (
	// PurposeRegister 自助注册时验证邮箱
	PurposeRegister Purpose = "register"
	// PurposeRecoverPassword 找回口令
	PurposeRecoverPassword Purpose = "recover_password"
	// PurposeChangeEmail 改邮箱时验证新地址
	PurposeChangeEmail Purpose = "change_email"
	// PurposeSetupPassword 设定码 (邀请、管理员发起的重置)
	PurposeSetupPassword Purpose = "setup_password"
	// PurposeConfirmIdentity 近期认证的确认码 (发到账号已验证的邮箱)
	PurposeConfirmIdentity Purpose = "confirm_identity"
	// PurposeSignIn 邮箱验证码登录 (第二阶段; 默认关)
	PurposeSignIn Purpose = "sign_in"
)

// AllPurposes 全部用途 (模板与映射的穷举测试用)。
func AllPurposes() []Purpose {
	return []Purpose{PurposeRegister, PurposeRecoverPassword, PurposeChangeEmail, PurposeSetupPassword, PurposeConfirmIdentity, PurposeSignIn}
}

// Notice 通知的种类 (封闭枚举; 空 = 这封信是发码, 不是通知)。
type Notice string

const (
	// NoticeExistingAccount 有人用你的邮箱注册 (它已经是一个账号的邮箱)
	NoticeExistingAccount Notice = "existing_account"
	// NoticeEmailChanged 你的邮箱被改成了 Message.NewAddress (发给旧地址)
	NoticeEmailChanged Notice = "email_changed"
	// NoticePasswordChanged 口令改了
	NoticePasswordChanged Notice = "password_changed"
	// NoticePasswordSet 账号加了口令
	NoticePasswordSet Notice = "password_set"
	// NoticePasswordRemoved 账号去掉了口令
	NoticePasswordRemoved Notice = "password_removed"
	// NoticeRecoveryCompleted 找回完成
	NoticeRecoveryCompleted Notice = "recovery_completed"
	// NoticeSetupIssued 管理员发起了重置 (发了设定码)
	NoticeSetupIssued Notice = "setup_issued"
	// NoticeIdentityLinked 绑定了一个上游身份
	NoticeIdentityLinked Notice = "identity_linked"
	// NoticeIdentityUnlinked 解绑了一个上游身份
	NoticeIdentityUnlinked Notice = "identity_unlinked"
	// NoticeAccountDeleted 注销完成
	NoticeAccountDeleted Notice = "account_deleted"

	// 第二阶段的种类, 名字现在就定好。

	NoticeSecondFactorEnabled      Notice = "second_factor_enabled"
	NoticeSecondFactorDisabled     Notice = "second_factor_disabled"
	NoticeSecondFactorReset        Notice = "second_factor_reset"
	NoticeRecoveryCodesRegenerated Notice = "recovery_codes_regenerated"
	NoticePasskeyAdded             Notice = "passkey_added"
	NoticePasskeyRemoved           Notice = "passkey_removed"
)

// AllNotices 全部通知种类。
func AllNotices() []Notice {
	return []Notice{
		NoticeExistingAccount, NoticeEmailChanged, NoticePasswordChanged, NoticePasswordSet, NoticePasswordRemoved,
		NoticeRecoveryCompleted, NoticeSetupIssued, NoticeIdentityLinked, NoticeIdentityUnlinked, NoticeAccountDeleted,
		NoticeSecondFactorEnabled, NoticeSecondFactorDisabled, NoticeSecondFactorReset, NoticeRecoveryCodesRegenerated,
		NoticePasskeyAdded, NoticePasskeyRemoved,
	}
}

// ChannelEmail 目前唯一的通道 (留给以后的短信)。
const ChannelEmail = "email"

// Message 一封要投递的信。
type Message struct {
	// Purpose 这封信因为哪种流程而发 (发码时是码的用途; 通知时是触发它的流程, 可以为空)
	Purpose Purpose
	// Notice 空 = 发码; 否则是通知的种类
	Notice Notice
	// To 收件地址
	To string
	// Channel 通道, 目前只有 ChannelEmail
	Channel string
	// Code 码 (发码时)。只交给投递, 不进日志
	Code string
	// NewAddress 改邮箱时的新地址
	NewAddress string
	// ValidFor 码的有效期 (发码时; 给模板写「多久之内有效」)
	ValidFor time.Duration
	// Locale 语言 (zh-CN / ja / en)
	Locale string
	// Subject、Text、HTML 库按模板渲染好的内容; HTML 可以为空 (纯文本够用)
	Subject, Text, HTML string
}
