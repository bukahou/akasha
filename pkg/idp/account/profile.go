package account

import (
	"context"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Profile users 表里随上游变化的资料。用户名不在其中: 它只在建号时生成一次。
type Profile struct {
	Email         string // 空 = 没有 (库里存 NULL)
	EmailVerified bool
	Name          string
	AvatarURL     string
}

// 写进存储的资料最长多少个字 (Unicode 码点, 与 VARCHAR(n) 的 n 同一个数法)。存储的列至少要有这么宽 (见 Store)。
const (
	MaxEmailLength     = 255
	MaxNameLength      = 128
	MaxAvatarURLLength = 500
)

// upstreamProfile 这次上游给的资料, 收拾成放得进存储的样子。dropped 记着哪些给了、却用不了 (放不下, 或不是能当头像
// 用的网址): 建号时当没给, 老用户留着原来的值。
//
// 这些只用来展示, 上游给什么用户自己也改不了, 不该因为它放不下就登录不了。
type upstreamProfile struct {
	Profile
	emailDropped, nameDropped, avatarDropped bool
	// incomplete 这次没取全 (UpstreamIdentity.ProfileIncomplete): 空着的不是上游没有, 是这次不知道
	incomplete bool
}

// keepEmail、keepName、keepAvatar 老用户的这一项留着原来的值: 给了却用不了, 或这次没取到。
func (p upstreamProfile) keepEmail() bool { return p.emailDropped || p.incomplete && p.Email == "" }
func (p upstreamProfile) keepName() bool  { return p.nameDropped || p.incomplete && p.Name == "" }
func (p upstreamProfile) keepAvatar() bool {
	return p.avatarDropped || p.incomplete && p.AvatarURL == ""
}

func cleanUpstreamProfile(id UpstreamIdentity) upstreamProfile {
	p := upstreamProfile{Profile: Profile{Email: id.Email, EmailVerified: id.EmailVerified, Name: cleanName(id.Name), AvatarURL: id.AvatarURL},
		incomplete: id.ProfileIncomplete}
	p.nameDropped = p.Name == "" && id.Name != ""
	if utf8.RuneCountInString(id.Email) > MaxEmailLength {
		p.Email, p.EmailVerified, p.emailDropped = "", false, true
	}
	if id.AvatarURL != "" && !usableAvatarURL(id.AvatarURL) {
		p.AvatarURL, p.avatarDropped = "", true
	}
	return p
}

// logUnusable 上游给了、却用不了的资料留一条痕 (只有列名, 没有值): 用户看到的头像或邮箱是空的、旧的, 靠它查得出原因。
func (s *Service) logUnusable(ctx context.Context, p upstreamProfile, provider string) {
	var fields []string
	for _, f := range []struct {
		dropped bool
		name    string
	}{{p.emailDropped, "email"}, {p.nameDropped, "name"}, {p.avatarDropped, "avatar_url"}} {
		if f.dropped {
			fields = append(fields, f.name)
		}
	}
	if len(fields) > 0 {
		s.log().InfoContext(ctx, "上游给的资料用不了, 当没给", "event", eventProfileUnusable, "provider", provider, "fields", fields)
	}
}

// zeroWidthJoiner 把前后两个字连成一个 (多个人物组成的表情); 截断之后留在末尾没有意义。
const zeroWidthJoiner = "\u200d"

// cleanName 去掉控制字符, 按字截到 MaxNameLength。
func cleanName(name string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(name, ""))
	if utf8.RuneCountInString(cleaned) <= MaxNameLength {
		return cleaned
	}
	return strings.TrimRight(string([]rune(cleaned)[:MaxNameLength]), zeroWidthJoiner)
}

// usableAvatarURL 放得下的 http(s) 绝对地址。
func usableAvatarURL(raw string) bool {
	if utf8.RuneCountInString(raw) > MaxAvatarURLLength {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// withFallbackName 没有名字时用用户名 (没有用户名的账号, 名字就是空)。
func (p Profile) withFallbackName(username string) Profile {
	if p.Name == "" {
		p.Name = username
	}
	return p
}

// newProfile 新账号的资料: 等于这次上游给的 (p; 用不了的已当没给); 没有名字时用用户名。
func newProfile(p upstreamProfile, username string) Profile { return p.withFallbackName(username) }

// refreshedProfile 老用户再登录之后的资料: 与建号同一个规则 (没给的就是空, 名字退回用户名), 只有给了却用不了的、
// 这次没取到的留着原来的值。
func refreshedProfile(u *User, given upstreamProfile) Profile {
	p := given.withFallbackName(u.Username)
	if given.keepEmail() {
		p.Email, p.EmailVerified = u.Email, u.EmailVerified
	}
	if given.keepName() {
		p.Name = u.Name
	}
	if given.keepAvatar() {
		p.AvatarURL = u.AvatarURL
	}
	return p
}

// changedProfileFields 与 u 现在的资料相比, p 里不同的列名 (留痕用, 不带值)。
func changedProfileFields(u *User, p Profile) []string {
	var changed []string
	if u.Email != p.Email {
		changed = append(changed, "email")
	}
	if u.EmailVerified != p.EmailVerified {
		changed = append(changed, "email_verified")
	}
	if u.Name != p.Name {
		changed = append(changed, "name")
	}
	if u.AvatarURL != p.AvatarURL {
		changed = append(changed, "avatar_url")
	}
	return changed
}

// loadActiveUserWithProfile 取用户、校验可用性, 再用这次上游给的资料刷新 (有变化才写)。
//
// 刷新失败不让这次登录失败: 身份已经确认, 资料晚一次更新的代价远小于登不进去。
// 失败留痕, 返回的是库里原来的资料, 下次登录再试。
func (s *Service) loadActiveUserWithProfile(ctx context.Context, userID UserID, id UpstreamIdentity) (*User, error) {
	u, err := s.loadActiveUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	given := cleanUpstreamProfile(id)
	s.logUnusable(ctx, given, id.Provider)
	p := refreshedProfile(u, given)
	changed := changedProfileFields(u, p)
	if len(changed) == 0 {
		return u, nil
	}
	if err := s.repo.UpdateProfile(ctx, u.ID, p); err != nil {
		s.log().ErrorContext(ctx, "刷新上游资料失败, 沿用旧资料", "event", eventProfileUpdateFailed, "provider", id.Provider, "err", err)
		return u, nil
	}
	s.log().InfoContext(ctx, "上游资料已更新", "event", eventProfileUpdated, "provider", id.Provider, "fields", changed)
	u.Email, u.EmailVerified, u.Name, u.AvatarURL = p.Email, p.EmailVerified, p.Name, p.AvatarURL
	return u, nil
}
