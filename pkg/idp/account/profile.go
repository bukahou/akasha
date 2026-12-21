package account

import "context"

// Profile users 表里随上游变化的资料。用户名不在其中: 它只在建号时生成一次。
type Profile struct {
	Email         string // 空 = 没有 (库里存 NULL)
	EmailVerified bool
	Name          string
	AvatarURL     string
}

// profileFrom 上游断言 → 写进 users 的资料。建号与之后每次登录用这同一个规则:
// 资料等于这次上游给的; 上游没给名字时用用户名 (展示名不能是空的), 其余没给的就是空。
func profileFrom(id UpstreamIdentity, username string) Profile {
	name := id.Name
	if name == "" {
		name = username
	}
	return Profile{Email: id.Email, EmailVerified: id.EmailVerified, Name: name, AvatarURL: id.AvatarURL}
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
//
// 有本地登录方式的账号 (用法 ③, 经 Policy.Local 问到) 不覆盖邮箱: 那是本应用验证过、找回口令要用的地址,
// 上游给的只是上游的说法。名字与头像上游给了照常刷新; 没给的不清空 (那是本应用里设的, 上游没要 profile 范围或用户在
// 上游没填, 不等于要清掉)。数不清有没有本地方式时也按有 (宁可资料晚一次更新)。
func (s *Service) loadActiveUserWithProfile(ctx context.Context, userID UserID, id UpstreamIdentity) (*User, error) {
	u, err := s.loadActiveUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	p := profileFrom(id, u.Username)
	if s.hasLocalMethods(ctx, u.ID, id.Provider) {
		p.Email, p.EmailVerified = u.Email, u.EmailVerified
		if id.Name == "" {
			p.Name = u.Name
		}
		if id.AvatarURL == "" {
			p.AvatarURL = u.AvatarURL
		}
	}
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

// hasLocalMethods 这个账号有本地登录方式 (口令等): 上游登录不覆盖它的邮箱, 上游没给的名字与头像不清空。
// 没有本地账号模块 (托管形、用法 ②) 时 false。
func (s *Service) hasLocalMethods(ctx context.Context, userID UserID, provider string) bool {
	count := s.policy.Local.SignInMethods
	if count == nil {
		return false
	}
	n, err := count(ctx, userID)
	if err != nil {
		s.log().WarnContext(ctx, "数不清账号有没有本地登录方式, 这次不覆盖邮箱 (上游没给的名字与头像也不清空)", "event", eventLocalMethodsUnknown, "provider", provider, "err", err)
		return true
	}
	return n > 0
}
