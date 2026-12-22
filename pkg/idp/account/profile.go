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
// 资料等于这次上游给的; 上游没给名字时用用户名 (没有用户名的账号, 名字就是空), 其余没给的就是空。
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
func (s *Service) loadActiveUserWithProfile(ctx context.Context, userID UserID, id UpstreamIdentity) (*User, error) {
	u, err := s.loadActiveUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	p := profileFrom(id, u.Username)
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
