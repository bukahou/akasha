package op

import (
	"context"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/resource"
)

// issueTokens 逐级重签的落点: 用 akasha 私钥为该用户签发令牌。
//
// 普通登录签给 client 的三 token; 带资源的授权 (res 非 nil, 已核对与 g.Resource 一致)
// 只签给那个资源用的访问令牌与 refresh (见 issueResourceTokens)。
//
// 只签, 不登记令牌: next 是要登记的 refresh 记录 (这次不签 refresh 时为 nil), 由调用方在最后一步连同作废旧凭证一起写进去
// (Grants.SettleCode、SettleRefresh)。唯一写库的是 pairwise 反查映射 —— 同一个人在同一个 client 里永远是同一条, 之后没换成也不碍事。
// scope 是这次签进令牌的范围 (g.Scope 的全部或一部分, 见 narrowScope); 续期令牌记的始终是 g.Scope。
// refresh 是这次要签的 refresh 明文。
func (s *Service) issueTokens(ctx context.Context, g tokenGrant, scope string, res *resource.Resource, refresh string) (ts *TokenSet, next *RefreshToken, err error) {
	userID, clientID := g.UserID, g.ClientID
	u, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	// 封禁用户拿旧 refresh 来刷新时会走到这里。必须是 400 invalid_grant:
	// 返 500 会让 RP 判定为"akasha 故障"而重试, 正确行为是把用户踢去重新登录。
	if !u.Usable() {
		return nil, nil, ErrUserUnavailable
	}

	// internal_id 缺失说明这行是 pairwise 改造前的历史数据 —— 宁可拒绝签发,
	// 也不能退回用 u.ID 当 sub (那会让下游把不同的人认成同一个)。
	if u.InternalID == "" {
		return nil, nil, errors.New("用户缺少 internal_id, 无法计算 pairwise sub")
	}
	if g.Resource != resourceURI(res) {
		// 调用方漏了核对; 签错 aud 比不签更糟
		return nil, nil, errors.New("签发依据的资源与传入的资源不一致")
	}
	if res != nil {
		return s.issueResourceTokens(g, scope, u, res, refresh)
	}

	now := time.Now()
	issued := g
	issued.Scope = scope
	// 登录时 sector 就是这个 client
	sub := PairwiseSub(clientID, u.InternalID, s.pairwiseSalt)
	// 登记反查映射: sub 是单向哈希, /userinfo 拿到它无法反推用户。
	// 失败不阻断签发 —— 登录比 userinfo 重要, 下次签发会再补一次。
	if err := s.subs.RecordPairwiseSub(ctx, clientID, sub, u.ID); err != nil {
		s.log().ErrorContext(ctx, "登记 pairwise 映射失败, userinfo 将无法反查", "err", err, "client_id", clientID)
	}

	// ⚠️ 这里【绝不能】出现 u.ID 或 u.InternalID —— 下游一旦拿到跨 client 相同的标识,
	// pairwise 立刻破功 (两个应用一比对就知道是同一个人)。sub 是唯一的身份标识。
	//
	// aud 【不在】公共部分: 两张票的受众本来就不是同一个 (见各自的组装函数)。
	base := jwt.MapClaims{
		"iss": s.issuer,
		"sub": sub,
		"iat": now.Unix(),
	}

	// access_token 先签 —— id_token 的 at_hash 要拿它的字符串来算, 顺序不能反
	jti, err := randomOpaque()
	if err != nil {
		return nil, nil, err
	}
	accessToken, err := s.signer.SignClaims(typAccessToken,
		accessTokenClaims(base, issued, s.issuer, jti, now.Add(s.ttl.AccessToken)))
	if err != nil {
		return nil, nil, err
	}

	idClaims := idTokenClaims(base, u, issued, now.Add(s.ttl.IDToken))
	// at_hash 是唯一无法在纯函数里算出的 claim —— 它依赖已签好的 access_token 字符串,
	// 所以只能留在这里。其余 id_token claims 全在 idTokenClaims 内。
	// 作用: 让 RP 验证"这两张票是同一次签发的"; 缺它时 AppAuth-iOS / Nimbus
	// 等严格实现会直接判 id_token 非法。
	idClaims["at_hash"] = accessTokenHash(accessToken)

	// 续期时明说了不要 openid 的, 只要访问令牌
	var idToken string
	if hasScope(scope, "openid") {
		if idToken, err = s.signer.SignClaims(typIDToken, idClaims); err != nil {
			return nil, nil, err
		}
	}

	ts = &TokenSet{
		IDToken:     idToken,
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int64(s.ttl.AccessToken.Seconds()),
		Scope:       scope,
		issued:      issuedGrant{userID: u.ID, clientID: g.ClientID, scope: scope},
	}
	// refresh 只发给申请了 offline_access 的授权 (OIDC Core §11)。刷新时 scope 原样继承,
	// 所以一条链一旦开始, 滚动时照样续发。
	if hasScope(g.Scope, scopeOfflineAccess) {
		if next, err = s.nextRefresh(g, refresh, now); err != nil {
			return nil, nil, err
		}
		ts.RefreshToken = refresh
	}
	return ts, next, nil
}

// issueResourceTokens 给资源的授权: 访问令牌 + refresh, 不签 id_token。
//
//   - sub 按资源登记的 sector 算 (= 那个应用登录客户端的 client_id), 与这个人登录
//     该应用时拿到的 sub 相同; 不写 pairwise_subs —— /userinfo 不认这种令牌 (aud 不是 issuer)
//   - aud 是资源地址, 时长按资源登记; 令牌里没有任何用户资料
//   - 范围按资源现在的登记收窄一次 (登记里删掉的范围不再签进去), 响应里回实际给的范围。收窄到一项都不剩时不签,
//     返回 ErrScopeUnregistered: 没有范围的令牌说的是「整个资源」, 只有授权时与现在都不分范围的资源才签得出来
//   - refresh 一律签, 不要求 offline_access: 外部程序代用户长期调接口, 本来就要续期
func (s *Service) issueResourceTokens(g tokenGrant, scope string, u *account.User, res *resource.Resource, refresh string) (*TokenSet, *RefreshToken, error) {
	now := time.Now()
	issued := g
	issued.Scope = res.RetainScope(scope)
	if issued.Scope == "" && (g.Scope != "" || len(res.Scopes) > 0) {
		return nil, nil, ErrScopeUnregistered
	}
	g.Scope = res.RetainScope(g.Scope)
	base := jwt.MapClaims{
		"iss": s.issuer,
		"sub": PairwiseSub(res.Sector, u.InternalID, s.pairwiseSalt),
		"iat": now.Unix(),
	}
	jti, err := randomOpaque()
	if err != nil {
		return nil, nil, err
	}
	accessToken, err := s.signer.SignClaims(typAccessToken,
		accessTokenClaims(base, issued, res.URI, jti, now.Add(res.AccessTokenTTL)))
	if err != nil {
		return nil, nil, err
	}
	next, err := s.nextRefresh(g, refresh, now)
	if err != nil {
		return nil, nil, err
	}
	ts := &TokenSet{
		AccessToken:  accessToken,
		RefreshToken: refresh,
		TokenType:    "Bearer",
		ExpiresIn:    int64(res.AccessTokenTTL.Seconds()),
		Scope:        issued.Scope,
		issued:       issuedGrant{userID: u.ID, clientID: g.ClientID, resource: res.URI, scope: issued.Scope},
	}
	return ts, next, nil
}

// nextRefresh 明文是 refresh 的那一张要登记的记录。
func (s *Service) nextRefresh(g tokenGrant, refresh string, now time.Time) (*RefreshToken, error) {
	if g.FamilyStartedAt == nil {
		// 起始时间未知的链在刷新核对时已被拒, 走到这里说明调用方漏填了
		return nil, errors.New("refresh 令牌链缺少起始时间")
	}
	// 单张的有效期不越过整条链的总寿命: 到点的链在存储层就已是"过期"
	expiresAt := now.Add(s.ttl.Refresh)
	if end := g.FamilyStartedAt.Add(s.ttl.RefreshMaxLifetime); end.Before(expiresAt) {
		expiresAt = end
	}
	return &RefreshToken{
		TokenHash: HashOpaque(refresh),
		FamilyID:  g.FamilyID,
		UserID:    g.UserID,
		ClientID:  g.ClientID,
		// scope 必须落库: refresh token 是不透明串, 本身携带不了任何信息。
		// 不存的话, 滚动刷新时就不知道原始授权范围了 —— 结果是首次登录按 scope
		// 分发、刷新一次退化成全发, 比不做分发更糟 (行为不一致且无人察觉)
		Scope:           g.Scope,
		AuthTime:        g.AuthTime,
		FamilyStartedAt: g.FamilyStartedAt,
		ExpiresAt:       expiresAt,
		Resource:        g.Resource,
	}, nil
}
