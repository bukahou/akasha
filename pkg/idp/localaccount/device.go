package localaccount

import (
	"context"
	"log/slog"
	"time"

	"github.com/bukahou/akasha/pkg/idp/account"
	"github.com/bukahou/akasha/pkg/idp/localaccount/internal/device"
)

// DeviceCredentials 登录过的设备的凭据: 应用替库存在那台设备上的一段文字 (给了 Keys.Devices 才有)。登录走完时 Step.Device 给出
// 新的整段, 应用照存; 之后的登录、注册、找回、凭设定码设口令原样带上, 没有就空着。库不碰 cookie。
//
// 它要解决的: 知道登录名的人不停输错, 能让账号维度一直处于退避中, 本人用对的口令也登不进来。带着签给这个账号的有效凭据来的,
// 输错的次数记在这台设备自己的键上 (门槛、退避相同), 不看账号维度与来源维度; 找回的发信名额、待用的码、试错次数同样单独一份
// (同一个账号的几台设备申请找回, 每天合计另有上限: Policy.Send.PerAccountOnDevicesDaily)。
//
// 它不能代替口令, 丢了也不泄露什么 (里面没有用户编号, 拿到它的人只多出一份同样有限的次数), 但与码同级: 不写进日志与网址。
// 存进 HttpOnly、Secure、SameSite=Lax 的 cookie, 留 DeviceCredentialsMaxAge; 退出登录时不要删, 否则下次登录又成了新设备。
// 取原文用 string(c); fmt 与 slog 打印出来的是占位文字。
//
// 一段文字里最多装 5 个账号的 (家里共用一台电脑), 走完登录时换掉这个账号自己的那一份, 别人的留着, 满了丢最旧的 —— 所以走完登录的
// 那次请求也要把原来的带上。过期 (180 天)、改过、别的账号的, 与账号最近一次设口令之前签的, 一律当没有: 换过口令之后, 别的设备要
// 重新登录一次才又认得, 换口令的这一台当场得到新的。
type DeviceCredentials string

// DeviceCredentialsMaxAge 一份凭据有效多久: cookie 的有效期取它 (每次走完登录都是新的)。
const DeviceCredentialsMaxAge = device.TTL

// MaxDeviceCredentialsBytes 一段文字最长多少字节 (更长的整段当没有)。
const MaxDeviceCredentialsBytes = device.MaxTextBytes

const redactedDevice = "[设备凭据]"

func (DeviceCredentials) String() string       { return redactedDevice }
func (DeviceCredentials) GoString() string     { return redactedDevice }
func (DeviceCredentials) LogValue() slog.Value { return slog.StringValue(redactedDevice) }

// plausibleDevice 这段文字值不值得先找到账号再看 (形状对、没过期的才值得)。
func (a *Accounts) plausibleDevice(held DeviceCredentials) bool {
	return a.devices.Plausible(string(held), a.now())
}

// knownDevice 这段文字里签给 userID 的那一份 (userID 为空时总是没有, 做的工作一样多)。passwordSetAt 是账号最近一次设口令的时刻:
// 比它早签的不认 —— 登录成功不限次, 知道旧口令的人可以先囤一批, 每份各有自己的次数。零值 (存量的行) 时不比。
func (a *Accounts) knownDevice(held DeviceCredentials, userID account.UserID, passwordSetAt time.Time) (device.Credential, bool) {
	return a.devices.Find(string(held), string(userID), passwordSetAt, a.now())
}

// loadKnownDevice 同 knownDevice, 给手里没有口令记录的路用 (找回)。只在文字里真有签给这个账号的那一份时才去读一次口令记录:
// 凭据是别的账号的、是编的, 存储往返与没带时一样多。
func (a *Accounts) loadKnownDevice(ctx context.Context, held DeviceCredentials, userID account.UserID) (device.Credential, bool, error) {
	if _, signed := a.knownDevice(held, userID, time.Time{}); !signed {
		return device.Credential{}, false, nil
	}
	rec, err := a.cfg.Passwords.LoadPassword(ctx, userID)
	if err != nil {
		return device.Credential{}, false, wrapError(CodeLookupUnavailable, "读取口令失败", err)
	}
	c, ok := a.knownDevice(held, userID, rec.ChangedAt)
	return c, ok, nil
}

// rememberDevice 登录走完时给出设备该存的新的整段文字; 还有待办的不给。
func (a *Accounts) rememberDevice(step *Step, held DeviceCredentials) {
	if step.State == StepDone && step.Done != nil {
		step.Device = a.renewDevice(held, step.Done.UserID)
	}
}

func (a *Accounts) renewDevice(held DeviceCredentials, userID account.UserID) DeviceCredentials {
	return DeviceCredentials(a.devices.Renew(string(held), string(userID), a.now()))
}

// deviceKey 这台设备自己的键 (登录计数、发信名额、待用的码; NUL 开头, 与提交的登录名、地址、用户编号都不会撞)。换过一次凭据就是
// 新的键, 旧的不清: 计数自己衰减完, 由清理任务删掉。
func deviceKey(c device.Credential) string { return "\x00device:" + c.ID() }

// accountKey 这个账号在登录过的设备上合计的键 (同样 NUL 开头)。按用户编号: 用哪个登录名登录、换没换过口令, 都是同一份。
func accountKey(userID account.UserID) string { return "\x00account:" + string(userID) }
