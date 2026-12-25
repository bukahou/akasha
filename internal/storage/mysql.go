// Package storage 数据库连接的装配与日志策略、表结构迁移, 以及身份内核库 (pkg/idp)
// 里存储接口的 GORM 实现 (授权记录与 pairwise 映射 GrantStore、同意记录 ConsentStore、
// 账号存储 AccountStore、公钥登记簿 SigningKeyStore)。
//
// # 存在理由
//
// main.go 是装配蓝图, 不该含 GORM 的配置细节 (日志级别 / 慢查询阈值 / 参数过滤)。
// 这些是"存储层策略", 集中在本包 —— 换驱动或调策略只动这里, 装配蓝图保持可读。
// 库只定义接口、记录类型与规则, 不认识 GORM 与表; 表的行类型 (rows.go) 与语句都在这里。
package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	driver "github.com/go-sql-driver/mysql"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// LogLevel 数据库日志级别。只能由 ParseLogLevel 得到 —— OpenMySQL 因此
// 不可能收到一个没校验过的级别。
type LogLevel gormlogger.LogLevel

var errUnknownLogLevel = errors.New("无法识别的数据库日志级别 (可选 silent / error / warn / info)")

// ParseLogLevel 配置值 → 数据库日志级别。无法识别的值 (含空串) 返回错误,
// 调用方据此拒绝启动: 退回某个默认值会让"配了 info 却看不到 SQL"变成一桩悬案。
// 默认值由配置层的 envDefault 给出, 不在这里另定一份。
func ParseLogLevel(v string) (LogLevel, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "silent":
		return LogLevel(gormlogger.Silent), nil
	case "error":
		return LogLevel(gormlogger.Error), nil
	case "warn":
		return LogLevel(gormlogger.Warn), nil
	case "info":
		return LogLevel(gormlogger.Info), nil
	default:
		return 0, errUnknownLogLevel
	}
}

// slowQueryThreshold 超过此时长的 SQL 以 WARN 记录。
// 本项目全部查询都走唯一索引, 200ms 已经极宽松 —— 真触发就说明出事了
// (索引失效 / 网络劣化 / 表膨胀), 值得被日志叫醒。
const slowQueryThreshold = 200 * time.Millisecond

// 连接池参数。
//
// # 为什么必须显式设置
//
// database/sql 的默认值是 MaxIdleConns=2 且【MaxOpenConns 无上限】。两头都不对:
//
//	无上限   → 突发流量下连接数可以冲到几百, 先打爆的是数据库而不是本服务。
//	          TiDB Cloud Serverless 有连接数配额, 超了是整库拒绝服务
//	空闲仅 2 → 稍有并发就要反复新建连接。每次新建都含 TLS 握手 (生产强制 TLS),
//	          在东京到本地这种链路上是几十毫秒级的开销, 且全落在用户等待里
const (
	// maxOpenConns 本服务的查询全部走唯一索引且都是毫秒级, 25 条足够支撑
	// 远超实际的并发; 真到上限时排队等待也好过压垮数据库。
	maxOpenConns = 25
	// maxIdleConns 与 maxOpen 同量级, 避免"用完就关、下次再建"的抖动。
	// 空闲连接的成本只是数据库侧的一个会话, 远低于反复握手。
	maxIdleConns = 25
	// connMaxLifetime 连接的硬上限。云数据库与中间的负载均衡都会单方面掐掉
	// 长连接, 客户端不主动轮换就会周期性地撞上"连接已被对端关闭"。
	// 比常见的空闲超时短一截, 让轮换发生在我们自己手里。
	connMaxLifetime = 5 * time.Minute
	// connMaxIdleTime 空闲太久的连接主动回收, 免得低峰期挂着一堆没用的会话。
	connMaxIdleTime = 2 * time.Minute
)

var (
	errBadDSN      = errors.New("连接串解析不了, 或后面的参数有写错的 (形如 user:pass@tcp(host:3306)/akasha?charset=utf8mb4&parseTime=True&loc=UTC)")
	errNoParseTime = errors.New("连接串缺 parseTime=True: 没有它读不出时刻, 能启动, 但每一次换令牌都会失败")
)

// CheckDSN 连接串写得对不对 (不连接)。错误信息里没有连接串的内容: 里面有口令。
func CheckDSN(dsn string) error {
	_, err := parseDSN(dsn)
	return err
}

func parseDSN(dsn string) (*mysql.Dialector, error) {
	// 先让驱动自己解析一遍 (sql.Open 不连接): GORM 的 mysql.Open 丢掉解析的错误, 交回解析到一半的结果 —— 写错的参数看不出来,
	// 或者被说成是排在它后面的 parseTime 没写
	parsed, err := sql.Open(mysql.DefaultDriverName, dsn)
	if err != nil {
		return nil, errBadDSN
	}
	_ = parsed.Close() // 没有连接过, 没有可关错的
	dialector, ok := mysql.Open(dsn).(*mysql.Dialector)
	if !ok || dialector.DSNConfig == nil {
		return nil, errBadDSN
	}
	if !dialector.DSNConfig.ParseTime {
		return nil, errNoParseTime
	}
	return dialector, nil
}

// serviceReadTimeout 服务等数据库回一句话最多等多久。
//
// 别的语句随请求的 ctx 取消, 提交事务 (COMMIT) 不会: database/sql 与驱动在那一步都不看 ctx, 连接卡住 (不断开、也不回话)
// 时一直等下去, 而每一次写都有这一步。比一个请求的时限与写响应的时限都短 (见 server 包): 卡在提交上的那个请求还来得及回 500。
// 最慢的单条语句是分批清理里的一批, 远用不到这么久。
const serviceReadTimeout = 20 * time.Second

// OpenServiceMySQL 同 OpenMySQL, 另有等数据库回话的时限: 连接串里的 readTimeout, 没写或写 0 时是 serviceReadTimeout。
// 只给一直开着的服务用。
func OpenServiceMySQL(dsn string, logLevel LogLevel) (*gorm.DB, error) {
	dialector, err := parseDSN(dsn)
	if err != nil {
		return nil, err
	}
	if dialector.DSNConfig.ReadTimeout == 0 {
		dialector.DSNConfig.ReadTimeout = serviceReadTimeout
	}
	return openPool(dialector, logLevel)
}

// OpenMySQL 建立连接池并装上日志桥接。失败即返回 error 让调用方 fail-fast。给迁移与命令行用。
//
// 不设读时限, 连接串里写了 readTimeout 也不看 (它与服务用的是同一个连接串): 建索引一类的语句可以跑很久。到了时限只是这边断开,
// 数据库照样把索引建完, 而版本没登记上 —— 之后每次迁移都会说索引重复, 要人手工改库。命令行里卡住了人看得见。
func OpenMySQL(dsn string, logLevel LogLevel) (*gorm.DB, error) {
	dialector, err := parseDSN(dsn)
	if err != nil {
		return nil, err
	}
	dialector.DSNConfig.ReadTimeout = 0
	return openPool(dialector, logLevel)
}

// driverLog 把驱动自己的日志 (连接断了、到了读时限) 接到 slog: 默认是往标准错误写一行纯文本。交给调用方的错误只有
// invalid connection, 为什么断的只写在这里。驱动不给 ctx, 所以这一行没有请求编号。
type driverLog struct{}

func (driverLog) Print(v ...any) {
	slog.WarnContext(context.Background(), "数据库连接出错", "err", fmt.Sprint(v...))
}

// openPool 按 dialector.DSNConfig 连接 (不是它的 DSN 那一串: 上面改的是前者)。
func openPool(dialector *mysql.Dialector, logLevel LogLevel) (*gorm.DB, error) {
	dialector.DSNConfig.Logger = driverLog{}
	connector, err := driver.NewConnector(dialector.DSNConfig)
	if err != nil {
		return nil, errBadDSN
	}
	pool := sql.OpenDB(connector)
	dialector.Conn = pool
	db, err := gorm.Open(dialector, &gorm.Config{Logger: newGormLogger(logLevel)})
	if err != nil {
		_ = pool.Close() // 没连上, 要报的是上面那个错
		return nil, fmt.Errorf("连接数据库失败: %w", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("取底层连接池失败: %w", err)
	}
	sqlDB.SetMaxOpenConns(maxOpenConns)
	sqlDB.SetMaxIdleConns(maxIdleConns)
	sqlDB.SetConnMaxLifetime(connMaxLifetime)
	sqlDB.SetConnMaxIdleTime(connMaxIdleTime)
	return db, nil
}

// PingContext 探活底层连接 (就绪探针用)。
//
// 单独导出而不是让 main 自己 db.DB().PingContext(): 那会把"怎么从 GORM 拿到
// 底层池"这个细节泄漏到装配蓝图里, 而本包存在的理由正是收口这类细节。
func PingContext(ctx context.Context, db *gorm.DB) error {
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}
	return sqlDB.PingContext(ctx)
}

// newGormLogger GORM 日志桥接到 slog。
//
// 用 GORM 官方的 slog 适配器而非自研桥接 —— 上游已实现且随 GORM 演进,
// 自己写一份只会多一处要维护的代码。代价是 msg 固定为英文 "SQL executed"
// (项目其余部分是中文 msg), 换来的是零维护 + 机器侧按 msg 过滤更方便。
//
// # 三项配置分别修的是什么
//
// ① IgnoreRecordNotFoundError —— 查无结果不是错误。
//
//	上游身份第一次登录时还没关联账号、首次启动时公钥未登记, 都是完全正常的业务路径。
//	默认配置把它们打成红色 ERROR, 运维看日志会误判成故障。
//
// ② ParameterizedQueries —— 参数永不进日志。★ 安全相关
//
//	默认会把参数展开成完整 SQL: `WHERE email = 'someone@example.test'`。
//	查询参数里有邮箱、上游身份编号、授权码与令牌的哈希, 都不该进日志。
//	开启后只记 `WHERE email = ?`, 参数一律不出现。
//
// ③ Logger 走 slog —— 日志格式统一。
//
//	默认 logger 输出带 ANSI 颜色的纯文本, 与本服务的 JSON 日志混在一起,
//	集群侧采集器解析会失败。桥接到 slog 后全链路都是 JSON。
func newGormLogger(level LogLevel) gormlogger.Interface {
	return gormlogger.NewSlogLogger(slog.Default(), gormlogger.Config{
		LogLevel:                  gormlogger.LogLevel(level),
		SlowThreshold:             slowQueryThreshold,
		IgnoreRecordNotFoundError: true,
		ParameterizedQueries:      true,
	})
}
