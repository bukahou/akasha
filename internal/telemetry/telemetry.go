// Package telemetry 分布式追踪 (OpenTelemetry): 每个进来的请求一个服务端 span, 经 OTLP gRPC 导出。
//
// # 配置只读标准的 OTEL_* 环境变量
//
// 启用与否由本包判定 (见 ConfigFromEnv); 导出到哪、用什么证书与头、超时、采样、批处理、
// 服务名与资源属性, 由 OpenTelemetry 的 SDK 与导出器自己读各自的标准变量。代码里没有
// 任何地址: 不配就不启用。
//
// # 没启用时什么都不做
//
// 不建导出器、不起后台连接、不包 otelhttp —— OTLP 的默认端点是本机 4317, 无条件建导出器
// 会一直重连并刷错误日志。
//
// # 只导出允许的属性
//
// span 里的属性在导出前按允许名单过滤 (见 exportedAttributes): otelhttp 将来多放的、
// 或本服务不该外送的 (user_agent.original 等) 一律到不了收集端。
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"

	"github.com/bukahou/akasha/internal/ratelimit"
	"github.com/bukahou/akasha/internal/server"
)

// serviceName 默认的服务名; OTEL_SERVICE_NAME / OTEL_RESOURCE_ATTRIBUTES 覆盖。
const serviceName = "akasha"

// RequestIDKey span 上的请求编号 (与响应头 X-Request-Id、日志的 request_id 相同), 用来把一条
// 追踪与这次请求的日志对上。
const RequestIDKey = attribute.Key("akasha.request_id")

// Config 由环境变量判定的追踪配置。零值 = 不启用。
type Config struct {
	enabled bool
}

// Enabled 是否启用追踪。
func (c Config) Enabled() bool { return c.enabled }

var (
	errUnsupportedExporter = errors.New("OTEL_TRACES_EXPORTER 只支持 otlp (或 none 表示不启用)")
	errUnsupportedProtocol = errors.New("OTLP 的传输协议只支持 grpc")
)

// ConfigFromEnv 判定是否启用追踪 (getenv 通常是 os.Getenv)。规则:
//
//   - OTEL_SDK_DISABLED=true (不分大小写)              → 不启用
//   - OTEL_TRACES_EXPORTER=none                        → 不启用; 为空或 otlp 继续; 别的值报错
//   - OTEL_EXPORTER_OTLP_TRACES_PROTOCOL (没配时看 OTEL_EXPORTER_OTLP_PROTOCOL)
//     为空或 grpc 继续; 别的值 (http/protobuf 等) 报错 —— 只带了 gRPC 导出器
//   - OTEL_EXPORTER_OTLP_TRACES_ENDPOINT 或 OTEL_EXPORTER_OTLP_ENDPOINT 非空 → 启用; 都空 → 不启用
//
// 报错的情形拒绝启动: 写了不支持的值却悄悄不导出, 人会以为追踪开着。
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	if strings.EqualFold(strings.TrimSpace(getenv("OTEL_SDK_DISABLED")), "true") {
		return Config{}, nil
	}
	switch exporter := strings.TrimSpace(getenv("OTEL_TRACES_EXPORTER")); exporter {
	case "", "otlp":
	case "none":
		return Config{}, nil
	default:
		return Config{}, fmt.Errorf("%w, 实际是 %q", errUnsupportedExporter, exporter)
	}
	protocol := strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL"))
	if protocol == "" {
		protocol = strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_PROTOCOL"))
	}
	if protocol != "" && protocol != "grpc" {
		return Config{}, fmt.Errorf("%w, 实际是 %q", errUnsupportedProtocol, protocol)
	}
	endpoint := strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"))
	if endpoint == "" {
		endpoint = strings.TrimSpace(getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	}
	return Config{enabled: endpoint != ""}, nil
}

// Tracing 追踪的运行时。没启用时所有方法都是空操作。
type Tracing struct {
	provider *sdktrace.TracerProvider // nil = 没启用
}

// Start 按配置启动追踪。没启用时不建导出器、不连任何地址, 返回一个空操作的 Tracing。
//
// 导出器的端点、头、证书、超时由 otlptracegrpc 读 OTEL_EXPORTER_OTLP_*; 采样由 SDK 读
// OTEL_TRACES_SAMPLER*; 批处理由 SDK 读 OTEL_BSP_*; 资源属性读 OTEL_SERVICE_NAME 与
// OTEL_RESOURCE_ATTRIBUTES。gRPC 连接在第一次导出时才建 (不在这里阻塞)。
func Start(ctx context.Context, c Config) (*Tracing, error) {
	if !c.enabled {
		return &Tracing{}, nil
	}
	exporter, err := otlptracegrpc.New(ctx)
	if err != nil {
		return nil, fmt.Errorf("建 OTLP 导出器失败: %w", err)
	}
	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName(serviceName)),
		resource.WithFromEnv(), // 环境变量在后, 覆盖上面的默认服务名
		resource.WithTelemetrySDK(),
	)
	if err != nil {
		return nil, fmt.Errorf("OTEL_RESOURCE_ATTRIBUTES / OTEL_SERVICE_NAME: %w", err)
	}
	// SDK 内部的错误 (导出失败等) 默认写标准错误的纯文本; 改成与其余相同的 JSON 日志,
	// 并且有节制: 收集端不通时每个批次都会失败一次
	otel.SetErrorHandler(newErrorHandler())
	return newTracing(exporter, res), nil
}

// newTracing extra 是另加的 span 处理器 (测试用来看过滤之前的 span)。
func newTracing(exporter sdktrace.SpanExporter, res *resource.Resource, extra ...sdktrace.SpanProcessor) *Tracing {
	opts := []sdktrace.TracerProviderOption{
		sdktrace.WithSpanProcessor(requestSpanProcessor{}),
		sdktrace.WithBatcher(allowListExporter{next: exporter}),
		sdktrace.WithResource(res),
	}
	for _, p := range extra {
		opts = append(opts, sdktrace.WithSpanProcessor(p))
	}
	return &Tracing{provider: sdktrace.NewTracerProvider(opts...)}
}

// Enabled 是否启用了追踪。
func (t *Tracing) Enabled() bool { return t != nil && t.provider != nil }

// Middleware 给 next 包上服务端 span。没启用时原样返回 next (不包 otelhttp)。
//
// 要放在 server.WithRequestInfo 里面一层 (server.Options.Trace): span 要写本服务解析出的
// 来源地址与请求编号、路由之后写路由模式 (见 requestSpanProcessor); 外层的访问日志要拿得到
// trace id。
//
// 进来的 traceparent 不当成父: akasha 对公网, 请求方可以随便写 —— 当成父就是让别人决定
// 这条追踪归到哪、采不采样。每个请求开一个新的根 span, 请求方带来的那个记成 link,
// 调用方 (各应用的后端) 的追踪仍能与这一条对上。
func (t *Tracing) Middleware(next http.Handler) http.Handler {
	if !t.Enabled() {
		return next
	}
	return otelhttp.NewMiddleware(serviceName,
		otelhttp.WithTracerProvider(t.provider),
		otelhttp.WithPropagators(propagation.TraceContext{}),
		otelhttp.WithPublicEndpointFn(func(*http.Request) bool { return true }),
	)(next)
}

// requestSpanProcessor 服务端 span 开始时, 用本服务的判断改写 otelhttp 的两处默认, 并与请求上下文
// (server.RequestInfo) 互相挂上:
//
//   - client.address: otelhttp 无条件取 X-Forwarded-For 的最左边一项 (谁都能伪造)。改成本服务
//     按可信代理规则解析出的来源地址; 取不到时写空串。
//   - span 名与 http.route: otelhttp 读它自己那个请求对象上的 Pattern, 路由器设的 Pattern 若在
//     里面换过的请求对象上, 它读不到。在 RequestInfo.OnRoute 里 (路由之后) 写上路由模式。
//   - 写上请求编号 (RequestIDKey); 被采样时把 trace id、span id 记进 RequestInfo, 日志 handler
//     据此给同一请求的日志补上。
//
// 只处理根 span (服务端 span 一律是新的根, 见 Middleware); 拿不到请求上下文 (不在请求里) 时不动。
// SDK 只对要记录的 span 调用 OnStart, 在请求的 goroutine 里同步调用。
type requestSpanProcessor struct{}

func (requestSpanProcessor) OnStart(parent context.Context, s sdktrace.ReadWriteSpan) {
	info := server.RequestInfoFrom(parent)
	if info == nil || s.Parent().IsValid() {
		return
	}
	source := ""
	if info.Source.IsValid() {
		source = info.Source.String()
	}
	s.SetAttributes(semconv.ClientAddress(source), RequestIDKey.String(info.ID))
	if sc := s.SpanContext(); sc.IsSampled() {
		info.TraceID, info.SpanID = sc.TraceID().String(), sc.SpanID().String()
	}
	info.OnRoute = func(pattern string) {
		if method, path, ok := strings.Cut(pattern, " "); ok && path != "" {
			s.SetName(method + " " + path)
			s.SetAttributes(semconv.HTTPRoute(path))
		}
	}
}

func (requestSpanProcessor) OnEnd(sdktrace.ReadOnlySpan)      {}
func (requestSpanProcessor) Shutdown(context.Context) error   { return nil }
func (requestSpanProcessor) ForceFlush(context.Context) error { return nil }

// Shutdown 把没发完的 span 送出并关闭导出器, 受 ctx 的时限约束。没启用时什么都不做。
func (t *Tracing) Shutdown(ctx context.Context) error {
	if !t.Enabled() {
		return nil
	}
	return t.provider.Shutdown(ctx)
}

// newErrorHandler SDK 内部错误 → Warn 日志, 有节制 (与限流的超限留痕同一个闸门)。
func newErrorHandler() otel.ErrorHandler {
	gate := ratelimit.NewLogGate()
	return otel.ErrorHandlerFunc(func(err error) {
		if suppressed, ok := gate.Pass(); ok {
			slog.WarnContext(context.Background(), "追踪的导出或内部出错", "event", EventSDKError,
				"err", err, "suppressed", suppressed)
		}
	})
}

// EventSDKError OpenTelemetry SDK 内部出错 (多半是收集端不通) 的事件名。
const EventSDKError = "telemetry.sdk_error"

// ShutdownTimeout 优雅关停时等没发完的 span 送出的上限。
const ShutdownTimeout = 5 * time.Second
