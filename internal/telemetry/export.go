package telemetry

import (
	"context"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
)

// exportedAttributes 允许导出的 span 属性 (允许名单): otelhttp 的服务端属性里不含请求内容的
// 那些, 加上本服务写的请求编号。
//
// 不在名单里的一律不导出, 其中有意去掉的:
//   - user_agent.original: 可识别设备的个人信息, 隐私页没写, 先不外送
//   - url.query、url.full 与任何请求头: 现在的 otelhttp 不放, 名单保证将来放了也出不去
//     (/authorize 与上游回调的查询串里有授权码、state)
//
// url.path 只是路径 (不带查询串); server.address 是请求的 Host。
var exportedAttributes = map[attribute.Key]bool{
	semconv.ServerAddressKey:             true,
	semconv.ServerPortKey:                true,
	semconv.HTTPRequestMethodKey:         true,
	semconv.HTTPRequestMethodOriginalKey: true,
	semconv.URLSchemeKey:                 true,
	semconv.URLPathKey:                   true,
	semconv.HTTPRouteKey:                 true,
	semconv.HTTPResponseStatusCodeKey:    true,
	semconv.HTTPRequestBodySizeKey:       true,
	semconv.HTTPResponseBodySizeKey:      true,
	semconv.NetworkPeerAddressKey:        true,
	semconv.NetworkPeerPortKey:           true,
	semconv.NetworkProtocolNameKey:       true,
	semconv.NetworkProtocolVersionKey:    true,
	semconv.ClientAddressKey:             true,
	RequestIDKey:                         true,
}

// allowListExporter 导出前按允许名单过滤每个 span 的属性 (span 本身的、事件的、link 的)。
// 过滤放在导出这一处: 不管属性是谁、在哪一步写上去的, 出进程之前都要经过这里。
type allowListExporter struct {
	next sdktrace.SpanExporter
}

func (e allowListExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	filtered := make([]sdktrace.ReadOnlySpan, len(spans))
	for i, s := range spans {
		filtered[i] = allowListSpan{ReadOnlySpan: s}
	}
	return e.next.ExportSpans(ctx, filtered)
}

func (e allowListExporter) Shutdown(ctx context.Context) error { return e.next.Shutdown(ctx) }

// allowListSpan 只露出允许的属性; 其余 (名字、时间、状态、trace id 等) 原样。
type allowListSpan struct {
	sdktrace.ReadOnlySpan
}

func (s allowListSpan) Attributes() []attribute.KeyValue { return allowed(s.ReadOnlySpan.Attributes()) }

func (s allowListSpan) Events() []sdktrace.Event {
	events := s.ReadOnlySpan.Events()
	out := make([]sdktrace.Event, len(events))
	for i, ev := range events {
		ev.Attributes = allowed(ev.Attributes)
		out[i] = ev
	}
	return out
}

func (s allowListSpan) Links() []sdktrace.Link {
	links := s.ReadOnlySpan.Links()
	out := make([]sdktrace.Link, len(links))
	for i, l := range links {
		l.Attributes = allowed(l.Attributes)
		out[i] = l
	}
	return out
}

func allowed(attrs []attribute.KeyValue) []attribute.KeyValue {
	var out []attribute.KeyValue
	for _, kv := range attrs {
		if exportedAttributes[kv.Key] {
			out = append(out, kv)
		}
	}
	return out
}
