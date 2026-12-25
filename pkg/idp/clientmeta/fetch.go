package clientmeta

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// 取文档的限制。
const (
	// MaxDocumentBytes 说明文档的大小上限 (draft-ietf-oauth-client-id-metadata-document §10.11
	// 建议 5KB)。超了就是失败, 不截断着用: 截断的 JSON 要么解析不了, 要么只剩前半截。
	MaxDocumentBytes = 5 * 1024
	// fetchTimeout 一次取文档的总时限 (连接、TLS、等响应、读完响应体)。
	// 取文档发生在用户点开授权页的那一刻, 用户在等。
	fetchTimeout = 5 * time.Second
	// maxResponseHeaderBytes 响应头的上限。
	maxResponseHeaderBytes = 16 << 10
	// fetchUserAgent 请求头里表明自己是谁: 通用的值, 不带部署的域名与版本。
	fetchUserAgent = "oauth-client-metadata-fetcher/1"
)

// 失败的类别 (进日志的 reason 字段, 也进 client.MetadataError.Reason)。固定的短词, 便于检索。
const (
	reasonNetwork     = "network"      // 连不上、超时、读响应出错 (暂时性)
	reasonBlocked     = "blocked"      // 对端不是公网地址
	reasonStatus      = "status"       // 状态码不是 200 (含跳转)
	reasonContentType = "content_type" // 不是 JSON
	reasonTooLarge    = "too_large"    // 超过 MaxDocumentBytes
	reasonInvalidJSON = "invalid_json" // 不是一个 JSON 对象, 或有重复的键
	reasonInvalid     = "invalid"      // 内容不合规矩 (见 document.go)
	reasonMismatch    = ReasonClientIDMismatch
	reasonCanceled    = "canceled"     // 等别人取的时候, 自己的请求取消了
	reasonRateLimited = "rate_limited" // 取文档的次数超了 (本服务这边的限制)
	reasonUnsupported = "unsupported"  // 合规矩, 但本服务给不了它要的 (认证方式、授权类型)
)

// ReasonClientIDMismatch client.MetadataError.Reason 之一: 文档里写的 client_id 不是取它的那个网址 —— 这个网址上现在是别人的
// 文档, 之前签给它的 refresh 应当立即作废 (draft-ietf-oauth-client-id-metadata-document §6.1)。
const ReasonClientIDMismatch = "client_id_mismatch"

// fetchError 取文档失败。
type fetchError struct {
	reason    string
	transient bool
	status    int // 有响应时的状态码
	err       error
}

func (e *fetchError) Error() string {
	if e.err != nil {
		return e.reason + ": " + e.err.Error()
	}
	return e.reason
}

func (e *fetchError) Unwrap() error { return e.err }

// fetched 取到的文档原文与它的缓存时长 (按响应头算出, 还没套上下限)。
type fetched struct {
	body []byte
	// cacheFor 响应头给的缓存时长; hasCacheFor 为 false 表示响应头没说
	cacheFor    time.Duration
	hasCacheFor bool
}

// fetcher 取说明文档的 HTTP 客户端: 不走代理、不跟随跳转、不带 cookie 与任何凭证、
// 每次连接检查对端地址 (dial 注入; 生产是 publicOnlyDial)。
type fetcher struct {
	http    *http.Client
	timeout time.Duration
}

// newFetcher timeout 为 0 时用 fetchTimeout。
func newFetcher(dial DialFunc, rootCAs *x509.CertPool, timeout time.Duration) *fetcher {
	if timeout <= 0 {
		timeout = fetchTimeout
	}
	transport := &http.Transport{
		// 不读 HTTP_PROXY 等环境变量: 经代理连接时, 拨号检查的是代理的地址, 不是目标的
		Proxy:                  nil,
		DialContext:            dial,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: rootCAs},
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		// 不要压缩: 读到的字节数就是文档的字节数, 大小上限按它算
		DisableCompression:  true,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
	}
	return &fetcher{timeout: timeout, http: &http.Client{
		Transport: transport,
		// 不跟随跳转 (§6.1 MUST NOT): 交回 3xx 本身, 由状态码检查判失败
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       timeout,
		// Jar 为 nil: 不收也不带 cookie
	}}
}

// fetch 取一份说明文档。只收 200、JSON、不超过 MaxDocumentBytes。
func (f *fetcher) fetch(ctx context.Context, docURL string) (*fetched, *fetchError) {
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, docURL, nil)
	if err != nil {
		return nil, &fetchError{reason: reasonInvalid, err: err}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", fetchUserAgent)
	resp, err := f.http.Do(req)
	if err != nil {
		if errors.Is(err, errBlockedAddress) || errors.Is(err, errBlockedNetwork) {
			return nil, &fetchError{reason: reasonBlocked, err: err}
		}
		return nil, &fetchError{reason: reasonNetwork, transient: true, err: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// 对方暂时出问题 (5xx、429) 过一会儿可能就好; 其余 (跳转、404、403 等) 是对方的配置
		transient := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		return nil, &fetchError{reason: reasonStatus, transient: transient, status: resp.StatusCode,
			err: fmt.Errorf("状态码 %d", resp.StatusCode)}
	}
	if !isJSONMediaType(resp.Header.Get("Content-Type")) {
		return nil, &fetchError{reason: reasonContentType, status: resp.StatusCode,
			err: errors.New("Content-Type 不是 application/json")}
	}
	if resp.ContentLength > MaxDocumentBytes {
		return nil, &fetchError{reason: reasonTooLarge, status: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxDocumentBytes+1))
	if err != nil {
		return nil, &fetchError{reason: reasonNetwork, transient: true, status: resp.StatusCode, err: err}
	}
	if len(body) > MaxDocumentBytes {
		return nil, &fetchError{reason: reasonTooLarge, status: resp.StatusCode}
	}
	out := &fetched{body: body}
	out.cacheFor, out.hasCacheFor = cacheLifetime(resp.Header.Values("Cache-Control"))
	return out, nil
}

// isJSONMediaType application/json, 或 application/<某种>+json (§4 允许更具体的 JSON 类型)。
func isJSONMediaType(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	sub, ok := strings.CutPrefix(mt, "application/")
	if !ok {
		return false
	}
	return sub == "json" || (strings.HasSuffix(sub, "+json") && len(sub) > len("+json"))
}

// cacheLifetime 从 Cache-Control 读出缓存时长 (RFC 9111 §5.2.2)。
//
// 只认三个指令: no-store 与 no-cache 当成 0 (之后由调用方套上下限), max-age=秒数。
// 别的指令忽略; 没有这三个时 ok 为 false (响应头没说)。Expires 不看 (§6.2 允许不理)。
// 同一个指令出现多次或值写坏时取最保守的 0。
func cacheLifetime(values []string) (d time.Duration, ok bool) {
	var maxAge *int64
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store", "no-cache":
				return 0, true
			case "max-age":
				secs, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(value), `"`), 10, 64)
				if err != nil || secs < 0 || maxAge != nil {
					return 0, true
				}
				maxAge = &secs
			}
		}
	}
	if maxAge == nil {
		return 0, false
	}
	// 秒数很大时不溢出: 上限由调用方再套
	if *maxAge > int64(maxCacheFor/time.Second) {
		return maxCacheFor, true
	}
	return time.Duration(*maxAge) * time.Second, true
}
