package breach

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // HIBP 的 Range 接口按 SHA-1 索引, 是协议规定, 不是安全选择
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// pwnedRangeChecker Have I Been Pwned 的 Range 接口 (k-anonymity): 只把 SHA-1 的前 5 位放进网址,
// 后 35 位只在本地比对, 明文与完整哈希都不出网。
//
// 不能「顺手升级」成 SHA-256: 上游没有那种前缀, 每次查询都返回空, 一律判 Clean ——
// 检查静默失效, 而且看起来一切正常。
type pwnedRangeChecker struct {
	client  *http.Client
	baseURL string
}

// PwnedOption 配置在线实现。
type PwnedOption func(*pwnedRangeChecker)

// WithPwnedHTTPClient 换 http.Client (测试用, 或要走代理时)。
func WithPwnedHTTPClient(c *http.Client) PwnedOption {
	return func(p *pwnedRangeChecker) { p.client = c }
}

// WithPwnedBaseURL 换上游地址 (测试用); 不带结尾斜杠。
func WithPwnedBaseURL(u string) PwnedOption {
	return func(p *pwnedRangeChecker) { p.baseURL = strings.TrimSuffix(u, "/") }
}

// userAgent HIBP 要求请求带 User-Agent。
const userAgent = "akasha-idp-localaccount"

// Pwned 构造在线实现。默认超时 2 秒: 建议性检查挂掉的正确表现是 fail-open 放行,
// 不是让用户在改口令的页面上等很久。
func Pwned(opts ...PwnedOption) Checker {
	p := &pwnedRangeChecker{
		client:  &http.Client{Timeout: 2 * time.Second},
		baseURL: "https://api.pwnedpasswords.com",
	}
	for _, o := range opts {
		o(p)
	}
	return p
}

func (p *pwnedRangeChecker) Kind() string { return "pwned-range" }

func (p *pwnedRangeChecker) Check(ctx context.Context, plaintext string) (Result, error) {
	if plaintext == "" {
		return Result{Verdict: Clean}, nil
	}
	sum := sha1.Sum([]byte(plaintext)) //nolint:gosec // 协议规定
	full := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := full[:5], full[5:]

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+"/range/"+prefix, nil)
	if err != nil {
		return Result{Verdict: Unknown}, fmt.Errorf("构造泄露库请求失败: %w", err)
	}
	// 让上游把响应填充到固定条数区间: 不加的话, 响应体大小本身就向中间人泄露查的是哪个前缀
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", userAgent)

	resp, err := p.client.Do(req)
	if err != nil {
		return Result{Verdict: Unknown}, fmt.Errorf("请求泄露库失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{Verdict: Unknown}, fmt.Errorf("泄露库返回 %d", resp.StatusCode)
	}

	// 每行 "SUFFIX:COUNT"。填充行的 COUNT 是 0, 是上游掩盖真实条数的假数据, 不算命中
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		line := sc.Text()
		sep := strings.IndexByte(line, ':')
		if sep < 0 || !strings.EqualFold(line[:sep], suffix) {
			continue
		}
		count, convErr := strconv.Atoi(strings.TrimSpace(line[sep+1:]))
		if convErr != nil || count <= 0 {
			continue
		}
		return Result{Verdict: Found, Count: count}, nil
	}
	if err := sc.Err(); err != nil {
		// 读到一半断了: 只扫了一部分后缀, 「没找到」没有根据
		return Result{Verdict: Unknown}, fmt.Errorf("读取泄露库响应失败: %w", err)
	}
	return Result{Verdict: Clean}, nil
}
