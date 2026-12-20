package breach

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // 数据集按 SHA-1 分发, 与在线实现同一个协议
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// ErrEmptyDataset 离线数据集里一条有效条目都没有: 它会让每个口令都判 Clean, 是一个「看起来在工作」的失效。
var ErrEmptyDataset = errors.New("泄露口令数据集里没有任何有效条目")

// localChecker 离线数据集: 装载一份常见泄露口令的 SHA-1 (量级 10^5~10^6)。
//
// 它与在线实现不等价, 覆盖面更窄 (完整集约 8.5 亿条, 不是一个业务进程该装的)。
// 存完整哈希: 本地没有第三方, 不需要 k-anonymity 的前缀分桶。
//
// 文件每行一条, 两种都接受 (大小写不敏感; 空行与 # 开头的行跳过, 不是 40 位十六进制的行跳过):
//
//	5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
//	5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365
type localChecker struct {
	hashes map[string]int
	source string
}

// LocalFile 从文件装载离线数据集。装不上返回错误而不是降级成不检查:
// 配了离线实现却装不上是部署错误, 要在启动时就失败。
func LocalFile(path string) (Checker, error) {
	f, err := os.Open(path) //nolint:gosec // 路径来自部署配置
	if err != nil {
		return nil, fmt.Errorf("打开泄露口令数据集失败: %w", err)
	}
	defer f.Close()
	return Local(f, path)
}

// Local 从 r 装载离线数据集; source 只用于 Kind (启动日志)。
func Local(r io.Reader, source string) (Checker, error) {
	c := &localChecker{hashes: map[string]int{}, source: source}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hash, count := line, 1
		if sep := strings.IndexByte(line, ':'); sep >= 0 {
			hash = line[:sep]
			if n, err := strconv.Atoi(strings.TrimSpace(line[sep+1:])); err == nil && n > 0 {
				count = n
			}
		}
		hash = strings.ToUpper(strings.TrimSpace(hash))
		if len(hash) != sha1.Size*2 {
			continue
		}
		if _, err := hex.DecodeString(hash); err != nil {
			continue
		}
		c.hashes[hash] = count
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("读取泄露口令数据集失败: %w", err)
	}
	if len(c.hashes) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrEmptyDataset, source)
	}
	return c, nil
}

func (c *localChecker) Kind() string {
	return fmt.Sprintf("local(%d, %s)", len(c.hashes), c.source)
}

// Check 数据在内存里, 没有可失败的环节, 所以永远不返回 Unknown。
func (c *localChecker) Check(_ context.Context, plaintext string) (Result, error) {
	if plaintext == "" {
		return Result{Verdict: Clean}, nil
	}
	sum := sha1.Sum([]byte(plaintext)) //nolint:gosec // 数据集按 SHA-1 分发
	if n, ok := c.hashes[strings.ToUpper(hex.EncodeToString(sum[:]))]; ok {
		return Result{Verdict: Found, Count: n}, nil
	}
	return Result{Verdict: Clean}, nil
}
