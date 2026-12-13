// Package i18ntest 页面基准文件的比对, 只给测试用。
//
// 基准是某个请求下页面的完整输出 (样式内联在页面里), 存在各包的 testdata/golden/ 下,
// 文件名是 <页面>.<语言标签>.html, 可以直接在浏览器里打开看。测试拿当前输出与它逐字节比对:
// 页面的任何变化 (文案、样式、结构) 都会让测试变红, 改动因此都留在 git 的基准文件里。
//
// 有意改了页面之后, 设上 AKASHA_UPDATE_GOLDEN=1 跑一遍那个测试, 基准被改写成当前输出,
// 再看 git diff 核对改动是不是想要的:
//
//	cd pkg/idp && AKASHA_UPDATE_GOLDEN=1 go test ./login -run TestPages_基准
package i18ntest

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// UpdateEnv 设为 1 时把当前输出写成基准, 不比对。
const UpdateEnv = "AKASHA_UPDATE_GOLDEN"

// AssertGolden 当前输出 got 与基准文件 path 逐字节相同。
func AssertGolden(t testing.TB, path string, got []byte) {
	t.Helper()
	if os.Getenv(UpdateEnv) == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("建基准目录失败: %v", err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatalf("写基准 %s 失败: %v", path, err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读基准 %s 失败: %v (新加的基准用 %s=1 生成)", path, err, UpdateEnv)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("与基准 %s 不同 (有意改的用 %s=1 重写基准):\n%s", path, UpdateEnv, firstDiff(string(want), string(got)))
	}
}

// firstDiff 指出第一处不同的行, 便于定位。
func firstDiff(want, got string) string {
	wl, gl := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			return "第 " + strconv.Itoa(i+1) + " 行\n  基准: " + w + "\n  实际: " + g
		}
	}
	return "(逐行相同, 差在结尾)"
}
