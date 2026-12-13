package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestStyles_类与页面对得上 共用样式里定义的类都有页面在用, 页面用到的类都有定义:
// 页面改了结构却留下没人用的样式, 或用了没定义的类, 都在这里发现。
func TestStyles_类与页面对得上(t *testing.T) {
	sheet, err := os.ReadFile("partials/styles.html")
	if err != nil {
		t.Fatal(err)
	}
	_, css, ok := strings.Cut(string(sheet), "<style>")
	if !ok {
		t.Fatal("样式文件里没有 <style>")
	}
	defined := map[string]bool{}
	for _, m := range regexp.MustCompile(`\.([a-z][a-z0-9-]*)`).FindAllStringSubmatch(css, -1) {
		defined[m[1]] = true
	}

	var pages []string
	// 用这份样式的 login 与 consent 两个包还在 akasha 主模块的 internal/ 下, 它们的模板按仓库里的相对位置读
	for _, pattern := range []string{"../../../internal/login/templates/*.html", "../../../internal/consent/templates/*.html", "messages/*.yaml"} {
		files, err := filepath.Glob(pattern)
		if err != nil || len(files) == 0 {
			t.Fatalf("%s 下没有文件 (%v)", pattern, err)
		}
		pages = append(pages, files...)
	}
	used := map[string]bool{}
	classAttr := regexp.MustCompile(`class=\\?"([^"\\]+)\\?"`)
	for _, f := range pages {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range classAttr.FindAllStringSubmatch(string(raw), -1) {
			for _, c := range strings.Fields(m[1]) {
				used[c] = true
			}
		}
	}
	// 阳性对照: 两边都认得出同意页的按钮样式
	if !defined["secondary"] || !used["secondary"] {
		t.Fatal("对照没命中: 类的提取规则失效")
	}
	for c := range defined {
		if !used[c] {
			t.Errorf("样式里的 .%s 没有页面在用", c)
		}
	}
	var undefined []string
	for c := range used {
		if !defined[c] {
			undefined = append(undefined, c)
		}
	}
	slices.Sort(undefined)
	if len(undefined) > 0 {
		t.Errorf("页面用了没定义的类: %v", undefined)
	}
}
