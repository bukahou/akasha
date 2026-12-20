package passwordhash

import (
	_ "embed"
	"slices"
	"strings"
	"sync"
)

// commonPasswordsFile 常用口令表 (出处、许可与筛法见同目录 common_passwords_NOTICE.txt): 每行一条, 按原表顺序。
//
//go:embed common_passwords.txt
var commonPasswordsFile string

var (
	commonOnce sync.Once
	// commonSorted 表里的每一条转小写、排序、去重, 供二分查找 (比 map 省内存)。
	commonSorted []string
)

func loadCommon() {
	lines := strings.Split(strings.TrimRight(commonPasswordsFile, "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if l = strings.TrimRight(l, "\r"); l != "" {
			out = append(out, strings.ToLower(l))
		}
	}
	slices.Sort(out)
	commonSorted = slices.Compact(out)
}

// IsCommon 规范化之后的口令是否在常用口令表里: 整串比对 (不比子串), 不分大小写
// (表里的条目换个大小写一样好猜, 攻击方的字典本来就带这些变体)。
func IsCommon(normalized string) bool {
	commonOnce.Do(loadCommon)
	_, found := slices.BinarySearch(commonSorted, strings.ToLower(normalized))
	return found
}
