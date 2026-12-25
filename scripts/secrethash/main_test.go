package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/bukahou/akasha/pkg/idp/client"
)

func TestRun(t *testing.T) {
	secret := strings.Repeat("0123456789abcdef", 4) // 64 个字符, 一眼即假
	for name, input := range map[string]string{
		"只有 secret": secret,
		"结尾带换行":     secret + "\n",
		"结尾带 CRLF":  secret + "\r\n",
		"恰好最短长度":    secret[:client.MinSHA256SecretLength],
	} {
		var out, errOut bytes.Buffer
		if code := run(nil, strings.NewReader(input), &out, &errOut); code != 0 {
			t.Errorf("%s: 退出码 %d, stderr %q", name, code, errOut.String())
			continue
		}
		want := client.SHA256SecretHash(strings.TrimRight(input, "\r\n")) + "\n"
		if out.String() != want {
			t.Errorf("%s: 输出 %q, 应为 %q", name, out.String(), want)
		}
	}
	for name, input := range map[string]string{
		"空":      "",
		"31 个字符": secret[:31],
		"多行":     secret + "\n" + secret,
		"首部有空格":  " " + secret,
		"尾部有制表符": secret + "\t",
		"太长":     strings.Repeat("a", 4097),
	} {
		var out, errOut bytes.Buffer
		if code := run(nil, strings.NewReader(input), &out, &errOut); code == 0 {
			t.Errorf("%s: 应当失败, 却输出 %q", name, out.String())
		}
		if out.Len() != 0 {
			t.Errorf("%s: 失败时不该有标准输出: %q", name, out.String())
		}
		if strings.Contains(errOut.String(), secret[:20]) {
			t.Errorf("%s: 错误信息里不该带输入的内容: %q", name, errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{secret}, strings.NewReader(secret), &out, &errOut); code == 0 || out.Len() != 0 || strings.Contains(errOut.String(), secret[:20]) {
		t.Errorf("写在命令行上: 退出码 %d, 输出 %q, 说明 %q", code, out.String(), errOut.String())
	}
}
