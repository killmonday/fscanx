package common

// parseIP / parseSingleIPWithChan 的 URL 形态单测（BL-WEB-013 用户授权新增适配）。
// 仅覆盖不依赖外部 DNS 的确定性路径（IPv4 host；域名 host 走 LookupHost 属集成面）。

import (
	"strings"
	"testing"
)

func TestParseIPURLForm(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"http://1.2.3.4:8080", []string{"1.2.3.4"}},
		{"https://1.2.3.4", []string{"1.2.3.4"}},
		{"http://1.2.3.4/path", []string{"1.2.3.4"}},
	}
	for _, c := range cases {
		got := parseIP(c.in)
		if len(got) != 1 || got[0] != c.want[0] {
			t.Fatalf("parseIP(%q) = %v, want %v", c.in, got, c.want)
		}
	}
	// 非法 URL/非 IPv4 host（IsParseDomain 关闭时域名 host 静默丢弃——与域名分支同语义）
	if got := parseIP("http://oa.example.com:8080"); len(got) != 0 {
		t.Fatalf("IsParseDomain 关闭时 URL 域名 host 应丢弃，got %v", got)
	}
	if got := parseIP("http://"); len(got) != 0 {
		t.Fatalf("空 host URL 应丢弃，got %v", got)
	}
	// 回归锚：URL 分支不得吞掉既有形态（分支插在 CIDR 之前）
	if got := parseIP("192.168.1.0/24"); len(got) == 0 {
		t.Fatal("CIDR 分支被 URL 分支破坏")
	}
	if got := parseIP("192.168.111.1-255"); len(got) == 0 {
		t.Fatal("IP 段分支被 URL 分支破坏")
	}
}

func TestParseSingleIPWithChanURLForm(t *testing.T) {
	// URL 显式端口 → 输出 host:port（单条，管线下游按 host:port 精确扫描）
	ch := make(chan string, 8)
	parseSingleIPWithChan("http://127.0.0.1:8080", ch, true)
	close(ch)
	var got []string
	for v := range ch {
		got = append(got, v)
	}
	if len(got) != 1 || got[0] != "127.0.0.1:8080" {
		t.Fatalf("URL 显式端口应输出 127.0.0.1:8080 单条，got %v", got)
	}
	// URL 无显式端口 + ipOnly → 输出 host
	ch2 := make(chan string, 8)
	parseSingleIPWithChan("http://127.0.0.1", ch2, true)
	close(ch2)
	got = nil
	for v := range ch2 {
		got = append(got, v)
	}
	if len(got) != 1 || got[0] != "127.0.0.1" {
		t.Fatalf("URL 无端口 ipOnly 应输出 host，got %v", got)
	}
	// 回归锚：IP 段在 URL 分支之后仍正常展开（小 range——"10" 简写展开 /8 千万级会撑爆测试）
	ch3 := make(chan string, 8)
	parseSingleIPWithChan("127.0.0.1-127.0.0.3", ch3, true)
	close(ch3)
	count := 0
	for v := range ch3 {
		count++
		if !strings.HasPrefix(v, "127.0.0.") {
			t.Fatalf("段展开异常: %q", v)
		}
	}
	if count != 3 {
		t.Fatalf("127.0.0.1-127.0.0.3 应展开 3 个 IP，got %d", count)
	}
}
