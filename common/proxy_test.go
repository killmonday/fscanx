package common

import (
	"strings"
	"testing"
)

// GetProxyDialer 三态收紧回归（BL-PRX-002）：直连/socks5 解析失败两分支都必须返回
// 非 nil 且可调用的 Dial——旧实现在解析失败分支返回 nil，消费方（mylib/ftp）类型断言
// 全落空导致 dialFunc 为 nil，调用即 panic。
func TestGetProxyDialerNeverNil(t *testing.T) {
	oldProxy, oldTO := Socks5Proxy, TcpTimeout
	defer func() { Socks5Proxy, TcpTimeout = oldProxy, oldTO }()
	TcpTimeout = 1

	Socks5Proxy = ""
	if d := GetProxyDialer(); d == nil {
		t.Fatal("direct branch: nil dialer")
	} else if _, err := d.Dial("tcp", "127.0.0.1:1"); err == nil {
		t.Fatal("direct branch: expect dial error on unreachable port")
	} else if strings.Contains(err.Error(), "mismatched local address type") {
		// 回归锚：直连分支 LocalAddr 误用 UDPAddr 曾使全部 TCP 拨号失败（reviewer CRITICAL-1）
		t.Fatalf("direct branch: mismatched local address type regression: %v", err)
	}

	// 非法 socks5 URL：解析失败回退直连（旧实现返回 nil 的 panic 缺口）
	Socks5Proxy = "socks5://%zz"
	if d := GetProxyDialer(); d == nil {
		t.Fatal("bad socks5 branch: nil dialer (old nil-panic gap)")
	} else if _, err := d.Dial("tcp", "127.0.0.1:1"); err == nil {
		t.Fatal("bad socks5 branch: expect dial error")
	}

	// 非 socks5 scheme：同样回退直连
	Socks5Proxy = "http://127.0.0.1:1"
	if d := GetProxyDialer(); d == nil {
		t.Fatal("wrong scheme branch: nil dialer")
	}
}
