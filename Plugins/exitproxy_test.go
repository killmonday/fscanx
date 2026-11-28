package Plugins

import (
	"testing"
	"time"

	fingersender "github.com/killmonday/fscanx/mylib/finger/common"
	"github.com/killmonday/fscanx/mylib/grdp/glog"
	"github.com/killmonday/fscanx/mylib/grdp/login"
	"github.com/killmonday/fscanx/mylib/grdp/protocol/x224"
)

// finger 主动探测 sender 拨号经代理收口（BL-PRX-002：sendTCP/sendTLS 改走 WrapperTCP）。
func TestFingerSenderDialViaSocks5(t *testing.T) {
	srv := newFakeSocks5Server(t, false)
	defer srv.close()
	withSocks5(t, srv.addr(), func() {
		s := fingersender.NewServiceSender(2 * time.Second)
		// 按路径归因断言（对齐 dbdial_test 先例）：tcp/tls 各自必须带来新的代理 CONNECT 记录
		before := len(srv.targets())
		if _, err := s.Send("127.0.0.1", "1", []byte("\x03\x00\x00\x0e\x0f"), "tcp"); err == nil {
			t.Fatal("sender tcp: expect conn/protocol error")
		}
		if after := len(srv.targets()); after <= before {
			t.Fatalf("sender tcp: dial not proxied (targets %d -> %d)", before, after)
		}
		before = len(srv.targets())
		if _, err := s.Send("127.0.0.1", "1", []byte("x"), "tls"); err == nil {
			t.Fatal("sender tls: expect handshake error")
		}
		if after := len(srv.targets()); after <= before {
			t.Fatalf("sender tls: dial not proxied (targets %d -> %d)", before, after)
		}
		containsTarget(t, srv.targets(), "127.0.0.1:1")
	})
}

// rdp login 拨号经代理（BL-PRX-002：赋值移至插件入口后，ProbeOSInfo/Crack 全链路走代理设定）。
// 无 RDP 真机：以 fake socks5 的 CONNECT 记录为拨号路径证据，协议握手失败属预期。
func TestRdpLoginDialViaSocks5(t *testing.T) {
	srv := newFakeSocks5Server(t, false)
	defer srv.close()
	old := login.Socks5Proxy
	login.Socks5Proxy = "socks5://" + srv.addr()
	defer func() { login.Socks5Proxy = old }()
	g := login.NewClient("127.0.0.1:1", glog.NONE)
	_ = g.ProbeOSInfo("127.0.0.1:1", "", "", "", 2, x224.PROTOCOL_HYBRID)
	containsTarget(t, srv.targets(), "127.0.0.1:1")
}

// grdp 裸拨号点对齐超时版后的反卡死回归（BL-PRX-002⑤）：死代理不挂死。
func TestRdpLoginDeadProxyNotHang(t *testing.T) {
	srv := newFakeSocks5Server(t, true)
	defer srv.close()
	old := login.Socks5Proxy
	login.Socks5Proxy = "socks5://" + srv.addr()
	defer func() { login.Socks5Proxy = old }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		g := login.NewClient("127.0.0.1:1", glog.NONE)
		_ = g.ProbeOSInfo("127.0.0.1:1", "", "", "", 1, x224.PROTOCOL_HYBRID)
	}()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("hang: grdp dial blocked on dead proxy")
	}
}
