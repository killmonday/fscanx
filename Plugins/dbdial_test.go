package Plugins

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/killmonday/fscanx/common"
)

// fakeSocks5Server 最小 RFC1928 服务端：完成无认证握手、应答 CONNECT 并记录目标地址后关闭连接。
// hang=true 模拟半死代理：accept 后不回 greeting（socks5 握手读若超时管控缺失会永久挂死）。
type fakeSocks5Server struct {
	ln   net.Listener
	mu   sync.Mutex
	tgts []string
	hang bool
	done chan struct{}
}

func newFakeSocks5Server(t *testing.T, hang bool) *fakeSocks5Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &fakeSocks5Server{ln: ln, hang: hang, done: make(chan struct{})}
	go s.serve()
	return s
}

func (s *fakeSocks5Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			close(s.done)
			return
		}
		go s.handle(c)
	}
}

func (s *fakeSocks5Server) handle(c net.Conn) {
	defer c.Close()
	if s.hang {
		select {
		case <-s.done:
		case <-time.After(10 * time.Minute):
		}
		return
	}
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil { // [VER nMethods]
		return
	}
	if _, err := io.ReadFull(c, make([]byte, int(hdr[1]))); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil { // 选无认证
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil { // [VER CMD RSV ATYP]
		return
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03: // 域名
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	case 0x04: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb)
	// 应答成功后关闭：客户端协议握手预期失败（本测试只验证拨号路径经代理且目标正确）
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	s.mu.Lock()
	s.tgts = append(s.tgts, net.JoinHostPort(host, strconv.Itoa(int(port))))
	s.mu.Unlock()
}

func (s *fakeSocks5Server) targets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.tgts...)
}

func (s *fakeSocks5Server) addr() string { return s.ln.Addr().String() }

func (s *fakeSocks5Server) close() {
	s.ln.Close()
	<-s.done
}

func withSocks5(t *testing.T, addr string, fn func()) {
	t.Helper()
	oldProxy, oldTO := common.Socks5Proxy, common.TcpTimeout
	common.Socks5Proxy = "socks5://" + addr
	common.TcpTimeout = 2
	defer func() {
		common.Socks5Proxy = oldProxy
		common.TcpTimeout = oldTO
	}()
	fn()
}

func containsTarget(t *testing.T, tgts []string, want string) {
	t.Helper()
	for _, g := range tgts {
		if g == want {
			return
		}
	}
	t.Fatalf("socks5 CONNECT targets = %v, want contains %s", tgts, want)
}

// mysql/mssql/postgres 拨号经代理：CONNECT 目标正确记录（协议握手失败属预期）。
func TestDbDialViaSocks5(t *testing.T) {
	srv := newFakeSocks5Server(t, false)
	defer srv.close()
	const want = "127.0.0.1:1"
	withSocks5(t, srv.addr(), func() {
		// 按协议归因断言（reviewer MEDIUM-1）：每家调用后必须带来新的代理 CONNECT 记录，
		// 单家注入静默退化直连时立即失败，不被其余两家掩盖。
		steps := []struct {
			name string
			call func() (bool, error)
		}{
			{"mysql", func() (bool, error) { return MysqlConn(&common.HostInfo{Host: "127.0.0.1", Ports: "1"}, "root", "toor") }},
			{"mssql", func() (bool, error) { return MssqlConn(&common.HostInfo{Host: "127.0.0.1", Ports: "1"}, "sa", "pass") }},
			{"postgres", func() (bool, error) { return PostgresConn(&common.HostInfo{Host: "127.0.0.1", Ports: "1"}, "pg", "pass") }},
		}
		for _, st := range steps {
			before := len(srv.targets())
			flag, err := st.call()
			if flag || err == nil {
				t.Fatalf("%s: flag=%v err=%v, want fail", st.name, flag, err)
			}
			after := len(srv.targets())
			if after <= before {
				t.Fatalf("%s: dial not proxied (targets %d -> %d)", st.name, before, after)
			}
			containsTarget(t, srv.targets()[before:after], want)
			t.Logf("%s proxied %d dial(s)", st.name, len(srv.targets())-before)
		}
	})
}

// 死代理（TCP 可连、握手不回包）不得挂死拨号——反卡死契约的直接回归。
// 修复前：socks5 客户端握手读无 deadline（Dial() 传 Background），此处永久阻塞。
func TestDbDialDeadProxyNotHang(t *testing.T) {
	srv := newFakeSocks5Server(t, true)
	defer srv.close()
	withSocks5(t, srv.addr(), func() {
		start := time.Now()
		done := make(chan error, 1)
		go func() {
			_, err := MysqlConn(&common.HostInfo{Host: "127.0.0.1", Ports: "1"}, "root", "x")
			done <- err
		}()
		select {
		case err := <-done:
			if d := time.Since(start); d > 6*time.Second {
				t.Fatalf("dead proxy: returned but too slow: %v", d)
			}
			if err == nil {
				t.Fatal("dead proxy: expect dial error")
			}
		case <-time.After(15 * time.Second):
			t.Fatal("hang: dead proxy blocked db dial — violates anti-hang contract")
		}
	})
}

// oracle 无注入口：-socks5 下保持直连（代理端零记录）且不 panic。
func TestOracleSocks5DirectFallback(t *testing.T) {
	srv := newFakeSocks5Server(t, false)
	defer srv.close()
	withSocks5(t, srv.addr(), func() {
		if flag, err := OracleConn(&common.HostInfo{Host: "127.0.0.1", Ports: "1"}, "sys", "ora"); flag || err == nil {
			t.Fatalf("oracle: flag=%v err=%v, want fail", flag, err)
		}
	})
	if n := len(srv.targets()); n != 0 {
		t.Fatalf("oracle unexpectedly proxied: %v", srv.targets())
	}
}

// 非 socks5 回归：注入路径退化为直连，不可达目标返回错误（行为等价、快速失败）。
func TestDbDialDirectRegression(t *testing.T) {
	oldTO := common.TcpTimeout
	common.TcpTimeout = 1
	defer func() { common.TcpTimeout = oldTO }()
	if _, err := MysqlConn(&common.HostInfo{Host: "127.0.0.1", Ports: "1"}, "root", "x"); err == nil {
		t.Fatal("expect dial error on unreachable port")
	}
}
