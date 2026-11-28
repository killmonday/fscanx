package simplenet

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/killmonday/fscanx/common"
)

var RegHttpResp = regexp.MustCompile(`HTTP\/\S+\s+[\d]{3}\s+`)
var BufPool = sync.Pool{
	New: func() any {
		// 预分配 32KB buffer（适中）
		return make([]byte, 16*1024)
	},
}

// DialFunc 拨号注入点签名（对齐 common.GetConn）。
type DialFunc func(network, addr string, timeout time.Duration) (net.Conn, error)

// dialHook 可选拨号注入点（零值=默认 common.GetConn 收口路径，CLI 行为零变化）。
// web 任务侧（端口扫描 runner）经 SetDialHook 把 gonmap 探测流量接入任务级代理解析
// dialer——对齐出口代理「驱动注入口」范式（不碰 common.Socks5Proxy 全局）。
// atomic 存取：ScanTimeout 的内部探测 goroutine 可能活过任务生命周期（孤儿探针），
// 并发读写无锁不安全；设置方仍须串行覆写（端口扫描任务同类型互斥保证），且**不恢复零值**——
// 保留任务 ctx 已取消的钩子让孤儿探针快速失败，若清零则孤儿回落 common.GetConn 直连泄露真实出口。
var dialHook atomic.Value // 存 DialFunc

// SetDialHook 设置拨号注入点（web 任务启动时调用；串行覆写约束见上）。
func SetDialHook(f DialFunc) { dialHook.Store(&f) }

// HasDialHook 注入点是否生效（内核分支决策用，如 53 端口 DnsScan 的 UDP 直连在
// 注入生效时禁用——UDP 无法经 TCP 代理，直连会泄露出口）。
func HasDialHook() bool { return dialHook.Load() != nil }

// Dial gonmap 全部网络出口的共用拨号入口：钩子优先，缺省走 common 收口。
// gonmap 的整体超时兜底探测（type-nmap.go ScanTimeout）也走这里——web 任务侧
// 钩子生效时兜底探测同样经任务代理，不泄露直连。
func Dial(netloc string, duration time.Duration) (net.Conn, error) {
	if f, ok := dialHook.Load().(*DialFunc); ok && f != nil {
		return (*f)("tcp", netloc, duration)
	}
	return common.GetConn("tcp", netloc, duration)
}

func tcpSend(netloc string, data string, duration time.Duration) (string, bool) {
	isOpen := false
	conn, err := Dial(netloc, duration)
	conn.SetDeadline(time.Now().Add(duration))

	if conn != nil {
		isOpen = true
		defer conn.Close()
	}
	if err != nil {
		return "", isOpen
	}

	// 设置套接字延迟关闭选项，当调用 conn.Close() 时，立即关闭连接，不等待任何未发送或未确认的数据
	if _, ok := conn.(*net.TCPConn); ok {
		err = conn.(*net.TCPConn).SetLinger(0)
		if err != nil {
			fmt.Println("set socket delay close fail:", err)
			return "", isOpen
		}
	}

	_, err = conn.Write([]byte(data))
	if err != nil {
		return "", isOpen
	}
	//读取数据
	buf := BufPool.Get().([]byte)
	defer BufPool.Put(buf)
	n, _ := conn.Read(buf)
	conn.Close()
	return string(buf[:n]), isOpen
}

// 打印单个证书信息
func printCertificate(cert *x509.Certificate) string {
	//fmt.Printf("  Subject: %s\n", cert.Subject)
	//fmt.Printf("  Issuer: %s\n", cert.Issuer)
	//fmt.Printf("  Valid From: %s\n", cert.NotBefore)
	//fmt.Printf("  Valid To: %s\n", cert.NotAfter)
	//fmt.Printf("  DNS Names: %v\n", cert.DNSNames)
	//info := fmt.Sprintf("wadbm[Cert: _subject:%s; _issuer:%s]\n", cert.Subject, cert.Issuer)
	info := fmt.Sprintf("wadbm[Cert: %s]\n", cert.Subject)
	return info
}

func tlsSend(netloc string, data string, duration time.Duration) (string, bool) {
	defer func() {
		if r := recover(); r != nil {
			//fmt.Printf("[CRITICAL] tlsSend panic: %v\n", r)
		}
	}()
	isOpen := false
	config := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
	}

	socksconn, err := Dial(netloc, duration)
	if err != nil {
		return "", isOpen
	}
	if socksconn != nil {
		defer socksconn.Close()
		isOpen = true
	}
	// 设置套接字延迟关闭选项，当调用 conn.Close() 时，立即关闭连接，不等待任何未发送或未确认的数据
	if _, ok := socksconn.(*net.TCPConn); ok {
		err = socksconn.(*net.TCPConn).SetLinger(0)
		if err != nil {
			fmt.Println("set socket delay close fail:", err)
			return "", isOpen
		}
	}

	conn := tls.Client(socksconn, config)
	if conn != nil {
		defer conn.Close()
	} else {
		return "", isOpen
	}

	err = conn.Handshake()
	if err != nil {
		//fmt.Println("TLS handshake failed: %v", err)
		return "", isOpen
	}

	_, err = io.WriteString(conn, data)
	if err != nil {
		return "", isOpen
	}
	//读取数据
	buf := BufPool.Get().([]byte)
	defer BufPool.Put(buf)
	conn.SetDeadline(time.Now().Add(duration))
	n, _ := conn.Read(buf)
	return string(buf[:n]), isOpen

}

func Send(tls bool, netloc string, data string, duration time.Duration) (string, bool) {
	if tls {
		//return tlsSend(protocol, netloc, data, duration, size)
		return tlsSend(netloc, data, duration)
	} else {
		//return tcpSend(protocol, netloc, data, duration, size)
		return tcpSend(netloc, data, duration)
	}
}
