package common

import (
	"context"
	"errors"
	proxy2 "github.com/killmonday/fscanx/mylib/proxy"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var GDialer = &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 1 * time.Second}
var defaultTcpDuration time.Duration
var IsValidSocks5 bool = true
var bufPool = sync.Pool{
	New: func() any {
		return make([]byte, 2)
	},
}
var httpProbe = []byte("GET / HTTP/1.0\r\n\r\n")

func initDialer(timeout time.Duration) {
	local_ip := "0.0.0.0"
	if Iface != "" {
		local_ip = Iface
	}
	net_ip := net.ParseIP(local_ip)
	if net_ip == nil {
		net_ip = net.ParseIP("0.0.0.0")
	}
	local_addr := &net.TCPAddr{
		IP: net_ip, // 替换为你想要使用的本地IP地址
	}
	GDialer.Timeout = timeout
	GDialer.LocalAddr = local_addr
	defaultTcpDuration = time.Duration(TcpTimeout) * time.Second

	//test socks5
	if Socks5Proxy != "" {
		invalidAddr := "255.255.255.255:65531"
		conn, _ := GetConn("tcp4", invalidAddr, defaultTcpDuration)
		if conn != nil {
			IsValidSocks5 = false
			defer conn.Close()
		}
	}
}

func GetConn(network, address string, timeout time.Duration) (net.Conn, error) {
	defer func() {
		if r := recover(); r != nil {
			LogSuccess("[ERROR] Goroutine GetConn panic: %v\n", r)
		}
	}()
	if timeout == GDialer.Timeout {
		return WrapperTCP(network, address, GDialer)
	} else {
		Dialer := &net.Dialer{Timeout: timeout, KeepAlive: 1 * time.Second}
		return WrapperTCP(network, address, Dialer)
	}
}

// GetProxyDialer 返回统一 Dial 接口的拨号器：socks5 配置时经代理（带握手超时），否则直连；
// socks5 地址解析失败回退直连——旧实现该分支返回 nil，消费方类型断言全落空，dialFunc 为 nil
// 时调用即 panic（BL-PRX-002 收紧返回类型并消除该缺口）。
func GetProxyDialer() proxy2.Dialer {
	if Socks5Proxy == "" {
		local_ip := "0.0.0.0"
		if Iface != "" {
			local_ip = Iface
		}
		net_ip := net.ParseIP(local_ip)
		if net_ip == nil {
			net_ip = net.ParseIP("0.0.0.0")
		}
		// TCPAddr：旧代码此处误用 UDPAddr（历史 copy-paste 缺陷）——Go 1.20 net/dial.go 对
		// TCP 拨号遇 UDPAddr hint 无条件报 mismatched local address type；因旧 ftp 断言路径
		// 从未真执行而被掩盖，收口激活后由 reviewer 实证击穿（BL-PRX-002 修复）
		local_addr := &net.TCPAddr{
			IP: net_ip,
		}
		dialer := net.Dialer{Timeout: time.Duration(TcpTimeout) * time.Second, LocalAddr: local_addr}
		return netDialerWrap{nd: &dialer}
	} else {
		forward := &net.Dialer{Timeout: time.Duration(TcpTimeout) * time.Second}
		dialer, err := Socks5Dailer(forward)
		if err != nil {
			return netDialerWrap{nd: forward} // 解析失败回退直连，不再返回 nil
		}
		return timeoutProxyDialer{d: dialer, timeout: time.Duration(TcpTimeout) * time.Second}
	}
}

// dialSocks5WithTimeout 对 socks5 拨号统一施加 ctx 超时。socks5 客户端握手读默认无 deadline
// （mylib/socks 仅在 ctx 带 deadline 时设置，而 Dial() 入口传 Background），半死代理（TCP 可连、
// 握手不回包）会永久挂死调用方——经 ContextDialer 断言让握手阶段纳入超时管控（BL-PRX-001）。
// timeout<=0 时取 5s 硬上限：拨号绝不允许无限期阻塞扫描循环。
func dialSocks5WithTimeout(d proxy2.Dialer, network, address string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if cd, ok := d.(proxy2.ContextDialer); ok {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return cd.DialContext(ctx, network, address)
	}
	return d.Dial(network, address)
}

// timeoutProxyDialer 包装 socks5 dialer 使 Dial() 也带握手超时——GetProxyDialer 的消费方
// （如 mylib/ftp）走 proxy.Dialer 接口的 Dial()，包一层让它们同样获得反卡死保障。
type timeoutProxyDialer struct {
	d       proxy2.Dialer
	timeout time.Duration
}

func (w timeoutProxyDialer) Dial(network, address string) (net.Conn, error) {
	return dialSocks5WithTimeout(w.d, network, address, w.timeout)
}

// netDialerWrap 让 *net.Dialer 满足 proxy.Dialer 接口（Dial 经 DialContext，保留超时语义）。
type netDialerWrap struct{ nd *net.Dialer }

func (w netDialerWrap) Dial(network, address string) (net.Conn, error) {
	return w.nd.DialContext(context.Background(), network, address)
}

// WrapperTCP 建立连接返回conn
func WrapperTCP(network, address string, dia *net.Dialer) (net.Conn, error) {
	var conn net.Conn
	// 无代理
	if Socks5Proxy == "" {
		var err error
		if network == "udp" {
			saddr := strings.Split(address, ":")
			targetIP := saddr[0]
			targetPort, _ := strconv.Atoi(saddr[1])
			udpAddr := &net.UDPAddr{
				IP:   net.ParseIP(targetIP),
				Port: targetPort,
			}
			//fmt.Println("[debug] target and port udp: ", targetIP, targetPort)
			socket, err := net.DialUDP("udp", nil, udpAddr)
			if err != nil {
				return nil, err
			}
			socket.SetDeadline(time.Now().Add(dia.Timeout))
			return socket, nil
		}
		conn, err = dia.Dial(network, address)
		if err != nil {
			if conn != nil {
				conn.Close()
			}
			return nil, err
		}
	} else {
		// 有代理
		dailer, err := Socks5Dailer(dia)
		if err != nil {
			return nil, err
		}
		conn, err = dialSocks5WithTimeout(dailer, network, address, dia.Timeout)
		if err != nil {
			//fmt.Println(err)
			if conn != nil {
				conn.Close()
			}
			return nil, err
		}
		// 如果是不标准的socks5服务，并且没有使用gonmap探测，那么这里会发送http探针，并尝试读取，从而判断目标端口是否真的开放。
		// 如果是有效的socks5服务，则跳过这一步。如果使用了gonmap探测但，也不需要这一步，从NotMatch响应/Open响应+IsValidSocks5可以判断是不是真的开放，NotMatch表示有响应内容只是不匹配任何指纹
		if (IsValidSocks5 == false && UseNmap == false) || (IsValidSocks5 == false && UseNmap == true && NmapInitOK == false) {
			//第一个条件(IsValidSocks5 == false && UseNmap == false) 表示在socks5非标准且gonmap未启用时，此时探测端口开放需要通过socks5通信发送http探针验证端口存活
			//第二个条件(IsValidSocks5 == false && UseNmap == true && NmapInitOK == false) 表示在socks5非标准，虽然启用gonmap但是gonmap库还没有初始化时，也需要发送http探针验证，此时其实是大网段智能探测时用到，只有此时gonmap是未初始化
			//fmt.Println("[debug] 击中额外验证http响应")
			conn.SetDeadline(time.Now().Add(dia.Timeout))
			//发送http请求来测试目标主机+端口是否有响应，在这种socks5代理下，socks5 server并不是最终与目标直接建立连接的机器，没有按照标准socks5 rfc进行响应，无法通过conn来判断目标端口是否开放
			_, err = conn.Write(httpProbe)
			if err != nil {
				if conn != nil {
					conn.Close()
				}
				return nil, err
			}
			buf := bufPool.Get().([]byte)
			defer bufPool.Put(buf)
			//尝试读取
			_, err = conn.Read(buf)
			if err != nil {
				if conn != nil {
					conn.Close()
				}
				return nil, err
			}
			//目标端口真的开放。重新建立一个新连接并返回
			conn.Close()
			conn, err = dialSocks5WithTimeout(dailer, network, address, dia.Timeout)
			if err != nil {
				if conn != nil {
					conn.Close()
				}
				return nil, err
			}
		}

	}

	if err := conn.SetWriteDeadline(time.Now().Add(dia.Timeout)); err != nil {
		return nil, err
	}
	if err := conn.SetReadDeadline(time.Now().Add(dia.Timeout)); err != nil {
		return nil, err
	}

	return conn, nil

}

func Socks5Dailer(forward *net.Dialer) (proxy2.Dialer, error) {
	u, err := url.Parse(Socks5Proxy)
	if err != nil {
		return nil, err
	}
	if strings.ToLower(u.Scheme) != "socks5" {
		return nil, errors.New("Only support socks5")
	}
	address := u.Host
	var auth proxy2.Auth
	var dailer proxy2.Dialer
	if u.User.String() != "" {
		auth = proxy2.Auth{}
		auth.User = u.User.Username()
		password, _ := u.User.Password()
		auth.Password = password
		dailer, err = proxy2.SOCKS5("tcp", address, &auth, forward)
	} else {
		dailer, err = proxy2.SOCKS5("tcp", address, nil, forward)
	}

	if err != nil {
		return nil, err
	}
	return dailer, nil
}
