package main

// 出口拨号最小实现（开源基础版）：代理中心不随开源发布（proxies 表与代理 CRUD 移除），
// resolveTaskDialer 仅支持直连——''=跟随全局与 direct 同义（全局默认代理位不存在），
// proxy:<id> 诚实报错不静默直连。类型与语义对齐内部版 proxycenter.go，指纹/POC 调试
// 通道共用；直连路径行为与内部版逐字节同源（硬超时 + panic 防护 + client 工厂）。

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

const proxyDialTimeout = 10 * time.Second

// taskDialFunc 任务出口拨号签名。
type taskDialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// proxyDialError 拨号失败标记（调试通道据此给指导性文案；仅错误路径使用）。
type proxyDialError struct{ msg string }

func (e *proxyDialError) Error() string { return e.msg }

// resolveTaskDialer 代理策略解析（开源基础版：恒直连）。
func resolveTaskDialer(db *sql.DB, policy string) (taskDialFunc, func(time.Duration) *http.Client, bool, error) {
	if strings.HasPrefix(policy, "proxy:") {
		return nil, nil, false, &proxyDialError{msg: "开源基础版不含代理中心，proxy:<id> 策略不可用"}
	}
	d := directTaskDial()
	return d, taskHTTPClientFactory(d), false, nil
}

// directTaskDial 直连拨号（硬超时 + panic 防护，内部版同源）。
func directTaskDial() taskDialFunc {
	d := &net.Dialer{Timeout: proxyDialTimeout, KeepAlive: time.Second}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialWithGuard(func() (net.Conn, error) {
			cctx, cancel := context.WithTimeout(ctx, proxyDialTimeout)
			defer cancel()
			return d.DialContext(cctx, network, address)
		})
	}
}

// dialWithGuard 拨号 panic 防护（内部版同源——驱动异常转显式错误不崩进程）。
func dialWithGuard(f func() (net.Conn, error)) (conn net.Conn, err error) {
	defer func() {
		if r := recover(); r != nil {
			conn, err = nil, &proxyDialError{msg: fmt.Sprintf("拨号内部异常: %v", r)}
		}
	}()
	return f()
}

// taskHTTPClientFactory 按拨号器构造 http client 工厂（内部版直连语义同源：
// 单 host 单连接 + 自管超时 + 自签证书放行——调试目标常见自签）。
func taskHTTPClientFactory(dial taskDialFunc) func(time.Duration) *http.Client {
	return func(timeout time.Duration) *http.Client {
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		tr := &http.Transport{
			DialContext:           dial,
			MaxConnsPerHost:       1,
			MaxIdleConnsPerHost:   1,
			MaxIdleConns:          1,
			IdleConnTimeout:       time.Second,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true},
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: timeout,
			DisableKeepAlives:     true,
			ForceAttemptHTTP2:     false,
		}
		return &http.Client{Transport: tr, Timeout: timeout}
	}
}
