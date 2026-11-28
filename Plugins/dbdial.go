package Plugins

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/denisenkom/go-mssqldb"
	"github.com/go-sql-driver/mysql"
	"github.com/killmonday/fscanx/common"
	"github.com/lib/pq"
)

// dbDialNetwork 注册进 mysql 驱动的自定义网络名：DSN 中 tcp(...) 替换为 dbDialNetwork(...) 后，
// 连接建立即走 dbDialConn（统一经 common.WrapperTCP 出口——socks5 有值经代理，空值直连，
// 与 CLI 其余插件同一收口）。BL-PRX-001：修复数据库驱动 DSN 内部拨号绕过代理的存量缺陷。
const dbDialNetwork = "fscanx"

var dbDialRegisterOnce sync.Once

// dbDialConn 统一数据库拨号。反卡死契约：自带硬超时与 panic recover，代理异常只导致本次
// 连接失败返回 error，绝不阻塞调用方扫描循环。连接成功后保留 WrapperTCP 设置的绝对读写
// deadline（=超时值）作为驱动层兜底上限——与插件 db.SetConnMaxLifetime(TcpTimeout) 语义
// 同源，凭据验证（Ping）量级远小于该值，不会误杀（postgres 例外：pq 在启动握手完成后主动
// 清除 socket deadline，超时兜底由池层 ConnMaxLifetime 承担）。
func dbDialConn(ctx context.Context, network, address string) (net.Conn, error) {
	return dbDialConnWithTimeout(ctx, network, address, 0)
}

func dbDialConnWithTimeout(_ context.Context, network, address string, timeout time.Duration) (conn net.Conn, err error) {
	defer func() {
		if r := recover(); r != nil {
			conn = nil
			err = fmt.Errorf("db dial panic: %v", r)
		}
	}()
	if timeout <= 0 {
		timeout = time.Duration(common.TcpTimeout) * time.Second
	}
	if timeout <= 0 {
		timeout = 5 * time.Second // 双重防零值：拨号必须有硬上限（测试/异常初始化兜底）
	}
	return common.WrapperTCP(network, address, &net.Dialer{Timeout: timeout})
}

// openMysqlDB 注入拨号的 mysql 打开器（官方注入口 mysql.RegisterDialContext，map 覆盖式注册）。
// ParseDSN 后改 Net 字段再 FormatDSN——不做字符串替换手术，密码含 "@tcp(" 字面时无错位风险。
func openMysqlDB(dsn string) (*sql.DB, error) {
	dbDialRegisterOnce.Do(func() {
		mysql.RegisterDialContext(dbDialNetwork, func(ctx context.Context, addr string) (net.Conn, error) {
			return dbDialConn(ctx, "tcp", addr)
		})
	})
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	cfg.Net = dbDialNetwork
	return sql.Open("mysql", cfg.FormatDSN())
}

// dbMssqlDialer 实现 go-mssqldb 的 Dialer 接口（官方注入口 msdsn.Config.Dialer）。
type dbMssqlDialer struct{}

func (dbMssqlDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return dbDialConn(ctx, network, address)
}

// openMssqlDB 注入拨号的 mssql 打开器（官方注入口：Connector.Dialer 可导出字段，
// getDialer 优先取它做全部网络连接）。
func openMssqlDB(dsn string) (*sql.DB, error) {
	conn, err := mssql.NewConnector(dsn)
	if err != nil {
		return nil, err
	}
	conn.Dialer = dbMssqlDialer{}
	return sql.OpenDB(conn), nil
}

// dbPqDialer 实现 lib/pq 的 Dialer 接口（官方注入口 pq.DialOpen）。
type dbPqDialer struct{}

func (dbPqDialer) Dial(network, address string) (net.Conn, error) {
	return dbDialConn(context.Background(), network, address)
}

func (dbPqDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	// timeout 来自 pq 的 connect_timeout（DSN 参数，秒）；0 时回退 TcpTimeout。
	return dbDialConnWithTimeout(context.Background(), network, address, timeout)
}

// dbPqConnector 薄封装 driver.Connector（pq 无导出 NewConnector，DialOpen 为官方拨号注入口）。
type dbPqConnector struct {
	dsn    string
	dialer dbPqDialer
}

func (c *dbPqConnector) Connect(ctx context.Context) (driver.Conn, error) {
	// pq.DialOpen 不接收 ctx；dial 层硬超时兜底，DSN 另带 connect_timeout 双保险。
	return pq.DialOpen(c.dialer, c.dsn)
}

func (c *dbPqConnector) Driver() driver.Driver { return pq.Driver{} }

// openPostgresDB 注入拨号的 postgres 打开器。
func openPostgresDB(dsn string) *sql.DB {
	return sql.OpenDB(&dbPqConnector{dsn: dsn})
}

var oracleSocks5WarnOnce sync.Once

// warnOracleNoProxyDial：go-ora v2.5.3 无公开拨号注入口（network/session.go 内部 net.Dialer），
// -socks5 下 oracle 爆破保持直连，仅告警一次（Printf 直打终端不进 result.txt，过程信息先例见模块 04）。
func warnOracleNoProxyDial() {
	oracleSocks5WarnOnce.Do(func() {
		fmt.Printf("[-] notice: oracle driver has no dialer hook, -socks5 will not cover oracle brute-force (direct connection)\n")
	})
}
