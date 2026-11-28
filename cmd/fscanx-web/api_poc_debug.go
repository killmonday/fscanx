package main

// POC 在线调试 API（BL-TOOL-002）：已加载 POC 名单 + 单发调试执行（完整请求/响应捕获 +
// 命中判定）。加法纪律：PocScan.EnsureLoaded / lib.DoRequestHook / lib.DebugClient 均为
// CLI 恒 nil 的加法通道（plan 前置验证结论——web 进程 POC 引擎此前从未执行，调试通道
// 独立构造，不触碰 lib 全局 client）。
//
// 上限纪律：超时缺省 30s 上限 120s（多 rule POC 逐 rule 请求）；捕获 ≤64 条（到顶自动
// 摘钩，爆破组合防淹没）；POC 名精确匹配（路径遍历防御——只接受已加载库内名单）。

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/killmonday/fscanx/PocScan"
	"github.com/killmonday/fscanx/PocScan/lib"
)

// pocDebugWindow 调试通道互斥（开源基础版）：内部版经任务引擎 kernelwindow 组与任务双向
// 互斥，开源版无任务引擎——保留调试侧自身串行（并发调试互踩 PocScan 进程级输出捕获全局
// MuteOutput/ResultSink/调试捕获对），TryLock 占位、执行完释放。
var pocDebugWindow sync.Mutex

// pocLoadedItem 名单条目（库内已加载视角，区别于 /api/pocs 的 yaml 文件维护视角）。
type pocLoadedItem struct {
	Name        string `json:"name"`
	Author      string `json:"author"`
	Description string `json:"description"`
	Version     string `json:"version"`
	Always      bool   `json:"always"`
}

// GET /api/poc_loaded?keyword= —— 引擎已加载 POC 名单（EnsureLoaded 后读 PocScan.AllPocs）。
func (s *server) pocLoaded(w http.ResponseWriter, r *http.Request) {
	PocScan.EnsureLoaded()
	kw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("keyword")))
	out := []pocLoadedItem{}
	for _, p := range PocScan.AllPocs {
		if kw != "" && !strings.Contains(strings.ToLower(p.Name), kw) {
			continue
		}
		out = append(out, pocLoadedItem{Name: p.Name, Author: p.Detail.Author,
			Description: p.Detail.Description, Version: p.Detail.Version, Always: p.Always})
	}
	writeJSON(w, map[string]interface{}{"pocs": out})
}

// pocDebugReq 调试请求体。
type pocDebugReq struct {
	PocName     string            `json:"poc_name"`     // 库内已加载 POC 名（精确匹配）
	Target      string            `json:"target"`       // scheme://host[:port]（rule.Path 拼接基准）
	Overrides   map[string]string `json:"overrides"`    // set 变量覆盖（同名 key 后写生效）
	ProxyPolicy string            `json:"proxy_policy"` // ''=跟随全局 / direct / proxy:<id>
	TimeoutS    int               `json:"timeout_s"`    // 缺省 30，上限 120（多 rule 逐 rule 请求整体超时）
}

// POST /api/poc_debug —— 单发调试执行（完整请求/响应捕获 + 命中判定）。
func (s *server) pocDebug(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpErrorf(w, "POST only")
		return
	}
	var req pocDebugReq
	if !readJSON(w, r, &req) {
		return
	}
	// 调试通道串行（开源基础版）：并发调试互踩 PocScan 进程级输出捕获全局，
	// TryLock 占位、执行完释放；占用中明确拒绝不排队
	if !pocDebugWindow.TryLock() {
		httpErrorf(w, "调试执行中——调试通道为防输出串扰串行（占用中），请稍候占用方完成后再试")
		return
	}
	defer pocDebugWindow.Unlock()
	PocScan.EnsureLoaded()
	name := strings.TrimSpace(req.PocName)
	var poc *lib.Poc
	for _, p := range PocScan.AllPocs {
		if p.Name == name {
			poc = p
			break
		}
	}
	if poc == nil {
		httpErrorf(w, "POC %q 不在已加载库内（名单见 /api/poc_loaded；外置 poc 需在二进制旁 pocs/ 或 -pocpath）——未触发任何请求", req.PocName)
		return
	}
	target := strings.TrimSpace(req.Target)
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		httpErrorf(w, "target 需带 http:// 或 https:// 前缀，收到 %q", req.Target)
		return
	}
	if req.TimeoutS <= 0 {
		req.TimeoutS = 30
	}
	if req.TimeoutS > 120 {
		req.TimeoutS = 120
	}
	timeout := time.Duration(req.TimeoutS) * time.Second

	// 调试通道独立构造（任务级拨号收口——socks5/http-CONNECT 全支持；不触碰 lib 全局 client）
	dial, _, viaProxy, derr := resolveTaskDialer(s.taskDB, req.ProxyPolicy)
	if derr != nil {
		httpErrorf(w, "代理策略解析失败，调试中止: %v", derr)
		return
	}
	tr := &http.Transport{
		DialContext:           dial,
		MaxConnsPerHost:       4,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
	}
	pair := [2]*http.Client{
		{Transport: tr, Timeout: timeout},
		{Transport: tr, Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }},
	}
	hit, group, captures, successLines, xerr := PocScan.DebugExecute(target, poc, req.Overrides, pair, PocScan.MaxDebugCaptures)
	if xerr != nil {
		if errors.Is(xerr, PocScan.ErrDebugBusy) {
			httpErrorf(w, "%v", xerr)
			return
		}
		httpErrorf(w, "调试执行失败: %v", xerr)
		return
	}
	notes := []string{}
	if viaProxy {
		notes = append(notes, "外呼经任务代理出口（socks5/http-CONNECT 全支持）")
	} else {
		notes = append(notes, "外呼直连（任务未配置代理）")
	}
	if len(captures) >= PocScan.MaxDebugCaptures {
		notes = append(notes, fmt.Sprintf("捕获已达 %d 条上限自动截断（爆破组合型 POC——结果判定不受影响）", PocScan.MaxDebugCaptures))
	}
	writeJSON(w, map[string]interface{}{
		"hit":      hit,
		"group":    group,
		"poc_name": poc.Name,
		"detail": map[string]interface{}{
			"author": poc.Detail.Author, "description": poc.Detail.Description,
			"version": poc.Detail.Version, "links": poc.Detail.Links,
		},
		"captures":      captures,
		"success_lines": successLines,
		"notes":         notes,
	})
}
