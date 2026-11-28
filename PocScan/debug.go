package PocScan

// POC 调试执行（BL-TOOL-002）：EnsureLoaded + 单发执行 + 变量覆盖 + 捕获通道管理。
// 全部为加法（CLI 路径 hook/DebugClient 恒 nil，行为不变——plan 决策 1）。
// 互斥：DebugClient/DoRequestHook 为全局单值，同时只允许一个调试执行（TryLock 占用
// 中明确报错；单兵场景串行足够）。

import (
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"sync"

	"github.com/killmonday/fscanx/PocScan/lib"
	"github.com/killmonday/fscanx/common"
)

// debugExecMu 调试执行互斥（防并发调试互踩全局 DebugClient/hook 单值）。
var debugExecMu sync.Mutex

// ErrDebugBusy 已有调试执行中（sentinel——API 层 errors.Is 判定，reviewer L3）。
var ErrDebugBusy = errors.New("已有调试执行中，请稍后再试")

// MaxDebugCaptures 单次调试捕获上限（到顶自动摘钩——clustersend 爆破组合防淹没；
// API 截断 note 与摘钩阈值同源此常量，reviewer L2）。
const MaxDebugCaptures = 64

// DebugPocCapture 单次 HTTP 交换捕获（请求要素 + 响应 + 请求体原文）。
type DebugPocCapture struct {
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body"`
	Status      int               `json:"status"`
	RespHeaders map[string]string `json:"resp_headers"`
	RespBody    string            `json:"resp_body"`
	Err         string            `json:"err,omitempty"`
}

// DebugExecute 单发调试执行：返回命中判定、分组名、捕获序列与命中产出行（successLines——
// clusterpoc 经 LogSuccess 的命中行：continue 型 return 不反映中途命中，且全局 sink 若被
// 并发任务占用会造成跨任务污染——调试窗口接管收集进响应，reviewer M1）。clientPair =
// [带跳转, 不带跳转] 调试通道（web 侧按代理三态构造；两 client 须共享同一 transport 配置
// 仅 CheckRedirect 差异）。窗口内 MuteOutput 静音（防 stdout 刷屏与 result.txt 泄漏，
// 保存/恢复原值不破坏并发任务窗口）。maxCaptures 捕获上限（0=MaxDebugCaptures；到顶自动
// 摘钩，截断由调用方按数量判断）。
func DebugExecute(target string, poc *lib.Poc, overrides map[string]string, clientPair [2]*http.Client, maxCaptures int) (hit bool, groupName string, captures []DebugPocCapture, successLines []string, err error) {
	if !debugExecMu.TryLock() {
		return false, "", nil, nil, ErrDebugBusy
	}
	defer debugExecMu.Unlock()
	EnsureLoaded()
	if poc == nil {
		return false, "", nil, nil, errors.New("poc 为空")
	}
	req := buildPocRequest(target)
	if req == nil {
		return false, "", nil, nil, fmt.Errorf("目标 URL 非法: %q", target)
	}
	p := clonePocWithOverrides(poc, overrides)
	if maxCaptures <= 0 {
		maxCaptures = MaxDebugCaptures
	}

	var mu sync.Mutex
	captures = []DebugPocCapture{}
	successLines = []string{}
	prevHook := lib.DoRequestHook
	prevClient, prevNoRedir := lib.DebugClient, lib.DebugClientNoRedir
	prevSink := common.ResultSink
	prevMute := common.MuteOutput.Load()
	// 输出面接管（reviewer M1）：命中产出行进调试响应而非并发任务 sink/stdout/result.txt
	common.ResultSink = func(line string) {
		mu.Lock()
		successLines = append(successLines, line)
		mu.Unlock()
	}
	common.MuteOutput.Store(true)
	lib.DebugClient, lib.DebugClientNoRedir = clientPair[0], clientPair[1]
	lib.DoRequestHook = func(hreq *http.Request, resp *lib.Response, reqBody []byte, herr error) {
		mu.Lock()
		defer mu.Unlock()
		if len(captures) >= maxCaptures {
			lib.DoRequestHook = nil // 到上限自动摘钩（后续交换不再捕获）
			return
		}
		c := DebugPocCapture{Method: hreq.Method, URL: hreq.URL.String()}
		c.Headers = map[string]string{}
		for k := range hreq.Header {
			c.Headers[k] = hreq.Header.Get(k)
		}
		if reqBody != nil {
			c.Body = string(reqBody)
		}
		if herr != nil {
			c.Err = herr.Error()
		}
		if resp != nil {
			c.Status = int(resp.Status)
			c.RespHeaders = resp.Headers
			c.RespBody = string(resp.Body)
		}
		captures = append(captures, c)
		if len(captures) >= maxCaptures {
			lib.DoRequestHook = nil
		}
	}
	defer func() {
		lib.DoRequestHook = prevHook
		lib.DebugClient, lib.DebugClientNoRedir = prevClient, prevNoRedir
		common.ResultSink = prevSink
		common.MuteOutput.Store(prevMute)
	}()
	// 引擎 panic → 错误返回（reviewer M3：任务路径有 runPocTask 级 recover，调试路径
	// 直穿 executePoc 需自防——全局恢复由上方 defer 保证，已捕获部分随命名返回值保留）
	defer func() {
		if rec := recover(); rec != nil {
			debug.PrintStack() // 排障留痕（web 进程 stderr）
			hit, groupName, err = false, "", fmt.Errorf("POC 调试内部异常: %v", rec)
		}
	}()

	hit, groupName, derr := lib.DebugRunPoc(req, p)
	return hit, groupName, captures, successLines, derr
}

// clonePocWithOverrides 浅克隆 POC 并合并 set 变量覆盖（Rules/Groups 只读共享；
// overrides 同名 key 追加在后——executePoc 按序求值后写生效）。
func clonePocWithOverrides(p *lib.Poc, overrides map[string]string) *lib.Poc {
	np := *p
	if len(overrides) > 0 {
		set := append(lib.StrMap(nil), p.Set...)
		for k, v := range overrides {
			set = append(set, lib.StrItem{Key: k, Value: v})
		}
		np.Set = set
	}
	return &np
}
