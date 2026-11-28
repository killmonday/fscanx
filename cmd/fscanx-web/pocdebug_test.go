package main

// POC 在线调试测试（BL-TOOL-002 验收条件）：捕获完整性（请求要素/响应/hit）、命中判定
// 与任务路径一致性（ResultSink 对照锚）、变量覆盖生效、调试通道注入与 CLI 恒 nil 锚
// （hook/DebugClient 用后恢复）、API 名单/执行/不存在 POC 拒绝。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/killmonday/fscanx/PocScan"
	"github.com/killmonday/fscanx/PocScan/lib"
	"github.com/killmonday/fscanx/common"
)

// startPocDebugSite 假靶站：/debug-hit 与 /right 返回命中标记，其余 404。
func startPocDebugSite(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/debug-hit", "/right":
			w.Header().Set("X-Debug", "yes")
			_, _ = w.Write([]byte("debug-marker-ok"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// writeDebugPoc 临时 POC yaml（LoadPocbyPath 加载——与外置 poc 同一装载路径）。
func writeDebugPoc(t *testing.T, name, path, expression string) *lib.Poc {
	t.Helper()
	yamlText := fmt.Sprintf(`name: %s
rules:
  - method: GET
    path: %s
    follow_redirects: false
    expression: |
      %s
detail:
  author: debug-test
`, name, path, expression)
	dir := t.TempDir()
	file := filepath.Join(dir, "poc-debug-test.yml")
	if err := os.WriteFile(file, []byte(yamlText), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := lib.LoadPocbyPath(file)
	if err != nil || p == nil {
		t.Fatalf("POC 加载失败: %v", err)
	}
	return p
}

func startDebugPair(t *testing.T, timeoutS int) [2]*http.Client {
	t.Helper()
	pair := [2]*http.Client{
		{Transport: &http.Transport{}, Timeout: time.Duration(timeoutS) * time.Second},
		{Transport: &http.Transport{}, Timeout: time.Duration(timeoutS) * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }},
	}
	t.Cleanup(func() {
		lib.DebugClient, lib.DebugClientNoRedir = nil, nil
		lib.DoRequestHook = nil
	})
	return pair
}

// 验收 1：完整请求/响应捕获 + 命中判定（命中路径）。
func TestPocDebugCaptureHit(t *testing.T) {
	srv := startPocDebugSite(t)
	poc := writeDebugPoc(t, "poc-debug-hit-test", "/debug-hit", `response.status == 200 && response.body.bcontains(b"debug-marker-ok")`)
	pair := startDebugPair(t, 5)

	hit, group, captures, successLines, err := PocScan.DebugExecute(srv.URL, poc, nil, pair, PocScan.MaxDebugCaptures)
	if err != nil {
		t.Fatalf("DebugExecute: %v", err)
	}
	if !hit {
		t.Fatal("应命中")
	}
	_ = group
	_ = successLines // rules 型命中不经 LogSuccess（runPocTask 层），调试响应行仅 cluster 型产出
	if len(captures) != 1 {
		t.Fatalf("应 1 条捕获: %d", len(captures))
	}
	c := captures[0]
	if c.Method != "GET" || !strings.HasSuffix(c.URL, "/debug-hit") {
		t.Fatalf("捕获请求要素错误: %s %s", c.Method, c.URL)
	}
	if c.Headers["User-agent"] == "" && c.Headers["User-Agent"] == "" {
		t.Fatalf("基准请求 UA 缺失（buildPocRequest 契约）: %v", c.Headers)
	}
	if c.Status != 200 || !strings.Contains(c.RespBody, "debug-marker-ok") {
		t.Fatalf("捕获响应错误: status=%d body=%q", c.Status, c.RespBody)
	}
	// CLI 恒 nil 锚：DebugExecute 退出后 hook/DebugClient 恢复 nil（全局通道零残留）
	if lib.DoRequestHook != nil || lib.DebugClient != nil || lib.DebugClientNoRedir != nil {
		t.Fatal("调试通道用后未恢复 nil（CLI 路径会被污染）")
	}
}

// 未命中路径：捕获仍在、hit=false。
func TestPocDebugMiss(t *testing.T) {
	srv := startPocDebugSite(t)
	poc := writeDebugPoc(t, "poc-debug-miss-test", "/debug-hit", `response.body.bcontains(b"never-matches")`)
	pair := startDebugPair(t, 5)
	hit, _, captures, _, err := PocScan.DebugExecute(srv.URL, poc, nil, pair, PocScan.MaxDebugCaptures)
	if err != nil {
		t.Fatalf("DebugExecute: %v", err)
	}
	if hit {
		t.Fatal("不应命中")
	}
	if len(captures) != 1 {
		t.Fatalf("未命中也应捕获交换: %d", len(captures))
	}
}

// 验收 3：变量覆盖生效（覆盖前 404 未命中，覆盖后命中）。
func TestPocDebugOverride(t *testing.T) {
	srv := startPocDebugSite(t)
	poc := writeDebugPoc(t, "poc-debug-override-test", "/{{var}}", `response.status == 200`)
	pair := startDebugPair(t, 5)

	hit, _, _, _, _ := PocScan.DebugExecute(srv.URL, poc, nil, pair, PocScan.MaxDebugCaptures)
	if hit {
		t.Fatal("未覆盖（path=/wrong 404）不应命中")
	}
	hit2, _, caps2, _, _ := PocScan.DebugExecute(srv.URL, poc, map[string]string{"var": "right"}, pair, PocScan.MaxDebugCaptures)
	if !hit2 {
		t.Fatalf("覆盖 var=right 后应命中")
	}
	if len(caps2) == 0 || !strings.HasSuffix(caps2[0].URL, "/right") {
		t.Fatalf("覆盖应反映到请求路径: %s", caps2[0].URL)
	}
}

// 验收 2：命中判定与任务路径一致——ResultSink 对照锚（CheckMultiPoc 命中经 LogSuccess 产出）。
func TestPocDebugHitConsistency(t *testing.T) {
	srv := startPocDebugSite(t)
	poc := writeDebugPoc(t, "poc-debug-consistency-test", "/debug-hit", `response.status == 200 && response.body.bcontains(b"debug-marker-ok")`)
	pair := startDebugPair(t, 5)

	// 任务路径：CheckMultiPoc → runPocTask → executePoc → LogSuccess（结构化 sink 捕获）。
	// 任务路径走 lib 全局 client——CLI 语义 = Inithttp 初始化（web 进程恒 nil 的事实由
	// 调试通道独立性规避，此处为对照锚还原 CLI 客户端前提）
	if err := lib.InitHttpClient("", 5e9); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lib.Client, lib.ClientNoRedirect, lib.PocClient, lib.PocClientNoRedir = nil, nil, nil, nil })
	var mu sync.Mutex
	taskHits := []string{}
	prevSink := common.ResultSink
	common.ResultSink = func(line string) {
		mu.Lock()
		taskHits = append(taskHits, line)
		mu.Unlock()
	}
	t.Cleanup(func() { common.ResultSink = prevSink })
	req, err := http.NewRequest("GET", srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	lib.CheckMultiPoc(req, []*lib.Poc{poc}, 1)
	mu.Lock()
	nTask := len(taskHits)
	mu.Unlock()

	// 调试路径：同一漏斗
	debugHit, _, _, _, _ := PocScan.DebugExecute(srv.URL, poc, nil, pair, PocScan.MaxDebugCaptures)
	if nTask != 1 {
		t.Fatalf("任务路径应 1 条命中产出: %d", nTask)
	}
	if !debugHit {
		t.Fatal("调试路径应同样命中（判定与任务路径一致性破坏）")
	}
}

// API 级：已加载名单（embed 76 条）/不存在 POC 拒绝（不触发任何请求）/真实库内 POC 执行。
func TestPocDebugAPI(t *testing.T) {
	s := newMinimalTestServer(t)
	srv := startPocDebugSite(t)

	// 名单：EnsureLoaded 后 embed 全量
	wr := httptest.NewRecorder()
	s.pocLoaded(wr, httptest.NewRequest("GET", "/api/poc_loaded", nil))
	if wr.Code != 200 {
		t.Fatalf("poc_loaded %d: %s", wr.Code, wr.Body.String())
	}
	var res struct {
		Data struct {
			Pocs []struct {
				Name string `json:"name"`
			} `json:"pocs"`
		} `json:"data"`
	}
	_ = json.Unmarshal(wr.Body.Bytes(), &res)
	if len(res.Data.Pocs) < 70 {
		t.Fatalf("内置 POC 应 ≥70 条: %d", len(res.Data.Pocs))
	}
	hasKnown := false
	for _, p := range res.Data.Pocs {
		if p.Name == "poc-yaml-74cms-sqli-1" {
			hasKnown = true
		}
	}
	if !hasKnown {
		t.Fatal("名单应含已知内置 POC")
	}

	// 不存在 POC → 业务失败信封且不触发请求（靶站计数器 0）
	var hits int64
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		_, _ = w.Write([]byte("debug-marker-ok"))
	})
	w := postJSON(t, s.pocDebug, `{"poc_name":"poc-not-exists-xyz","target":"`+srv.URL+`"}`)
	if w.Code != 200 {
		t.Fatalf("poc_debug %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Code != 1 || !strings.Contains(env.Message, "不在已加载库内") {
		t.Fatalf("不存在 POC 应明确拒绝: %s", w.Body.String())
	}
	if atomic.LoadInt64(&hits) != 0 {
		t.Fatal("不存在 POC 不应触发任何请求")
	}

	// 真实库内 POC 执行（74cms-sqli-1 POST 注入型——靶站 404，hit=false 但捕获在场）
	w2 := postJSON(t, s.pocDebug, `{"poc_name":"poc-yaml-74cms-sqli-1","target":"`+srv.URL+`","timeout_s":10}`)
	if w2.Code != 200 {
		t.Fatalf("poc_debug 真实 POC %d: %s", w2.Code, w2.Body.String())
	}
	var env2 struct {
		Code int             `json:"code"`
		Data PocDebugResultX `json:"data"`
	}
	_ = json.Unmarshal(w2.Body.Bytes(), &env2)
	if env2.Code != 0 {
		t.Fatalf("真实 POC 执行应成功: %s", w2.Body.String())
	}
	if env2.Data.Hit {
		t.Fatal("假靶站不应命中真实注入 POC")
	}
	if len(env2.Data.Captures) == 0 {
		t.Fatal("真实 POC 执行应捕获请求交换")
	}
	if env2.Data.Captures[0].Method != "POST" {
		t.Fatalf("捕获请求方法错误: %s", env2.Data.Captures[0].Method)
	}
	// 真实执行后全局通道零残留（CLI 恒 nil 契约）
	if lib.DoRequestHook != nil || lib.DebugClient != nil || lib.DebugClientNoRedir != nil {
		t.Fatal("API 执行后调试通道未恢复 nil")
	}
}

// PocDebugResultX API 响应捕获结构（避免与 tools client 的 TS 类型混淆）。
type PocDebugResultX struct {
	Hit      bool               `json:"hit"`
	Group    string             `json:"group"`
	PocName  string             `json:"poc_name"`
	Captures []PocDebugCaptureX `json:"captures"`
}

type PocDebugCaptureX struct {
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body"`
	Status      int               `json:"status"`
	RespHeaders map[string]string `json:"resp_headers"`
	RespBody    string            `json:"resp_body"`
	Err         string            `json:"err"`
}

// 占用中 sentinel（reviewer L3 修复锚）：慢靶占住调试通道，第二请求应得「已有调试执行中」。
func TestPocDebugBusy(t *testing.T) {
	s := newMinimalTestServer(t)
	var hits int32
	holdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1) // 请求到达靶站 = DebugExecute 必已持锁（锁在 DoRequest 之前）
		time.Sleep(1200 * time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(holdSrv.Close)
	poc := writeDebugPoc(t, "poc-debug-hold-test", "/hold", `response.status == 200`)
	// 注入已加载名单（API 只认 AllPocs；cleanup 截回防污染）
	PocScan.EnsureLoaded()
	orig := PocScan.AllPocs
	PocScan.AllPocs = append(append([]*lib.Poc(nil), orig...), poc)
	t.Cleanup(func() { PocScan.AllPocs = orig })

	done := make(chan struct{})
	go func() {
		defer close(done)
		w := postJSON(t, s.pocDebug, `{"poc_name":"poc-debug-hold-test","target":"`+holdSrv.URL+`","timeout_s":5}`)
		if w.Code != 200 {
			t.Errorf("第一请求 %d: %s", w.Code, w.Body.String())
		}
	}()
	// 轮询等第一请求进入交换（固定 sleep 在 CPU 竞争下有先抢锁抖动面——reviewer nano-2
	// 三包并跑实测复现；到达靶站即持锁，消除时序假设）
	deadline := time.Now().Add(5 * time.Second)
	for atomic.LoadInt32(&hits) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if atomic.LoadInt32(&hits) == 0 {
		t.Fatal("第一请求未进入交换（busy 前置条件不成立）")
	}
	w2 := postJSON(t, s.pocDebug, `{"poc_name":"poc-debug-hold-test","target":"`+holdSrv.URL+`","timeout_s":5}`)
	var env struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(w2.Body.Bytes(), &env)
	// Claim 统一占位后「调试占用」与「任务占窗」共用文案（两种占用都写明）——断言共同词
	if env.Code != 1 || !strings.Contains(env.Message, "占用中") || !strings.Contains(env.Message, "调试执行中") {
		t.Fatalf("占用中应明示 busy: %s", w2.Body.String())
	}
	<-done
}

// cluster 型命中行进 successLines（reviewer M1 修复锚）：内置 backup-file（fuzz+continue——
// 命中经 clusterpoc 内 LogSuccess）——调试窗口接管收集，防污染并发任务 sink/stdout/result.txt；
// 任务路径对照：同 POC 同靶 ResultSink 收到同一命中产出。
func TestPocDebugClusterSuccessLines(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/backup.zip" {
			w.Header().Set("Content-Type", "application/zip")
			_, _ = w.Write(append([]byte("PK"), make([]byte, 64)...))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	p, err := lib.LoadPocbyPath(filepath.Join(repoRootForTest(), "PocScan", "pocs", "backup-file.yml"))
	if err != nil || p == nil {
		t.Skipf("库内 POC 读取失败: %v", err)
	}

	// 任务路径对照（CLI 语义 = 全局 client 初始化；用后恢复四全局 client）
	if err := lib.InitHttpClient("", 5e9); err != nil {
		t.Fatal(err)
	}
	var taskLines []string
	var mu sync.Mutex
	prevSink := common.ResultSink
	common.ResultSink = func(line string) {
		mu.Lock()
		taskLines = append(taskLines, line)
		mu.Unlock()
	}
	prevClient, prevNoRedir := lib.Client, lib.ClientNoRedirect
	prevPoc, prevPocNoRedir := lib.PocClient, lib.PocClientNoRedir
	req, _ := http.NewRequest("GET", srv.URL, nil)
	lib.CheckMultiPoc(req, []*lib.Poc{p}, 1)
	common.ResultSink = prevSink
	lib.Client, lib.ClientNoRedirect, lib.PocClient, lib.PocClientNoRedir = prevClient, prevNoRedir, prevPoc, prevPocNoRedir
	mu.Lock()
	nTask := len(taskLines)
	mu.Unlock()

	// 调试路径：hit 为引擎 return（continue 型不反映中途命中——冒烟如实记录的引擎口径），
	// successLines 应捕获同一命中产出
	pair := startDebugPair(t, 10)
	_, _, _, successLines, _ := PocScan.DebugExecute(srv.URL, p, nil, pair, PocScan.MaxDebugCaptures)
	if nTask == 0 {
		t.Fatal("任务路径应产出命中行")
	}
	if len(successLines) == 0 {
		t.Fatalf("cluster 型命中行应进 successLines（防全局 sink 污染）: %v", successLines)
	}
	if !strings.Contains(successLines[0], "poc-yaml-backup-file") {
		t.Fatalf("命中行应含 POC 名: %v", successLines)
	}
}

// repoRootForTest 仓库根（PocScan/pocs 内置 yaml 读取；测试 cwd = 包目录）。
func repoRootForTest() string {
	cwd, _ := os.Getwd()
	return filepath.Dir(filepath.Dir(cwd))
}

