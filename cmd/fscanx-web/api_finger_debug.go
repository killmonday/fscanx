package main

// 指纹在线调试 API（BL-TOOL-001）：URL 实测 / 粘贴原始响应两模式 → mylib/finger 引擎
// 识别 → 命中产品集合（含参与引擎归属/focus/version/guess 标记）+ 标题/状态码回显 +
// 可选写入资产。同步 API 不进任务引擎（模块 15 决策 1）——自带超时与大小上限。
//
// 契约结论（契约先行核验，plan 代码事实 2）：引擎不暴露规则级匹配明细，Framework 的
// From/Froms 给**产品级引擎归属**（FrameFromMap）——按 item 方案降级为「命中产品+参与
// 引擎」展示，规则级证据记为引擎能力限制（非本项可解）。
//
// 上限纪律：URL 重定向 ≤5 次、探测原文 192KB（ReadRawWithSize 对齐 CLI BufPool 语义）、
// 粘贴输入 ≤2MB、回显截断 64KB、超时缺省 10s 上限 30s。引擎实例按集合缓存（InitEngine
// 解析内嵌库有真实成本；探测读路径并发安全先例：plugins.Engine 全局共享并发 worker）。

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	fingers "github.com/killmonday/fscanx/mylib/finger"
	fingercommon "github.com/killmonday/fscanx/mylib/finger/common"

	plugins "github.com/killmonday/fscanx/Plugins"
	"github.com/killmonday/fscanx/common"
)

const (
	fingerDebugPasteMaxBytes = 2 << 20  // 粘贴原文上限 2MB
	fingerDebugEchoMaxBytes  = 64 << 10 // 响应回显上限 64KB
)

// webProbeBodyLimit body 读取上限（对齐 CLI BufPool 192KB 指纹读取语义；常量源自内部版
// webprobe.go——web 探测域不随开源基础 web 发布，调试 URL 模式沿用同值）。
const webProbeBodyLimit = 192 * 1024

// web 进程无 flag.Parse，ReadRawWithSize 内部的 ctx 超时基值 common.WebTimeout 为零值
// 会立即超时→body 零字节（实测 header 117B/body 0B，debian 类 body 规则指纹全灭）——
// init 期补 CLI -wt 默认 9s（common/flag.go 实际默认值；内部版 webprobe.go 同款守卫随域
// 移除，开源版在此补回）。
func init() {
	if common.WebTimeout == 0 {
		common.WebTimeout = 9
	}
}

// fingerDebugEngineOptions web 调试可用引擎（plan 风险 1 实证收敛）——wappalyzer/nmap
// 排除：两者的 resources embed 行被注释（////go:embed，资源未接入），初始化必失败——
// wappalyzer 报 "unexpected end of JSON input"（WappalyzerData 空）、nmap 直接 nil deref
// panic（无法走「明确报错」路径）；逐引擎单独初始化实证（五 OK/两失败）。后续若接入
// 资源数据，恢复 embed 行后把两者加回本表即可。
var fingerDebugEngineOptions = []string{
	fingers.FingersEngine, fingers.FingerPrintEngine, fingers.EHoleEngine,
	fingers.GobyEngine, fingers.FaviconEngine,
}

// fingerDebugEngineCache 按引擎集合缓存 Engine 实例（key=排序集合串；上限 32 清空——
// 调试场景集合有限，避免无界增长）。
var fingerDebugEngineCache = struct {
	sync.Mutex
	m map[string]*fingers.Engine
}{m: map[string]*fingers.Engine{}}

func fingerDebugEngineFor(engines []string) (*fingers.Engine, error) {
	sorted := append([]string(nil), engines...)
	sort.Strings(sorted)
	key := strings.Join(sorted, ",")
	fingerDebugEngineCache.Lock()
	if e, ok := fingerDebugEngineCache.m[key]; ok {
		fingerDebugEngineCache.Unlock()
		return e, nil
	}
	fingerDebugEngineCache.Unlock()
	e, err := fingers.NewEngine(sorted...)
	if err != nil {
		return nil, fmt.Errorf("指纹引擎初始化失败 %s: %v", key, err)
	}
	fingerDebugEngineCache.Lock()
	if len(fingerDebugEngineCache.m) >= 32 {
		fingerDebugEngineCache.m = map[string]*fingers.Engine{}
	}
	fingerDebugEngineCache.m[key] = e
	fingerDebugEngineCache.Unlock()
	return e, nil
}

// fingerDebugReq 调试请求体。
type fingerDebugReq struct {
	Mode        string   `json:"mode"`         // url / paste
	URL         string   `json:"url"`          // url 模式目标
	RawResponse string   `json:"raw_response"` // paste 模式：完整 HTTP 响应原文（状态行+头+体）
	Engines     []string `json:"engines"`      // 引擎子集（空=fingerDebugEngineOptions 全部可用引擎）
	ProxyPolicy string   `json:"proxy_policy"` // ''=跟随全局 / direct / proxy:<id>（开源基础版无代理中心，恒按直连解析）
	TimeoutS    int      `json:"timeout_s"`    // 缺省 10，上限 30
	WriteAsset  bool     `json:"write_asset"`  // 开源基础版不含资产域：true 仅在 notes 明示忽略（兼容老调用方）
}

// fingerDebugProduct 命中产品（froms=参与引擎归属——引擎不暴露规则级明细的降级口径）。
type fingerDebugProduct struct {
	Name    string   `json:"name"`
	Froms   []string `json:"froms"`
	Focus   bool     `json:"focus"`
	Guess   bool     `json:"guess"`
	Version string   `json:"version"`
}

// fingerDebugFrameProducts Frameworks → 产品清单（From 与 Froms 并集去重；guess 标记
// 供调试者辨识推测命中——扫描侧 String() 同样输出 guess 品，调试页不隐藏只标注）。
func fingerDebugFrameProducts(fs fingercommon.Frameworks) []fingerDebugProduct {
	out := []fingerDebugProduct{}
	for _, f := range fs {
		fromSet := map[string]struct{}{}
		if name, ok := fingercommon.FrameFromMap[f.From]; ok && f.From != fingercommon.FrameFromDefault {
			fromSet[name] = struct{}{}
		}
		for k := range f.Froms {
			if name, ok := fingercommon.FrameFromMap[k]; ok && k != fingercommon.FrameFromDefault {
				fromSet[name] = struct{}{}
			}
		}
		froms := make([]string, 0, len(fromSet))
		for name := range fromSet {
			froms = append(froms, name)
		}
		sort.Strings(froms)
		p := fingerDebugProduct{Name: f.Name, Froms: froms, Focus: f.IsFocus, Guess: f.IsGuess()}
		if f.Attributes != nil {
			p.Version = f.Attributes.Version
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// POST /api/finger_debug —— 同步调试（URL 实测 / 粘贴响应）。
func (s *server) fingerDebug(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpErrorf(w, "POST only")
		return
	}
	var req fingerDebugReq
	if !readJSON(w, r, &req) {
		return
	}
	if req.Mode != "url" && req.Mode != "paste" {
		httpErrorf(w, "mode 只支持 url/paste，收到 %q", req.Mode)
		return
	}
	if len(req.Engines) == 0 {
		req.Engines = append([]string(nil), fingerDebugEngineOptions...)
	}
	for _, e := range req.Engines {
		valid := false
		for _, a := range fingerDebugEngineOptions {
			if a == e {
				valid = true
				break
			}
		}
		if !valid {
			httpErrorf(w, "未知引擎 %q（可用：%s）", e, strings.Join(fingerDebugEngineOptions, "/"))
			return
		}
	}
	if req.TimeoutS <= 0 {
		req.TimeoutS = 10
	}
	if req.TimeoutS > 30 {
		req.TimeoutS = 30
	}
	engine, eerr := fingerDebugEngineFor(req.Engines)
	if eerr != nil {
		httpErrorf(w, "%v", eerr)
		return
	}
	// 外呼 client（代理三态，api_engine.go 同款工厂）——仅 url 模式需要（reviewer L1：
	// paste 模式不外呼，全局默认代理损坏/停用不应阻断离线调试）
	var client *http.Client
	if req.Mode == "url" {
		_, newClient, _, derr := resolveTaskDialer(s.taskDB, req.ProxyPolicy)
		if derr != nil {
			httpErrorf(w, "代理策略解析失败，调试中止: %v", derr)
			return
		}
		client = newClient(time.Duration(req.TimeoutS) * time.Second)
	}

	notes := []string{}
	var (
		raw       []byte
		status    int
		finalURL  string
		fromURL   string
		faviconHi string
	)
	switch req.Mode {
	case "url":
		target := strings.TrimSpace(req.URL)
		if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
			httpErrorf(w, "URL 需带 http:// 或 https:// 前缀，收到 %q", req.URL)
			return
		}
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("已停止：跟随跳转超过 5 次")
			}
			return nil
		}
		hreq, rerr := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
		if rerr != nil {
			httpErrorf(w, "URL 非法: %v", rerr)
			return
		}
		hreq.Header.Set("User-Agent", common.UserAgent)
		resp, derr := client.Do(hreq)
		if derr != nil {
			httpErrorf(w, "请求失败: %v", derr)
			return
		}
		// 原文拼装（状态行+头+体前 192KB）——DetectContent 契约输入（webprobe.go 同款）
		raw, _ = plugins.ReadRawWithSize(resp, webProbeBodyLimit)
		status = resp.StatusCode
		finalURL = resp.Request.URL.String()
		if finalURL != target {
			fromURL = target
		}
		// favicon 引擎：URL 模式抓 /favicon.ico（按最终 URL base——跳转后站点才是真实服务方）
		for _, e := range req.Engines {
			if e == fingers.FaviconEngine {
				// favicon 哈希聚合自 fingers/fingerprinthub/ehole 编译产物（engine.go Register）——
				// 仅选 favicon 单引擎时聚合源全空，DetectFavicon 恒空（reviewer L6，明示不静默）
				hasSource := false
				for _, se := range req.Engines {
					if se == fingers.FingersEngine || se == fingers.FingerPrintEngine || se == fingers.EHoleEngine {
						hasSource = true
						break
					}
				}
				if !hasSource {
					notes = append(notes, "仅选 favicon 引擎时无哈希聚合源（fingers/fingerprinthub/ehole 均未选），favicon 命中恒空")
				}
				icon := fetchFaviconIcon(r.Context(), client, finalURL)
				if icon != nil {
					if fr := engine.DetectFavicon(icon); fr != nil {
						faviconHi = fr.Name
					}
				} else if hasSource {
					notes = append(notes, "favicon 抓取失败或为空（/favicon.ico），favicon 引擎无输入")
				}
				break
			}
		}
	case "paste":
		if strings.TrimSpace(req.RawResponse) == "" {
			httpErrorf(w, "粘贴响应原文不能为空")
			return
		}
		if len(req.RawResponse) > fingerDebugPasteMaxBytes {
			httpErrorf(w, "粘贴原文超过 %dMB 上限", fingerDebugPasteMaxBytes>>20)
			return
		}
		raw = []byte(req.RawResponse)
		if sc, ok := parseStatusLine(raw); ok {
			status = sc
		} else {
			notes = append(notes, "状态行解析失败，状态码按 0 展示")
		}
		if len(req.Engines) > 0 {
			for _, e := range req.Engines {
				if e == fingers.FaviconEngine {
					notes = append(notes, "粘贴模式无法获得 icon 字节，favicon 引擎跳过（URL 模式可用）")
					break
				}
			}
		}
	}
	// 引擎识别（DetectContent 对不可解析原文返回 err——诚实上抛）
	frames, derr := engine.DetectContent(raw)
	if derr != nil {
		httpErrorf(w, "响应原文解析失败（需完整 HTTP 响应：状态行+头+体）: %v", derr)
		return
	}
	products := fingerDebugFrameProducts(frames)
	// 标题（纯 body 段，webprobe 同款：tokenizer 对带状态行前缀的原文提取为空）
	bodyPart := raw
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		bodyPart = raw[idx+4:]
	}
	title, _, _, _ := plugins.ExtractTitleAndICP(bodyPart)

	// 写入资产（开源基础版不含资产域——upsertAsset/资产表不随开源发布）：字段保留只为
	// 兼容老调用方，true 时在 notes 明示忽略，asset_written 恒 false
	assetWritten := false
	if req.WriteAsset {
		notes = append(notes, "开源基础版不含资产域，write_asset 已忽略")
	}

	// 回显截断（64KB——调试关注命中证据而非全文）
	echo := raw
	truncated := false
	if len(echo) > fingerDebugEchoMaxBytes {
		echo = echo[:fingerDebugEchoMaxBytes]
		truncated = true
	}
	writeJSON(w, map[string]interface{}{
		"products":       products,
		"title":          title,
		"status_code":    status,
		"final_url":      finalURL,
		"from_url":       fromURL,
		"favicon_hit":    faviconHi,
		"engines_used":   req.Engines,
		"notes":          notes,
		"raw_echo":       string(echo),
		"echo_truncated": truncated,
		"asset_written":  assetWritten,
	})
}

// parseStatusLine 响应原文首行状态码提取（粘贴模式展示用）。
func parseStatusLine(raw []byte) (int, bool) {
	idx := bytes.IndexAny(raw, "\r\n")
	line := raw
	if idx >= 0 {
		line = raw[:idx]
	}
	parts := strings.SplitN(string(line), " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return 0, false
	}
	return n, true
}

// fetchFaviconIcon 抓取 /favicon.ico（最终 URL base；上限 1MB；失败返回 nil 不挂死）。
func fetchFaviconIcon(ctx context.Context, client *http.Client, finalURL string) []byte {
	u, err := url.Parse(finalURL)
	if err != nil || u.Host == "" {
		return nil
	}
	base := u.Scheme + "://" + u.Host + "/favicon.ico"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", common.UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	icon, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || len(icon) == 0 {
		return nil
	}
	return icon
}
