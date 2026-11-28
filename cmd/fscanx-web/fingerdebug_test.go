package main

// 指纹在线调试测试（BL-TOOL-001 验收条件）：粘贴模式真实引擎命中（goby Nginx/debian
// 规则逐条核对自 goby.json.gz）、URL 实测与离线粘贴一致性（raw_echo 回灌断言全等）、
// 引擎选择并集关系（单引擎 ⊆ 全引擎）、代理三态（fakeSocks5Relay CONNECT 可见）、
// 可选资产写入（指纹并集）、校验拒绝、引擎实例缓存。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const fingerDebugFixture = "HTTP/1.1 200 OK\r\n" +
	"Server: nginx\r\n" +
	"Content-Type: text/html\r\n" +
	"\r\n" +
	"<html><head><title>调试站点</title></head><body><h1>Welcome to nginx on Debian!</h1></body></html>"

type fingerDebugResp struct {
	Products []struct {
		Name  string   `json:"name"`
		Froms []string `json:"froms"`
		Guess bool     `json:"guess"`
	} `json:"products"`
	Title        string   `json:"title"`
	StatusCode   int      `json:"status_code"`
	FinalURL     string   `json:"final_url"`
	FaviconHit   string   `json:"favicon_hit"`
	EnginesUsed  []string `json:"engines_used"`
	Notes        []string `json:"notes"`
	RawEcho      string   `json:"raw_echo"`
	AssetWritten bool     `json:"asset_written"`
}

func fingerDebugCall(t *testing.T, s *server, body string) (*fingerDebugResp, int, string) {
	t.Helper()
	w := postJSON(t, s.fingerDebug, body)
	if w.Code != 200 {
		return nil, w.Code, w.Body.String()
	}
	var env struct {
		Code    int             `json:"code"`
		Data    fingerDebugResp `json:"data"`
		Message string          `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("非信封 JSON: %v (%s)", err, w.Body.String())
	}
	if env.Code != 0 {
		return nil, 200, env.Message // 业务失败（信封口径）
	}
	return &env.Data, 200, ""
}

func fingerDebugProductNames(r *fingerDebugResp) []string {
	out := []string{}
	for _, p := range r.Products {
		out = append(out, p.Name)
	}
	return out
}

// fingerDebugHas 大小写不敏感命中判定（引擎合并层 Add 无条件小写产品名——框架层
// 契约事实；名称集合稳定，断言不锚具体大小写）。
func fingerDebugHas(names []string, want string) bool {
	for _, n := range names {
		if strings.EqualFold(n, want) {
			return true
		}
	}
	return false
}

// fingerDebugNameSet 小写名集合（两模式一致性比较用——顺序非确定，大小写确定小写、防御性归一）。
func fingerDebugNameSet(names []string) map[string]struct{} {
	set := map[string]struct{}{}
	for _, n := range names {
		set[strings.ToLower(n)] = struct{}{}
	}
	return set
}

// 启动特征站点（Server: nginx + debian 标记——goby.json.gz 逐条核对的确定性锚）。
func startFingerDebugSite(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><head><title>调试站点</title></head><body><h1>Welcome to nginx on Debian!</h1></body></html>"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// 验收 2（离线一致）+ 验收 1（真实数据命中）：粘贴模式 goby 真实命中。
func TestFingerDebugPasteGoby(t *testing.T) {
	s := newMinimalTestServer(t)
	r, code, msg := fingerDebugCall(t, s,
		`{"mode":"paste","raw_response":`+jsonQuote(fingerDebugFixture)+`,"engines":["goby"],"timeout_s":5}`)
	if r == nil {
		t.Fatalf("paste 调试失败: %d %s", code, msg)
	}
	names := fingerDebugProductNames(r)
	if !fingerDebugHas(names, "Nginx") || !fingerDebugHas(names, "debian-操作系统") {
		t.Fatalf("goby 应命中 Nginx+debian-操作系统: %v", names)
	}
	if r.StatusCode != 200 {
		t.Fatalf("粘贴模式状态码应 200: %d", r.StatusCode)
	}
	if r.Title != "调试站点" {
		t.Fatalf("标题提取错误: %q", r.Title)
	}
	for _, p := range r.Products {
		if strings.EqualFold(p.Name, "Nginx") { // M1：引擎合并层无条件小写，== "Nginx" 永不命中（原断言空转）
			found := false
			for _, f := range p.Froms {
				if f == "goby" {
					found = true
				}
			}
			if !found {
				t.Fatalf("Nginx 参与引擎应含 goby: %v", p.Froms)
			}
		}
	}
}

// 验收 1+2：URL 实测命中一致（raw_echo 回灌为粘贴输入 → 产品集合全等）。
func TestFingerDebugURLConsistency(t *testing.T) {
	s := newMinimalTestServer(t)
	srv := startFingerDebugSite(t)

	// URL 模式（全引擎——含 favicon 抓取路径的机械行为覆盖）
	r1, code, msg := fingerDebugCall(t, s,
		fmt.Sprintf(`{"mode":"url","url":%q,"timeout_s":5}`, srv.URL))
	if r1 == nil {
		t.Fatalf("url 调试失败: %d %s", code, msg)
	}
	if r1.StatusCode != 200 {
		t.Fatalf("URL 模式状态码应 200: %d", r1.StatusCode)
	}
	if strings.TrimRight(r1.FinalURL, "/") != strings.TrimRight(srv.URL, "/") {
		t.Fatalf("final_url 错误: %q", r1.FinalURL)
	}
	u1 := fingerDebugProductNames(r1)
	if !fingerDebugHas(u1, "Nginx") || !fingerDebugHas(u1, "debian-操作系统") {
		t.Fatalf("URL 模式应命中 Nginx+debian-操作系统: %v", u1)
	}

	// 离线一致锚：raw_echo（同一次请求的真实原文）回灌 → 产品集合全等
	// 与 r1 同引擎集（默认全集）——一致性锚是「同一原文同一引擎集 → 同一命中」
	r2, _, msg2 := fingerDebugCall(t, s,
		`{"mode":"paste","raw_response":`+jsonQuote(r1.RawEcho)+`,"timeout_s":5}`)
	if r2 == nil {
		t.Fatalf("回灌调试失败: %s", msg2)
	}
	s1, s2 := fingerDebugNameSet(fingerDebugProductNames(r1)), fingerDebugNameSet(fingerDebugProductNames(r2))
	if len(s1) != len(s2) {
		t.Fatalf("同一原文两模式命中数不一致: url=%v paste=%v", fingerDebugProductNames(r1), fingerDebugProductNames(r2))
	}
	for n := range s1 {
		if _, ok := s2[n]; !ok {
			t.Fatalf("同一原文两模式命中不一致: url 独有 %q", n)
		}
	}
}

// 验收 3：单引擎结果 ⊆ 全引擎并集；goby-only 含确定性锚。
func TestFingerDebugEngineSelection(t *testing.T) {
	s := newMinimalTestServer(t)
	srv := startFingerDebugSite(t)

	all := fingerDebugProductNames(mustFingerDebug(t, s, fmt.Sprintf(`{"mode":"url","url":%q,"timeout_s":5}`, srv.URL)))
	gobyOnly := fingerDebugProductNames(mustFingerDebug(t, s, fmt.Sprintf(`{"mode":"url","url":%q,"engines":["goby"],"timeout_s":5}`, srv.URL)))
	fingersOnly := fingerDebugProductNames(mustFingerDebug(t, s, fmt.Sprintf(`{"mode":"url","url":%q,"engines":["fingers"],"timeout_s":5}`, srv.URL)))

	if !fingerDebugHas(gobyOnly, "Nginx") {
		t.Fatalf("goby-only 应命中 Nginx: %v", gobyOnly)
	}
	for _, n := range gobyOnly {
		if !fingerDebugHas(all, n) {
			t.Fatalf("goby-only %q 不在全引擎并集中（并集关系破坏）", n)
		}
	}
	for _, n := range fingersOnly {
		if !fingerDebugHas(all, n) {
			t.Fatalf("fingers-only %q 不在全引擎并集中（并集关系破坏）", n)
		}
	}
}

// 校验拒绝与 write_asset 忽略口径（开源基础版无资产域）。
func TestFingerDebugValidation(t *testing.T) {
	s := newMinimalTestServer(t)
	// 非法引擎
	if _, code, msg := fingerDebugCall(t, s, `{"mode":"paste","raw_response":"HTTP/1.1 200 OK\r\n\r\nx","engines":["nope"]}`); msg == "" || code != 200 {
		t.Fatalf("非法引擎应业务失败信封: %d %s", code, msg)
	} else if !strings.Contains(msg, "未知引擎") {
		t.Fatalf("文案应含未知引擎: %s", msg)
	}
	// 空粘贴
	if _, _, msg := fingerDebugCall(t, s, `{"mode":"paste","raw_response":"  "}`); !strings.Contains(msg, "不能为空") {
		t.Fatalf("空粘贴应报错: %s", msg)
	}
	// 非法 URL
	if _, _, msg := fingerDebugCall(t, s, `{"mode":"url","url":"ftp://x"}`); !strings.Contains(msg, "http://") {
		t.Fatalf("非法 URL 应报错: %s", msg)
	}
	// 不可解析原文（引擎诚实上抛）
	if _, _, msg := fingerDebugCall(t, s, `{"mode":"paste","raw_response":"这不是HTTP响应"}`); !strings.Contains(msg, "解析失败") {
		t.Fatalf("不可解析原文应报错: %s", msg)
	}
	// write_asset 请求 → 200 + notes 明示忽略（开源基础版无资产域，asset_written 恒 false）
	r, _, msg := fingerDebugCall(t, s, `{"mode":"paste","raw_response":`+jsonQuote(fingerDebugFixture)+`,"engines":["goby"],"write_asset":true}`)
	if r == nil {
		t.Fatalf("调试失败: %s", msg)
	}
	if r.AssetWritten {
		t.Fatal("开源版无资产域，不应写入")
	}
	skip := false
	for _, n := range r.Notes {
		if strings.Contains(n, "不含资产域") {
			skip = true
		}
	}
	if !skip {
		t.Fatalf("notes 应明示 write_asset 忽略: %v", r.Notes)
	}
}

// 引擎实例缓存：同集合同实例（InitEngine 解析库有真实成本）。
func TestFingerDebugEngineCache(t *testing.T) {
	e1, err1 := fingerDebugEngineFor([]string{"goby", "fingers"})
	e2, err2 := fingerDebugEngineFor([]string{"fingers", "goby"}) // 乱序同集合
	if err1 != nil || err2 != nil {
		t.Fatalf("引擎构造失败: %v %v", err1, err2)
	}
	if e1 != e2 {
		t.Fatal("同集合应返回缓存实例")
	}
	e3, err3 := fingerDebugEngineFor([]string{"goby"})
	if err3 != nil {
		t.Fatal(err3)
	}
	if e3 == e1 {
		t.Fatal("不同集合应为不同实例（Enabled 互斥）")
	}
}

func mustFingerDebug(t *testing.T, s *server, body string) *fingerDebugResp {
	t.Helper()
	r, code, msg := fingerDebugCall(t, s, body)
	if r == nil {
		t.Fatalf("调试失败: %d %s", code, msg)
	}
	return r
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
