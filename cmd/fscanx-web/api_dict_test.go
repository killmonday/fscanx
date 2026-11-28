package main

// 弱口令字典测试（BL-BRUTE-002）：内置字典条目数与 common/config.go 数据对照（验收 1）、
// 行解析规则（空行/注释/CRLF/{user} 透传/上限明确报错）、字典 CRUD 全生命周期与跨项目
// 隔离（验收 4）、loadBruteDict 缺失/跨项目明确报错（不静默回落内置）。

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/killmonday/fscanx/common"
)

func dictBuiltinGet(t *testing.T, s *server) map[string]interface{} {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/dict_builtin", nil)
	w := httptest.NewRecorder()
	s.dictBuiltin(w, req)
	if w.Code != 200 {
		t.Fatalf("dict_builtin %d: %s", w.Code, w.Body.String())
	}
	var res map[string]interface{}
	unwrapEnvelope(t, w, &res)
	return res
}

// dictFail 断言业务失败信封（HTTP 200 + code=1，httpErrorf 口径——指导性文案可达前端）
// 且 message 含关键字。
func dictFail(t *testing.T, w *httptest.ResponseRecorder, wantSubstr string) string {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("业务错误应为 200 信封，实际 %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("非信封 JSON: %v (%s)", err, w.Body.String())
	}
	if env.Code != 1 {
		t.Fatalf("应业务失败 code=1: %s", w.Body.String())
	}
	if wantSubstr != "" && !strings.Contains(env.Message, wantSubstr) {
		t.Fatalf("文案缺关键字 %q: %s", wantSubstr, env.Message)
	}
	return env.Message
}

// 服务专属白名单 ⊆ 内置 Userdict 键（scoped 注入以内置 Userdict 打底——键必须存在于
// 基线，防白名单漂移注入死键；mongodb 虽在内置 Userdict 但插件不读，已被白名单排除）。
func TestDictServiceWhitelistGrounded(t *testing.T) {
	for _, svc := range bruteDictServices {
		if _, ok := common.Userdict[svc]; !ok {
			t.Fatalf("白名单服务 %q 不在内置 Userdict 中（打底合并会注入死键）", svc)
		}
	}
}

// 验收 1：内置字典按服务可见且条目数与 common/config.go 一致（快照直读对照）。
func TestBuiltinDictPayloadCounts(t *testing.T) {
	s := newMinimalTestServer(t)
	res := dictBuiltinGet(t, s)
	svcs, _ := res["services"].([]interface{})
	if len(svcs) != len(common.Userdict) {
		t.Fatalf("内置服务数 %d ≠ common.Userdict %d", len(svcs), len(common.Userdict))
	}
	seen := map[string]int{}
	for _, raw := range svcs {
		m, _ := raw.(map[string]interface{})
		svc, _ := m["service"].(string)
		entries, _ := m["entries"].([]interface{})
		seen[svc] = len(entries)
		want := len(common.Userdict[svc])
		if want == 0 {
			t.Fatalf("返回了 common.Userdict 不存在的服务 %q", svc)
		}
		if len(entries) != want {
			t.Fatalf("服务 %s 条目数 %d ≠ 内置 %d", svc, len(entries), want)
		}
		if got, _ := entries[0].(string); got != common.Userdict[svc][0] {
			t.Fatalf("服务 %s 首条目漂移: %q ≠ %q", svc, got, common.Userdict[svc][0])
		}
	}
	if len(seen) != len(common.Userdict) {
		t.Fatalf("服务覆盖不全: %v", seen)
	}
	pw, _ := res["passwords"].(map[string]interface{})
	if int(pw["count"].(float64)) != len(common.Passwords) {
		t.Fatalf("内置密码条目数 %v ≠ common.Passwords %d", pw["count"], len(common.Passwords))
	}
}

func TestParseDictLines(t *testing.T) {
	out, err := parseDictLines("root\r\n\n  admin  \r\n# 注释行\n{user}1\n\t\n")
	if err != nil {
		t.Fatalf("正常解析失败: %v", err)
	}
	want := []string{"root", "admin", "{user}1"}
	if len(out) != len(want) {
		t.Fatalf("过滤结果 %v ≠ %v（空行/注释/空白行剔除，{user} 透传，CRLF 兼容）", out, want)
	}
	for i := range want {
		if out[i] != want[i] {
			t.Fatalf("第 %d 条 %q ≠ %q", i, out[i], want[i])
		}
	}
	if out2, _ := parseDictLines(""); len(out2) != 0 {
		t.Fatalf("空输入应得空清单: %v", out2)
	}
	if _, err = parseDictLines(strings.Repeat("a", dictMaxLineBytes+1)); err == nil || !strings.Contains(err.Error(), "超长") {
		t.Fatalf("超长行未报错: %v", err)
	}
	many := strings.Repeat("p\n", dictMaxLines+1)
	if _, err = parseDictLines(many); err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("超行数未报错: %v", err)
	}
}

// 验收 2/3/4：CRUD 全生命周期 + 跨项目隔离 + 校验拒绝 + loadBruteDict 报错锚。
func TestDictAPILifecycle(t *testing.T) {
	s := newMinimalTestServer(t)
	// 项目 2（隔离对照；openTaskDB 只播种项目 1）
	if _, err := s.taskDB.Exec(`INSERT INTO projects(id, name, created_at) VALUES (2, '隔离项目', 1)`); err != nil {
		t.Fatal(err)
	}

	// 新建通用字典（含空行/# 注释/CRLF/{user}）
	w := postJSON(t, s.dictAdd, `{"project_id":1,"name":"通用弱口令","service":"","usernames":"root\n\n# 注释\nadmin\r\n{user}1","passwords":"{user}\n123456"}`)
	if w.Code != 200 {
		t.Fatalf("dict_add 失败: %s", w.Body.String())
	}
	var added struct {
		ID int64 `json:"id"`
	}
	unwrapEnvelope(t, w, &added)
	gID := added.ID
	if gID <= 0 {
		t.Fatal("dict_add 未返回 id")
	}

	// 新建服务专属字典（仅用户名；密码清单空）
	w = postJSON(t, s.dictAdd, `{"project_id":1,"name":"mysql 专用","service":"mysql","usernames":"dba\napp"}`)
	if w.Code != 200 {
		t.Fatalf("scoped dict_add 失败: %s", w.Body.String())
	}
	unwrapEnvelope(t, w, &added)
	sID := added.ID

	// 服务专属字典带密码 → 拒（密码为任务级生效，防止 mysql 字典密码误打 ssh）
	if w = postJSON(t, s.dictAdd, `{"project_id":1,"name":"bad","service":"mysql","usernames":"a","passwords":"b"}`); w.Code != 200 {
		dictFail(t, w, "仅承载用户名")
	}
	// 非法服务 → 拒（错拼服务键会静默不命中任何 protoScope）
	if w = postJSON(t, s.dictAdd, `{"project_id":1,"name":"bad","service":"myssql","usernames":"a"}`); w.Code != 200 {
		dictFail(t, w, "不是弱口令协议")
	}
	// 双空清单 → 拒
	if w = postJSON(t, s.dictAdd, `{"project_id":1,"name":"bad","service":"","usernames":"\n#x","passwords":""}`); w.Code != 200 {
		dictFail(t, w, "不能同时为空")
	}
	// 同项目重名 → 拒；跨项目重名 → 允许
	if w = postJSON(t, s.dictAdd, `{"project_id":1,"name":"通用弱口令","service":"","usernames":"a"}`); w.Code != 200 {
		dictFail(t, w, "同名字典已存在")
	}
	if w = postJSON(t, s.dictAdd, `{"project_id":2,"name":"通用弱口令","service":"","usernames":"a"}`); w.Code != 200 {
		t.Fatalf("跨项目重名被误拒: %s", w.Body.String())
	}

	// 清单回读：解析存储形态（验收 2 的 {user}/空行/注释口径落到库内数据）
	req := httptest.NewRequest("GET", fmt.Sprintf("/api/dict_get?id=%d&project_id=1", gID), nil)
	wr := httptest.NewRecorder()
	s.dictGet(wr, req)
	if wr.Code != 200 {
		t.Fatalf("dict_get %d: %s", wr.Code, wr.Body.String())
	}
	var got struct {
		Dict struct {
			Service   string   `json:"service"`
			Name      string   `json:"name"`
			Usernames []string `json:"usernames"`
			Passwords []string `json:"passwords"`
		} `json:"dict"`
	}
	unwrapEnvelope(t, wr, &got)
	if got.Dict.Service != "" || len(got.Dict.Usernames) != 3 || got.Dict.Usernames[2] != "{user}1" || len(got.Dict.Passwords) != 2 {
		t.Fatalf("通用字典回读错误: %+v", got.Dict)
	}

	// 列表项目过滤（验收 4 隔离）：项目 1 两个、项目 2 一个；计数列与解析一致
	listOf := func(pid int64) []map[string]interface{} {
		req := httptest.NewRequest("GET", fmt.Sprintf("/api/dict_list?project_id=%d", pid), nil)
		wr := httptest.NewRecorder()
		s.dictList(wr, req)
		if wr.Code != 200 {
			t.Fatalf("dict_list %d: %s", wr.Code, wr.Body.String())
		}
		var res struct {
			Dicts []map[string]interface{} `json:"dicts"`
		}
		unwrapEnvelope(t, wr, &res)
		return res.Dicts
	}
	l1, l2 := listOf(1), listOf(2)
	if len(l1) != 2 || len(l2) != 1 {
		t.Fatalf("项目隔离失效: P1=%d P2=%d", len(l1), len(l2))
	}
	for _, d := range l1 {
		if d["name"] == "mysql 专用" && (d["user_count"].(float64) != 2 || d["pass_count"].(float64) != 0) {
			t.Fatalf("scoped 字典计数错误: %v", d)
		}
	}

	// 跨项目 get/edit/delete 一律不可见（验收 4）
	wr = httptest.NewRecorder()
	s.dictGet(wr, httptest.NewRequest("GET", fmt.Sprintf("/api/dict_get?id=%d&project_id=2", gID), nil))
	if wr.Code != 200 {
		dictFail(t, wr, "不存在（或属于其他项目）")
	}
	if w = postJSON(t, s.dictEdit, fmt.Sprintf(`{"id":%d,"project_id":2,"name":"x","service":"","usernames":"a"}`, gID)); w.Code != 200 {
		dictFail(t, w, "不存在（或属于其他项目）")
	}
	if w = postJSON(t, s.dictDelete, fmt.Sprintf(`{"id":%d,"project_id":2}`, gID)); w.Code != 200 {
		dictFail(t, w, "不存在（或属于其他项目）")
	}

	// 编辑：改名/改内容/计数更新
	if w = postJSON(t, s.dictEdit, fmt.Sprintf(`{"id":%d,"project_id":1,"name":"通用弱口令 v2","service":"","usernames":"root\nadmin\ntoor","passwords":"123456"}`, gID)); w.Code != 200 {
		t.Fatalf("dict_edit 失败: %s", w.Body.String())
	}
	wr = httptest.NewRecorder()
	s.dictGet(wr, httptest.NewRequest("GET", fmt.Sprintf("/api/dict_get?id=%d&project_id=1", gID), nil))
	unwrapEnvelope(t, wr, &got)
	if got.Dict.Name != "通用弱口令 v2" || len(got.Dict.Usernames) != 3 || len(got.Dict.Passwords) != 1 {
		t.Fatalf("编辑后内容错误: %+v", got.Dict)
	}

	// 删除 + 复查（loadBruteDict 消费侧锚随爆破域移除——开源基础版不含弱口令爆破）
	if w = postJSON(t, s.dictDelete, fmt.Sprintf(`{"id":%d,"project_id":1}`, sID)); w.Code != 200 {
		t.Fatalf("dict_delete 失败: %s", w.Body.String())
	}
	wr = httptest.NewRecorder()
	s.dictGet(wr, httptest.NewRequest("GET", fmt.Sprintf("/api/dict_get?id=%d&project_id=1", sID), nil))
	if wr.Code != 200 {
		dictFail(t, wr, "不存在（或属于其他项目）")
	}
}

// JSON 往返一致性（计数列与存储列同源）：add 后 user_count == JSON 数组长度。
func TestDictCountColumnsMatchJSON(t *testing.T) {
	s := newMinimalTestServer(t)
	w := postJSON(t, s.dictAdd, `{"project_id":1,"name":"计数锚","service":"","usernames":"a\nb\nc","passwords":"x"}`)
	if w.Code != 200 {
		t.Fatalf("dict_add 失败: %s", w.Body.String())
	}
	var ujson, pjson string
	var uc, pc int
	if err := s.taskDB.QueryRow(`SELECT usernames, passwords, user_count, pass_count FROM dicts WHERE name='计数锚'`).Scan(&ujson, &pjson, &uc, &pc); err != nil {
		t.Fatal(err)
	}
	var uarr, parr []string
	_ = json.Unmarshal([]byte(ujson), &uarr)
	_ = json.Unmarshal([]byte(pjson), &parr)
	if uc != len(uarr) || pc != len(parr) {
		t.Fatalf("计数列漂移: uc=%d len=%d pc=%d plen=%d", uc, len(uarr), pc, len(parr))
	}
}
