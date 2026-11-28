package main

// 弱口令字典 API（BL-BRUTE-002）：内置字典只读展示 + 自定义字典按项目 CRUD。
// dicts 表按项目隔离（project_id NOT NULL，随项目级联删除，BL-WEB-003 删除语义）；
// 解析规则与 runner splitLines 同语义（TrimSpace、跳过空行与 # 注释），{user} 占位符
// 透传（替换在插件内，CLI 同构）。条目以 JSON 数组存列，行数在写入期算好存计数列
// （清单最大 4MB，避免 list/选择器每次反序列化全部条目）。
//
// 内置字典展示用启动期快照：任务注入窗口会整体替换 common.Userdict/common.Passwords
// 全局（bruterunner.go enterBruteState），API 直读会读到任务注入值并与注入写并发
// （-race）——快照在 main 包 var 初始化时拷贝（common 包 init 先于 importer，Go 语义
// 保证基线即 CLI 硬编码默认值）。
//
// 错误面统一 httpErrorf（200 + {code:1,message} 信封）而非 http.Error——指导性校验文案
// （清单上限/服务键拼写/scoped 密码拒绝等）经前端拦截器可达用户；非 2xx 纯文本会被
// axios 丢弃成通用报错（api_binds.go 同款约定）。

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/killmonday/fscanx/common"
)

// 字典清单上限（超出明确报错，不静默截断）。
const (
	dictMaxLines      = 50000   // 每清单条目上限
	dictMaxLineBytes  = 512     // 单行字节上限
	dictMaxListBytes  = 4 << 20 // 每清单总字节上限（4MB）
	dictMaxNameRunes  = 100     // 字典名称长度上限
	dictMaxPerProject = 100     // 每项目字典数上限
)

// builtinUserdictSnapshot / builtinPasswordsSnapshot 内置字典启动期快照（见文件头注释）。
var (
	builtinUserdictSnapshot  = copyBuiltinUserdict()
	builtinPasswordsSnapshot = append([]string(nil), common.Passwords...)
)

func copyBuiltinUserdict() map[string][]string {
	m := make(map[string][]string, len(common.Userdict))
	for k, v := range common.Userdict {
		m[k] = append([]string(nil), v...)
	}
	return m
}

// bruteDictServices 服务专属字典可选的服务键——仅收录插件真正读 Userdict[服务] 的 8 类
// （Plugins/ 逐插件核对：ftp/ssh/smb(+smb2/wmiexec)/mssql/mysql/oracle/rdp/postgresql 有
// 用户名遍历；redis 仅密码清单（{user}→"redis" 字面替换）、mongodb/memcached/netbios/rpc
// 无凭据循环——对这五类建 scoped 字典会注入成功但插件从不读，静默无效面，reviewer M1 收敛）。
var bruteDictServices = []string{"ftp", "mssql", "mysql", "oracle", "postgresql", "rdp", "smb", "ssh"}

func validDictService(s string) bool {
	if s == "" {
		return true
	}
	for _, k := range bruteDictServices {
		if k == s {
			return true
		}
	}
	return false
}

// parseDictLines 行式文本 → 条目清单（空行/# 注释跳过，CRLF 经 TrimSpace 兼容）。
func parseDictLines(raw string) ([]string, error) {
	out := make([]string, 0, 256)
	total := 0
	for i, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > dictMaxLineBytes {
			return nil, fmt.Errorf("第 %d 行超长（%d 字节 > 上限 %d）", i+1, len(line), dictMaxLineBytes)
		}
		total += len(line)
		if total > dictMaxListBytes {
			return nil, fmt.Errorf("清单总字节超过 %dMB 上限，请拆分为多个字典", dictMaxListBytes>>20)
		}
		if len(out) >= dictMaxLines {
			return nil, fmt.Errorf("清单条目超过 %d 行上限，请拆分为多个字典", dictMaxLines)
		}
		out = append(out, line)
	}
	return out, nil
}

// dictReq 三个写端点（add/edit/delete）共用的请求体（usernames/passwords 为行式文本，
// 服务端解析存储；list/get/builtin 为 GET 读端点走查询参数）。
type dictReq struct {
	ID        int64  `json:"id"`
	ProjectID int64  `json:"project_id"`
	Name      string `json:"name"`
	Service   string `json:"service"`
	Usernames string `json:"usernames"`
	Passwords string `json:"passwords"`
}

// validateDictInput 新增/编辑共用校验：名称/服务/清单解析与作用域语义
// （服务专属字典仅承载用户名——内核 common.Passwords 是全插件共享全局，密码
// 作用域化需改 16 插件，BL-BRUTE-001 已否决；镜像 CLI 语义 Userdict 按服务 +
// Passwords 全局）。
func validateDictInput(name, service, usernames, passwords string) (uEntries, pEntries []string, err error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, nil, errors.New("字典名称不能为空")
	}
	if len([]rune(name)) > dictMaxNameRunes {
		return nil, nil, fmt.Errorf("字典名称超过 %d 字符上限", dictMaxNameRunes)
	}
	if !validDictService(service) {
		return nil, nil, fmt.Errorf("服务 %q 不是弱口令协议（可选：%s）", service, strings.Join(bruteDictServices, "/"))
	}
	if uEntries, err = parseDictLines(usernames); err != nil {
		return nil, nil, fmt.Errorf("用户名清单: %v", err)
	}
	if pEntries, err = parseDictLines(passwords); err != nil {
		return nil, nil, fmt.Errorf("密码清单: %v", err)
	}
	if service != "" && len(pEntries) > 0 {
		return nil, nil, errors.New("服务专属字典仅承载用户名（密码为任务级生效，请用「通用」字典或内置默认）")
	}
	if len(uEntries) == 0 && len(pEntries) == 0 {
		return nil, nil, errors.New("用户名与密码清单不能同时为空")
	}
	return uEntries, pEntries, nil
}

// GET /api/dict_builtin —— 内置字典只读展示（启动期快照，任务注入窗口不影响读数）。
// 服务序 = bruteDictServices 优先 + 快照剩余键（如 mongodb——插件虽不读，内置数据如实
// 展示，对照锚以 common/config.go 为准）。
func (s *server) dictBuiltin(w http.ResponseWriter, r *http.Request) {
	ordered := make([]string, 0, len(builtinUserdictSnapshot))
	seen := make(map[string]struct{}, len(builtinUserdictSnapshot))
	for _, svc := range bruteDictServices {
		if _, ok := builtinUserdictSnapshot[svc]; ok {
			ordered = append(ordered, svc)
			seen[svc] = struct{}{}
		}
	}
	var rest []string
	for svc := range builtinUserdictSnapshot {
		if _, ok := seen[svc]; !ok {
			rest = append(rest, svc)
		}
	}
	sort.Strings(rest)
	services := make([]map[string]interface{}, 0, len(builtinUserdictSnapshot))
	for _, svc := range append(ordered, rest...) {
		services = append(services, map[string]interface{}{"service": svc, "entries": builtinUserdictSnapshot[svc]})
	}
	writeJSON(w, map[string]interface{}{
		"services":  services,
		"passwords": map[string]interface{}{"count": len(builtinPasswordsSnapshot), "entries": builtinPasswordsSnapshot},
	})
}

// GET /api/dict_list?project_id=N —— 本项目自定义字典（计数列，不回传全部条目）。
func (s *server) dictList(w http.ResponseWriter, r *http.Request) {
	projectID, err := strconv.ParseInt(r.URL.Query().Get("project_id"), 10, 64)
	if err != nil || projectID <= 0 {
		httpErrorf(w, "project_id 必填（字典按项目隔离）")
		return
	}
	rows, err := s.taskDB.Query(`SELECT id, service, name, user_count, pass_count, created_at
		FROM dicts WHERE project_id = ? ORDER BY id DESC`, projectID)
	if err != nil {
		httpErrorf(w, "%v", err)
		return
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, uc, pc, created int64
		var service, name string
		if err := rows.Scan(&id, &service, &name, &uc, &pc, &created); err != nil {
			httpErrorf(w, "%v", err)
			return
		}
		out = append(out, map[string]interface{}{"id": id, "service": service, "name": name,
			"user_count": uc, "pass_count": pc, "created_at": created})
	}
	writeJSON(w, map[string]interface{}{"dicts": out})
}

// GET /api/dict_get?id=N&project_id=M —— 全量条目（查看/编辑回填）。
func (s *server) dictGet(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	projectID, _ := strconv.ParseInt(r.URL.Query().Get("project_id"), 10, 64)
	if id <= 0 || projectID <= 0 {
		httpErrorf(w, "bad id")
		return
	}
	var service, name, ujson, pjson string
	var created int64
	err := s.taskDB.QueryRow(`SELECT service, name, usernames, passwords, created_at
		FROM dicts WHERE id = ? AND project_id = ?`, id, projectID).Scan(&service, &name, &ujson, &pjson, &created)
	if err == sql.ErrNoRows {
		httpErrorf(w, "字典不存在（或属于其他项目）")
		return
	}
	if err != nil {
		httpErrorf(w, "%v", err)
		return
	}
	var users, passes []string
	_ = json.Unmarshal([]byte(ujson), &users)
	_ = json.Unmarshal([]byte(pjson), &passes)
	writeJSON(w, map[string]interface{}{"dict": map[string]interface{}{
		"id": id, "project_id": projectID, "service": service, "name": name,
		"usernames": users, "passwords": passes, "created_at": created,
	}})
}

// POST /api/dict_add —— 新建字典（同项目同名唯一；每项目数量上限防滥用）。
func (s *server) dictAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpErrorf(w, "POST only")
		return
	}
	var req dictReq
	if !readJSON(w, r, &req) {
		return
	}
	if req.ProjectID <= 0 {
		httpErrorf(w, "project_id 必填（字典按项目隔离）")
		return
	}
	if !projectExists(s.taskDB, req.ProjectID) {
		httpErrorf(w, "项目不存在（可能已被删除），请刷新项目列表")
		return
	}
	uEntries, pEntries, verr := validateDictInput(req.Name, req.Service, req.Usernames, req.Passwords)
	if verr != nil {
		httpErrorf(w, "%v", verr)
		return
	}
	var count int
	if err := s.taskDB.QueryRow(`SELECT COUNT(*) FROM dicts WHERE project_id = ?`, req.ProjectID).Scan(&count); err != nil {
		httpErrorf(w, "%v", err)
		return
	}
	if count >= dictMaxPerProject {
		httpErrorf(w, "项目内字典已达 %d 个上限，请先清理不再使用的字典", dictMaxPerProject)
		return
	}
	uj, _ := json.Marshal(uEntries)
	pj, _ := json.Marshal(pEntries)
	res, err := s.taskDB.Exec(`INSERT INTO dicts(project_id, service, name, usernames, passwords, user_count, pass_count, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, strftime('%s','now'))`,
		req.ProjectID, req.Service, strings.TrimSpace(req.Name), string(uj), string(pj), len(uEntries), len(pEntries))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			httpErrorf(w, "同名字典已存在: "+strings.TrimSpace(req.Name))
			return
		}
		httpErrorf(w, "%v", err)
		return
	}
	id, _ := res.LastInsertId()
	writeJSON(w, map[string]interface{}{"id": id})
}

// POST /api/dict_edit —— 全量编辑（清单整体替换；WHERE 带 project_id 防跨项目误操作）。
func (s *server) dictEdit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpErrorf(w, "POST only")
		return
	}
	var req dictReq
	if !readJSON(w, r, &req) {
		return
	}
	if req.ID <= 0 || req.ProjectID <= 0 {
		httpErrorf(w, "bad id")
		return
	}
	uEntries, pEntries, verr := validateDictInput(req.Name, req.Service, req.Usernames, req.Passwords)
	if verr != nil {
		httpErrorf(w, "%v", verr)
		return
	}
	uj, _ := json.Marshal(uEntries)
	pj, _ := json.Marshal(pEntries)
	res, err := s.taskDB.Exec(`UPDATE dicts SET service = ?, name = ?, usernames = ?, passwords = ?,
		user_count = ?, pass_count = ? WHERE id = ? AND project_id = ?`,
		req.Service, strings.TrimSpace(req.Name), string(uj), string(pj), len(uEntries), len(pEntries), req.ID, req.ProjectID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			httpErrorf(w, "同名字典已存在: "+strings.TrimSpace(req.Name))
			return
		}
		httpErrorf(w, "%v", err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		httpErrorf(w, "字典不存在（或属于其他项目）")
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true})
}

// POST /api/dict_delete —— 删除字典。历史任务按 dict_id 引用不落外键（params JSON），
// 删除后重放旧参数会在任务启动时明确报错（不静默回落内置），此处不阻断删除。
func (s *server) dictDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpErrorf(w, "POST only")
		return
	}
	var req dictReq
	if !readJSON(w, r, &req) {
		return
	}
	if req.ID <= 0 || req.ProjectID <= 0 {
		httpErrorf(w, "bad id")
		return
	}
	res, err := s.taskDB.Exec(`DELETE FROM dicts WHERE id = ? AND project_id = ?`, req.ID, req.ProjectID)
	if err != nil {
		httpErrorf(w, "%v", err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		httpErrorf(w, "字典不存在（或属于其他项目）")
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true})
}
