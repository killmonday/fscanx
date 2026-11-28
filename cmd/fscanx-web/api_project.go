package main

// 项目上下文 API（开源基础版最小支撑）：dicts.project_id 外键 projects（字典按项目隔离），
// 前端项目切换器与 Dict.vue 依赖 project store 的列表与当前项目态。只读列表——项目由
// 启动期默认种子提供（id=1「默认项目」，见 taskdb.go）；任务/资产域不随开源基础 web 发布，
// task_count/asset_count 计数字段恒 0，保持响应形状与前端类型（ProjectRow）兼容。

import "net/http"

// GET /api/project_list —— 项目只读列表。
func (s *server) projectList(w http.ResponseWriter, r *http.Request) {
	rows, err := s.taskDB.Query(`SELECT id, name, note, created_at FROM projects ORDER BY id`)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer rows.Close()
	out := []map[string]interface{}{}
	for rows.Next() {
		var id, created int64
		var name, note string
		if err := rows.Scan(&id, &name, &note, &created); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		out = append(out, map[string]interface{}{"id": id, "name": name, "note": note,
			"created_at": created, "task_count": 0, "asset_count": 0})
	}
	writeJSON(w, map[string]interface{}{"projects": out})
}
