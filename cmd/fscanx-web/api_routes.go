package main

// GET /api/routes 返回前端动态菜单（vue-element-plus-admin 动态路由契约）：
// component 'views/Xxx/Xxx' 映射 src/views 下组件；'#' 为 Layout 容器；
// meta.title 直写中文（i18n 未命中回退原文）。本地维护端无权限模型，
// 菜单随功能演进在后端此文件配置——未来新增页面在此追加一条即可。

import "net/http"

func (s *server) listRoutes(w http.ResponseWriter, r *http.Request) {
	meta := func(title, icon string) map[string]interface{} {
		return map[string]interface{}{"title": title, "icon": icon}
	}
	leaf := func(path, component, name string, m map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"path": path, "component": component, "name": name, "meta": m}
	}
	group := func(path, redirect, name string, m map[string]interface{}, children ...map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"path": path, "component": "#", "redirect": redirect, "name": name, "meta": m, "children": children}
	}
	// 导航结构（开源基础版）：指纹（调试器+指纹库+标准产品绑定PoC）/PoC（调试器+管理）/
	// 字典管理。叶子 path/name 与内部版逐字节一致（深链/页签契约不破坏）；侦察控制台/
	// 发包器/资产/项目/笔记等域不随开源基础 web 发布，对应组整体移除。
	writeJSON(w, []map[string]interface{}{
		group("/finger", "/tools/finger-debug", "Finger", meta("指纹", "mdi:fingerprint"),
			leaf("/tools/finger-debug", "views/Tools/FingerDebug", "FingerDebug", meta("指纹调试", "mdi:fingerprint")),
			leaf("edit", "views/Finger/Finger", "FingerEdit", meta("指纹库", "mdi:fingerprint")),
			leaf("/catalog/list", "views/Catalog/Catalog", "CatalogList", meta("标准产品绑定PoC", "mdi:link-variant"))),
		group("/poc", "/tools/poc-debug", "Poc", meta("PoC", "mdi:bug"),
			leaf("/tools/poc-debug", "views/Tools/PocDebug", "PocDebug", meta("PoC 调试", "mdi:bug")),
			leaf("list", "views/Poc/Poc", "PocList", meta("PoC 管理", "mdi:bug"))),
		group("/dict", "/dict/list", "Dict", meta("字典管理", "mdi:format-list-text"),
			leaf("list", "views/Dict/Dict", "DictList", meta("字典管理", "mdi:format-list-text"))),
	})
}
