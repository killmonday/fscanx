package lib

import "net/http"

// 调试执行包装（BL-TOOL-002）：单 POC 单发执行——命中判定与 CheckMultiPoc 任务路径
// 同一漏斗（executePoc），捕获经 DoRequestHook 由调用方管理（设/恢复在 PocScan.DebugExecute）。

// DebugRunPoc 单发执行一个 POC：hit 与分组名/错误与任务路径 executePoc 同源（不重写执行逻辑，
// 引擎单一事实源——BL-TOOL-002 方案口径）。
func DebugRunPoc(oReq *http.Request, p *Poc) (hit bool, name string, err error) {
	isVul, e, gname := executePoc(oReq, p)
	return isVul, gname, e
}
