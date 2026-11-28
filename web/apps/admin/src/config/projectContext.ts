import { watch } from 'vue'
import router from '@/router'
import { useProjectStoreWithOut } from '@/store/modules/project'

// 项目上下文与 URL 的双向同步层（BL-WEB-015）：
// —— beforeEach：深链 ?project=N 直接采纳（setCurrent 切到 N，分享/刷新/双标签各自落地）；
//    项目域页面缺 query 时按 store 自愈补齐（站内既有 push 不用逐个补参），清空态摘 query。
// —— watch：纯 setCurrent（不伴随导航）时 URL 跟随的兜底。
// **约定：伴随导航的上下文变化必须把 project 带进目标 query（切换面板 pick/工作台进项目）**——
// 先 setCurrent 再 push 会有 watch replace 与 push 的调度竞态（watch 先 flush 会 replace 旧
// 路径吞掉 push，冒烟实证）；带 query 走导航则由 beforeEach 采纳，无竞态。
// AppView 的 router-view key 已改 route.path：query 变化不重挂载页面，业务页既有 watch 刷数据。
// 项目域页面 = 数据按项目隔离的页面；非项目域（登录/404/POC 库/指纹库/代理等全局页）不同步。

const PROJECT_SCOPED_PREFIXES = ['/dict'] // 开源基础版仅字典域按项目隔离

// 项目域判定（projectContext 内部自用 + 切换面板/工作台「带 query 导航」复用）
export const isProjectScopedPath = (path: string) =>
  PROJECT_SCOPED_PREFIXES.some((p) => path === p || path.startsWith(p + '/'))

const parseProjectQuery = (q: unknown): number | null => {
  const n = Number(Array.isArray(q) ? q[0] : q)
  return Number.isInteger(n) && n > 0 ? n : null
}

// fullPath 形如 /console/scan?view=probe/scan&x=1 —— 只重写 project 参数保留其余
const withProjectQuery = (fullPath: string, pid: number | null) => {
  const [path, search = ''] = fullPath.split('?')
  const params = new URLSearchParams(search)
  if (pid != null) params.set('project', String(pid))
  else params.delete('project')
  const qs = params.toString()
  return qs ? `${path}?${qs}` : path
}

let started = false

export const setupProjectContext = () => {
  if (started) return
  started = true
  const projectStore = useProjectStoreWithOut()
  let navigating = false // 深链采纳会触发 setCurrent→watch；导航在途时 watch 不改写 URL

  router.beforeEach((to) => {
    navigating = true
    if (!isProjectScopedPath(to.path)) return true
    const fromQuery = parseProjectQuery(to.query.project)
    if (fromQuery != null) {
      // URL 携带的项目优先
      if (fromQuery !== projectStore.currentProjectId) projectStore.setCurrent(fromQuery)
      return true
    }
    if (projectStore.currentProjectId != null) {
      return withProjectQuery(to.fullPath, projectStore.currentProjectId)
    }
    return to.query.project !== undefined ? withProjectQuery(to.fullPath, null) : true
  })

  router.afterEach(() => {
    navigating = false
  })

  watch(
    () => projectStore.currentProjectId,
    (pid) => {
      if (navigating) return // 导航中的 set 来自深链采纳——URL 即将正确，不动
      const cur = router.currentRoute.value
      if (!isProjectScopedPath(cur.path)) return
      if (parseProjectQuery(cur.query.project) === pid) return // 已一致（含 null↔无参数）
      router.replace(withProjectQuery(cur.fullPath, pid))
    }
  )
}
