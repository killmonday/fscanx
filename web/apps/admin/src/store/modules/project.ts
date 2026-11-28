import { defineStore } from 'pinia'
import { store } from '../index'
import { getProjectListApi, type ProjectRow } from '@/api/project'

// 全局项目上下文（BL-WEB-003 立项；BL-WEB-015 重构）：currentProjectId 持久化，所有业务页
// 按它过滤数据，并与 URL ?project= 双向同步（config/projectContext）。未选态（null）时功能页
// 显示引导文案、需 project_id 的创建动作禁用。
// BL-WEB-015 变更：首访不再静默选首个项目（错位来源——项目多了「打开必进最老项目」），无
// 上下文一律落项目工作台显式选择；「继续上次」由持久化的 currentProjectId 承担。最近使用
// （5 个）与星标集合存 localStorage，跨刷新存活，供切换面板与工作台共用排序。

const RECENT_KEY = 'vea-project-recent'
const STAR_KEY = 'vea-project-star'
const RECENT_MAX = 5

const readIds = (key: string): number[] => {
  try {
    const raw = localStorage.getItem(key)
    const arr: unknown = raw ? JSON.parse(raw) : []
    return Array.isArray(arr) ? arr.filter((n): n is number => typeof n === 'number' && Number.isFinite(n)) : []
  } catch {
    return []
  }
}

const writeIds = (key: string, ids: number[]) => {
  localStorage.setItem(key, JSON.stringify(ids))
}

interface ProjectState {
  currentProjectId: number | null
  projects: ProjectRow[]
  recentIds: number[]
  starIds: number[]
}

export const useProjectStore = defineStore('project', {
  state: (): ProjectState => ({
    currentProjectId: null,
    projects: [],
    recentIds: readIds(RECENT_KEY),
    starIds: readIds(STAR_KEY)
  }),
  getters: {
    currentProject: (state): ProjectRow | null =>
      state.projects.find((p) => p.id === state.currentProjectId) || null,
    // 切换面板/工作台共用序：最近使用（限 5）→ 星标 → 其余按 id；只含现存项目
    orderedProjects(state): ProjectRow[] {
      const alive = new Set(state.projects.map((p) => p.id))
      const recent = state.recentIds.filter((id) => alive.has(id)).slice(0, RECENT_MAX)
      const starred = state.starIds.filter((id) => alive.has(id) && !recent.includes(id))
      const restIds = state.projects
        .map((p) => p.id)
        .filter((id) => !recent.includes(id) && !state.starIds.includes(id))
        .sort((a, b) => a - b)
      const byId = new Map(state.projects.map((p) => [p.id, p]))
      return [...recent, ...starred, ...restIds]
        .map((id) => byId.get(id))
        .filter((p): p is ProjectRow => !!p)
    }
  },
  actions: {
    async loadProjects() {
      const res = await getProjectListApi()
      this.projects = res.data.projects || []
      if (
        this.currentProjectId != null &&
        !this.projects.some((p) => p.id === this.currentProjectId)
      ) {
        // 持久化的当前项目已被删：回未选态（不自动改选首个——静默换项目是错位来源）
        this.currentProjectId = null
      }
      // 开源基础版无项目工作台页：内部版「首访不静默选中、落工作台显式选」的语义无处
      // 落地——未选态且列表非空时自动选中首个（后端默认项目种子 id=1），字典页开箱即用
      if (this.currentProjectId == null && this.projects.length > 0) {
        this.setCurrent(this.projects[0].id)
      }
    },
    setCurrent(id: number | null) {
      this.currentProjectId = id
      if (id != null) {
        this.recentIds = [id, ...this.recentIds.filter((x) => x !== id)].slice(0, RECENT_MAX)
        writeIds(RECENT_KEY, this.recentIds)
      }
    },
    toggleStar(id: number) {
      this.starIds = this.starIds.includes(id)
        ? this.starIds.filter((x) => x !== id)
        : [...this.starIds, id]
      writeIds(STAR_KEY, this.starIds)
    }
  },
  persist: {
    key: 'vea-project',
    pick: ['currentProjectId']
  }
})

export const useProjectStoreWithOut = () => {
  return useProjectStore(store)
}
