import request from '@/request'

// 项目上下文 API（开源基础版最小支撑）：字典按项目隔离，前端项目切换器与 Dict.vue
// 依赖项目列表与当前项目态。只读列表——项目由后端启动期默认种子提供（id=1），
// 管理 CRUD 随项目管理域移除不随开源基础 web 发布。

export interface ProjectRow {
  id: number
  name: string
  note: string
  created_at: number
  task_count: number // 开源基础版恒 0（任务域不在场，形状与内部版兼容）
  asset_count: number // 开源基础版恒 0（资产域不在场，形状与内部版兼容）
}

export const getProjectListApi = () => {
  return request.get<{ projects: ProjectRow[] }>({ url: '/api/project_list' })
}
