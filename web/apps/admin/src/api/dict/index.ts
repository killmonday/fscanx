import request from '@/request'

// 弱口令字典 API（BL-BRUTE-002）：内置字典只读展示 + 自定义字典按项目 CRUD。
// 字典按项目隔离（project_id 必填，随项目删除级联）；usernames/passwords 为行式文本
// （服务端解析：空行与 # 注释跳过，{user} 占位符透传）。

export interface BuiltinServiceDict {
  service: string
  entries: string[]
}

export interface BuiltinDictResult {
  services: BuiltinServiceDict[]
  passwords: { count: number; entries: string[] }
}

export const getBuiltinDictApi = () => {
  return request.get<BuiltinDictResult>({ url: '/api/dict_builtin' })
}

export interface DictRow {
  id: number
  service: string // ''=通用（用户名对任务内全部协议生效，密码替换内置）
  name: string
  user_count: number
  pass_count: number
  created_at: number
}

export const getDictListApi = (projectId: number) => {
  return request.get<{ dicts: DictRow[] }>({ url: `/api/dict_list?project_id=${projectId}` })
}

export interface DictDetail {
  id: number
  project_id: number
  service: string
  name: string
  usernames: string[]
  passwords: string[]
  created_at: number
}

export const getDictApi = (id: number, projectId: number) => {
  return request.get<{ dict: DictDetail }>({ url: `/api/dict_get?id=${id}&project_id=${projectId}` })
}

export interface DictPayload {
  project_id: number
  name: string
  service: string
  usernames?: string
  passwords?: string
}

export const addDictApi = (data: DictPayload) => {
  return request.post<{ id: number }>({ url: '/api/dict_add', data })
}

// 编辑：清单整体替换（行式文本，服务端解析）
export const editDictApi = (data: DictPayload & { id: number }) => {
  return request.post<{ ok: boolean }>({ url: '/api/dict_edit', data })
}

export const deleteDictApi = (id: number, projectId: number) => {
  return request.post<{ ok: boolean }>({ url: '/api/dict_delete', data: { id, project_id: projectId } })
}
