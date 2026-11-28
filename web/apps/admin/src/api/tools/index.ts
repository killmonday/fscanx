import request from '@/request'

// 侦察工具 API（开源基础版仅保留指纹/POC 在线调试）：同步请求不进任务引擎。
// 模式：url=实时请求目标 / paste=粘贴完整 HTTP 响应原文直接跑引擎。

export interface FingerDebugProduct {
  name: string
  froms: string[] // 参与引擎归属（fingers/goby/favicon…——引擎不暴露规则级明细的降级口径）
  focus: boolean
  guess: boolean
  version: string
}

export interface FingerDebugResult {
  products: FingerDebugProduct[]
  title: string
  status_code: number
  final_url: string
  from_url: string
  favicon_hit: string
  engines_used: string[]
  notes: string[]
  raw_echo: string
  echo_truncated: boolean
  asset_written: boolean // 开源基础版无资产域：恒 false（后端兼容老调用方保留字段）
}

export interface FingerDebugPayload {
  mode: 'url' | 'paste'
  url?: string
  raw_response?: string
  engines?: string[]
  timeout_s?: number
}

export const fingerDebugApi = (data: FingerDebugPayload) => {
  return request.post<FingerDebugResult>({ url: '/api/finger_debug', data })
}

// ---- POC 在线调试 ----

export interface PocLoadedItem {
  name: string
  author: string
  description: string
  version: string
  always: boolean
}

export const getPocLoadedApi = (keyword?: string) => {
  const q = keyword ? `?keyword=${encodeURIComponent(keyword)}` : ''
  return request.get<{ pocs: PocLoadedItem[] }>({ url: `/api/poc_loaded${q}` })
}

export interface PocDebugCapture {
  method: string
  url: string
  headers: Record<string, string>
  body: string
  status: number
  resp_headers: Record<string, string>
  resp_body: string
  err?: string
}

export interface PocDebugResult {
  hit: boolean
  group: string
  poc_name: string
  detail: { author: string; description: string; version: string; links: string[] }
  captures: PocDebugCapture[]
  success_lines: string[] // 命中产出行（cluster 型 POC 经 LogSuccess——continue 型 return 不反映的中途命中在此可见）
  notes: string[]
}

export interface PocDebugPayload {
  poc_name: string
  target: string
  overrides?: Record<string, string>
  timeout_s?: number
}

export const pocDebugApi = (data: PocDebugPayload) => {
  return request.post<PocDebugResult>({ url: '/api/poc_debug', data })
}
