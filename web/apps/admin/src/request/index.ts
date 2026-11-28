import { ElMessage } from 'element-plus'
import { createRequest, isCancel, type AxiosResponse, type RequestConfig } from '@vea/request'
import { CONTENT_TYPE, REQUEST_TIMEOUT, SUCCESS_CODE } from '@/constants'

export interface ApiResponse<Data = unknown> {
  code: number
  data: Data
  message?: string
}

const normalizeRequestKey = (url = '') => url.replace(/^\/mock(?=\/)/, '')
const useBrowserMock = import.meta.env.PROD && import.meta.env.VITE_USE_MOCK === 'true'

const client = createRequest({
  axiosConfig: {
    baseURL: import.meta.env.VITE_API_BASE_PATH,
    adapter: useBrowserMock ? 'fetch' : undefined,
    timeout: REQUEST_TIMEOUT
  },
  beforeRequest(config) {
    // 开源基础版无认证域：请求头不带 Authorization
    return {
      ...config,
      headers: {
        'Content-Type': CONTENT_TYPE,
        ...config.headers
      }
    }
  },
  transformResponse(response: AxiosResponse) {
    if (response.config.responseType === 'blob') {
      // blob 端点的失败面仍返回 200+JSON 信封——按 content-type 判别回错误处理
      // （先解文本再按信封分支，Blob 强转信封恒 undefined 的旧坑见内部版 BL-WEB-027）
      const ct = String((response.headers as Record<string, unknown>)?.['content-type'] || '')
      if (ct.includes('application/json')) {
        return response.data
          .text()
          .then((txt: string) => JSON.parse(txt) as ApiResponse)
          .then((result: ApiResponse) => {
            throw Object.assign(new Error(result.message || `Request failed (${result.code})`), {
              code: result.code
            })
          })
      }
      return response
    }

    const result = response.data as ApiResponse
    if (result.code === SUCCESS_CODE) return result

    throw Object.assign(new Error(result.message || `Request failed (${result.code})`), {
      code: result.code
    })
  },
  onError(error) {
    if (!isCancel(error)) {
      ElMessage.error(error instanceof Error ? error.message : String(error))
    }
  },
  getRequestKey: (config) => normalizeRequestKey(config.url)
})

export default {
  get: <Data = unknown>(config: RequestConfig) => client.get<ApiResponse<Data>>(config),
  post: <Data = unknown>(config: RequestConfig) => client.post<ApiResponse<Data>>(config),
  delete: <Data = unknown>(config: RequestConfig) => client.delete<ApiResponse<Data>>(config),
  put: <Data = unknown>(config: RequestConfig) => client.put<ApiResponse<Data>>(config),
  cancelRequest: (url: string | string[]) => {
    const keys = (Array.isArray(url) ? url : [url]).map(normalizeRequestKey)
    client.cancelRequest(keys)
  },
  cancelAllRequest: client.cancelAllRequest
}
