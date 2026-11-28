import type { RouteRecordRaw } from 'vue-router'
import NProgress from 'nprogress'
import router from './router'
import request from '@/request'
import { useAppStoreWithOut } from '@/store/modules/app'
import { usePermissionStoreWithOut } from '@/store/modules/permission'
import { setupProjectContext } from '@/config/projectContext'
import 'nprogress/nprogress.css'

NProgress.configure({ showSpinner: false })

// 开源基础版无认证域：动态路由清单直连公共 /api/routes（原经 api/login 的
// getRouteListApi——认证域随登录移除）
export const getRouteListApi = () => {
  return request.get<AppCustomRouteRecordRaw[]>({ url: '/api/routes' })
}

export const ensureDynamicRoutes = async () => {
  const permissionStore = usePermissionStoreWithOut()
  if (permissionStore.isAddRouters) return false

  const { data = [] } = await getRouteListApi()
  permissionStore.generateRoutes(data).forEach((route) => {
    router.addRoute(route as unknown as RouteRecordRaw)
  })
  permissionStore.setIsAddRouters(true)
  return true
}

export const setupPermission = async () => {
  // 无登录墙：路由首次进入时拉取后端菜单树注册动态路由
  try {
    await ensureDynamicRoutes()
  } catch {
    // 菜单树拉取失败不阻断壳层——页面路由 404 兜底，错误文案经拦截器展示
  }

  router.beforeEach(async (to) => {
    NProgress.start()
    useAppStoreWithOut().pageLoading = true

    try {
      const routesAdded = await ensureDynamicRoutes()
      if (routesAdded) return { path: to.fullPath, replace: true }
    } catch {
      /* 同上：失败走 404 兜底 */
    }

    if (to.name === 'Fallback') return { path: '/404', replace: true }
    return true
  })

  router.afterEach(() => {
    NProgress.done()
    useAppStoreWithOut().pageLoading = false
  })

  // 项目上下文同步层：注册在路由守卫之后（对放行的项目域导航生效）
  setupProjectContext()
}
