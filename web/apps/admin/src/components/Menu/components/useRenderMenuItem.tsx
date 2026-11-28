import { ElSubMenu, ElMenuItem } from 'element-plus'
import { unref, type ComputedRef } from 'vue'
import { hasOneShowingChild } from '../helper'
import { useRenderMenuTitle } from './useRenderMenuTitle'
import { isUrl, pathResolve } from '@/utils/routerHelper'
const prefixCls = 'v-submenu'

export const useRenderMenuItem = (menuMode: ComputedRef<'vertical' | 'horizontal'>) => {
  const { renderMenuTitle } = useRenderMenuTitle()

  // allRouters: AppRouteRecordRaw[] = [],
  const renderMenuItem = (routers: AppRouteRecordRaw[], parentPath = '/') => {
    return routers
      .filter((v) => !v.meta?.hidden)
      .map((v) => {
        const meta = v.meta ?? {}
        const { oneShowingChild, onlyOneChild } = hasOneShowingChild(v.children, v)
        const fullPath = isUrl(v.path) ? v.path : pathResolve(parentPath, v.path)

        if (
          oneShowingChild &&
          (!onlyOneChild?.children || onlyOneChild?.noShowingChildren) &&
          !meta?.alwaysShow
        ) {
          return (
            <ElMenuItem index={onlyOneChild ? pathResolve(fullPath, onlyOneChild.path) : fullPath}>
              {{
                default: () =>
                  renderMenuTitle(onlyOneChild ? { ...meta, ...(onlyOneChild.meta ?? {}) } : meta)
              }}
            </ElMenuItem>
          )
        } else {
          return (
            <ElSubMenu
              index={fullPath}
              teleported
              // popperClass 两种模式都要传（BL-WEB-029）：horizontal 传空串会让子菜单弹层
              // 完全吃 element 原始默认（无圆角描边、暗色悬浮=primary-light-9 近黑块）；
              // 对应样式类 .v-submenu-popper--vertical / .v-menu-popper--horizontal 均已存在
              popperClass={
                unref(menuMode) === 'vertical'
                  ? `${prefixCls}-popper--vertical`
                  : 'v-menu-popper--horizontal'
              }
            >
              {{
                title: () => renderMenuTitle(meta),
                default: () => renderMenuItem(v.children!, fullPath)
              }}
            </ElSubMenu>
          )
        }
      })
  }

  return {
    renderMenuItem
  }
}
