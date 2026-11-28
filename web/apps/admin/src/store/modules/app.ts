import { defineStore } from 'pinia'
import { store } from '../index'

export type LayoutMode = 'sidebar' | 'top' | 'mixed' | 'dual'

interface AppState {
  collapse: boolean
  pageLoading: boolean
  layout: LayoutMode
  isDark: boolean
  mobile: boolean
}

export const useAppStore = defineStore('app', {
  state: (): AppState => {
    return {
      mobile: false, // 是否是移动端
      pageLoading: false, // 路由跳转loading
      collapse: false, // 折叠菜单
      layout: 'top', // layout布局——顶部导航为默认（BL-WEB-028 用户裁定：工作台宽度优先）
      isDark: true // 暗色为默认主打（BL-WEB-028）；用户显式切换后持久化覆盖此初值
    }
  },
  actions: {
    setLayout(layout: LayoutMode) {
      this.layout = layout
    }
  },
  persist: {
    // v3（BL-WEB-028）：默认值换代（top 布局+暗色）——旧 key 下已持久化的 sidebar/浅色
    // 会盖掉新默认，升位一次性让全部存量浏览器落新默认；代价是重置 collapse（无足轻重）
    key: 'vea-app-v3',
    pick: ['collapse', 'layout', 'isDark']
  }
})

export const useAppStoreWithOut = () => {
  return useAppStore(store)
}
