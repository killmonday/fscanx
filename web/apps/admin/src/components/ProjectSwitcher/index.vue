<template>
  <div class="project-switcher" ref="rootRef">
    <button class="ps-badge" type="button" @click.stop="toggle">
      <Icon icon="mdi:folder-outline" :size="15" />
      <span class="ps-badge-name" :class="{ none: !projectStore.currentProject }">
        {{ projectStore.currentProject ? projectStore.currentProject.name : '未选项目' }}
      </span>
      <Icon icon="mdi:chevron-down" :size="13" />
      <span class="ps-kbd">Ctrl K</span>
    </button>

    <!-- 面板：纯 v-if + 绝对定位（不走 el-popover——2.14.4 manual 受控模式在「焦点在内容内
         被隐藏后再开」路径与内部 focus-trap/卸载语义打架，冒烟实证二次打开失效） -->
    <div v-if="visible" class="ps-panel" @keydown="onKeydown">
      <el-input
        ref="searchRef"
        v-model="keyword"
        size="small"
        placeholder="搜索项目（↑↓ 选择，回车切换）…"
        clearable
        @input="hl = 0"
      />
      <div class="ps-list">
        <template v-if="displayed.length">
          <template v-if="!kw">
            <div v-if="recentGroup.length" class="ps-section">最近使用</div>
            <div
              v-for="p in recentGroup"
              :key="p.id"
              class="ps-row"
              :class="rowClass(p)"
              @click="pick(p)"
              @mouseenter="hl = flatIndex(p)"
            >
              <span class="ps-star" :class="{ on: isStar(p.id) }" @click.stop="projectStore.toggleStar(p.id)" title="星标置顶">
                <Icon :icon="isStar(p.id) ? 'mdi:star' : 'mdi:star-outline'" :size="14" />
              </span>
              <span class="ps-name" :title="p.name">{{ p.name }}</span>
              <span class="ps-meta">资产 {{ p.asset_count }} · 任务 {{ p.task_count }}</span>
              <Icon v-if="p.id === projectStore.currentProjectId" icon="mdi:check" :size="14" class="ps-check" />
            </div>
            <div class="ps-section">全部项目</div>
          </template>
          <div
            v-for="p in mainGroup"
            :key="p.id"
            class="ps-row"
            :class="rowClass(p)"
            @click="pick(p)"
            @mouseenter="hl = flatIndex(p)"
          >
            <span class="ps-star" :class="{ on: isStar(p.id) }" @click.stop="projectStore.toggleStar(p.id)" title="星标置顶">
              <Icon :icon="isStar(p.id) ? 'mdi:star' : 'mdi:star-outline'" :size="14" />
            </span>
            <span class="ps-name" :title="p.name">{{ p.name }}</span>
            <span class="ps-meta">资产 {{ p.asset_count }} · 任务 {{ p.task_count }}</span>
            <Icon v-if="p.id === projectStore.currentProjectId" icon="mdi:check" :size="14" class="ps-check" />
          </div>
        </template>
        <div v-else class="ps-empty">无匹配项目</div>
      </div>
      <div class="ps-foot">
        <el-button v-if="projectStore.currentProjectId != null" link size="small" @click="clearSel">清空选择</el-button>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useProjectStore } from '@/store/modules/project'
import { isProjectScopedPath } from '@/config/projectContext'
import type { ProjectRow } from '@/api/project'

defineOptions({ name: 'ProjectSwitcher' })

// 快速切换面板（BL-WEB-015）：搜索 / 最近使用置顶 / 星标置顶 / Ctrl+K 唤起 / 键盘切换。
// 项目域页面上切换 = 带 project query 的导航（projectContext 约定，免 setCurrent→push 竞态）；
// 非项目域页面（全局页）仅 setCurrent 换上下文，URL 不动。

const router = useRouter()
const route = useRoute()
const projectStore = useProjectStore()

const visible = ref(false)
const keyword = ref('')
const hl = ref(0)
const searchRef = ref()
const rootRef = ref<HTMLElement>()

const kw = computed(() => keyword.value.trim().toLowerCase())
// 搜索态：单列表按 name/note 过滤；无关键字：store 有序（最近→星标→其余）拆两段展示
const displayed = computed<ProjectRow[]>(() => {
  if (kw.value) {
    return projectStore.projects.filter(
      (p) => p.name.toLowerCase().includes(kw.value) || (p.note || '').toLowerCase().includes(kw.value)
    )
  }
  return projectStore.orderedProjects
})
const recentGroup = computed(() =>
  displayed.value.filter((p) => projectStore.recentIds.includes(p.id)).slice(0, 5)
)
const mainGroup = computed(() =>
  displayed.value.filter((p) => !recentGroup.value.includes(p))
)
const flatIndex = (p: ProjectRow) => displayed.value.findIndex((x) => x.id === p.id)
const isStar = (id: number) => projectStore.starIds.includes(id)
const rowClass = (p: ProjectRow) => ({
  active: p.id === projectStore.currentProjectId,
  hl: displayed.value.length && flatIndex(p) === hl.value
})

const focusSearch = () => nextTick(() => searchRef.value?.focus())
const toggle = () => (visible.value ? (visible.value = false) : open())
const open = () => {
  keyword.value = ''
  const cur = projectStore.currentProjectId
  const idx = cur != null ? displayed.value.findIndex((p) => p.id === cur) : -1
  hl.value = idx >= 0 ? idx : 0
  visible.value = true
  focusSearch()
}

const pick = (p: ProjectRow) => {
  visible.value = false
  if (isProjectScopedPath(route.path)) {
    // 带 query 走导航：beforeEach 采纳（含最近使用记录），同路径仅 query 变化不重挂载
    router.push({ query: { ...route.query, project: p.id } })
  } else {
    projectStore.setCurrent(p.id)
  }
}
const clearSel = () => {
  projectStore.setCurrent(null)
  visible.value = false
  if (isProjectScopedPath(route.path)) {
    // 先置 null 再摘 query：守卫在无项目态下放行不回填；导航在途时 watch 自动跳过
    const q = { ...route.query }
    delete q.project
    router.replace({ query: q })
  }
}

// 键盘：↑↓ 移动高亮，回车选中，Esc 关闭（搜索框聚焦时接收；hl 跟随 displayed）
const onKeydown = (e: KeyboardEvent) => {
  if (e.key === 'ArrowDown') {
    e.preventDefault()
    if (displayed.value.length) hl.value = (hl.value + 1) % displayed.value.length
  } else if (e.key === 'ArrowUp') {
    e.preventDefault()
    if (displayed.value.length) hl.value = (hl.value - 1 + displayed.value.length) % displayed.value.length
  } else if (e.key === 'Enter') {
    const p = displayed.value[hl.value]
    if (p) pick(p)
  } else if (e.key === 'Escape') {
    visible.value = false
  }
}

// Ctrl/Cmd+K 全局唤起；点击面板外关闭（manual 模式无内置 outside 关闭）
const onGlobalKeydown = (e: KeyboardEvent) => {
  if ((e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K')) {
    e.preventDefault()
    toggle()
  }
}
const onDocMousedown = (e: MouseEvent) => {
  if (visible.value && rootRef.value && !rootRef.value.contains(e.target as Node)) {
    visible.value = false
  }
}
onMounted(() => {
  window.addEventListener('keydown', onGlobalKeydown)
  document.addEventListener('mousedown', onDocMousedown)
  // 首次挂载即拉取；后续由各操作点（增删改）调用 loadProjects 刷新
  if (projectStore.projects.length === 0) {
    projectStore.loadProjects().catch(() => {})
  }
})
onBeforeUnmount(() => {
  window.removeEventListener('keydown', onGlobalKeydown)
  document.removeEventListener('mousedown', onDocMousedown)
})
</script>

<style scoped>
.project-switcher {
  display: flex;
  align-items: center;
  position: relative;
}
.ps-panel {
  position: absolute;
  top: calc(100% + 6px);
  left: 0;
  width: 360px;
  display: flex;
  flex-direction: column;
  gap: 6px;
  background: var(--el-bg-color-overlay);
  border: 1px solid var(--el-border-color-light);
  border-radius: 6px;
  box-shadow: var(--el-box-shadow-light);
  padding: 10px;
  z-index: 2300;
}
.ps-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 28px;
  padding: 0 8px;
  border: 1px solid var(--el-border-color);
  border-radius: 6px;
  background: transparent;
  color: var(--top-header-text-color);
  cursor: pointer;
  max-width: 240px;
}
.ps-badge:hover {
  border-color: var(--el-color-primary);
  color: var(--el-color-primary);
}
.ps-badge-name {
  font-size: 13px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.ps-badge-name.none {
  color: var(--el-text-color-placeholder);
}
.ps-kbd {
  font-size: 10px;
  color: var(--el-text-color-placeholder);
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 3px;
  padding: 0 3px;
  margin-left: 2px;
}
.ps-list {
  max-height: 320px;
  overflow: auto;
}
.ps-section {
  font-size: 11px;
  color: var(--el-text-color-placeholder);
  padding: 4px 4px 2px;
}
.ps-row {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 5px 6px;
  border-radius: 4px;
  cursor: pointer;
  font-size: 13px;
}
.ps-row.hl {
  background: var(--el-fill-color-light);
}
.ps-row.active {
  color: var(--el-color-primary);
}
.ps-star {
  color: var(--el-text-color-placeholder);
  display: inline-flex;
}
.ps-star.on {
  color: var(--el-color-warning);
}
.ps-name {
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.ps-meta {
  font-size: 11px;
  color: var(--el-text-color-secondary);
  white-space: nowrap;
}
.ps-check {
  color: var(--el-color-primary);
}
.ps-empty {
  font-size: 12px;
  color: var(--el-text-color-placeholder);
  padding: 12px 0;
  text-align: center;
}
.ps-foot {
  display: flex;
  justify-content: space-between;
  border-top: 1px solid var(--el-border-color-lighter);
  padding-top: 6px;
}
</style>
