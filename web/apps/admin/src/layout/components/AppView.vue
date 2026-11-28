<script setup lang="ts">
  import { useTagsViewStore } from '@/store/modules/tagsView'
  import Footer from '@/components/Footer/index.vue'
  import { computed } from 'vue'
  import { appConfig } from '@/config/app'

  const tagsViewStore = useTagsViewStore()

  const cachedViews = computed(() => tagsViewStore.cachedViews)
</script>

<template>
  <section
    :class="[
      'box-border p-[var(--app-content-padding)] w-full bg-[var(--app-content-bg-color)]',
      {
        '!min-h-[calc(100vh-var(--top-tool-height)-var(--tags-view-height)-var(--app-footer-height))] pb-0':
          appConfig.ui.footer
      }
    ]"
  >
    <router-view>
      <template #default="{ Component, route }">
        <keep-alive :include="cachedViews">
          <!-- key 用 path 而非 fullPath（BL-WEB-015）：project/view 走 query 承载上下文，
               query 变化不重挂载页面（重挂载会毁扫描会话与表单态）；页面身份只看路径 -->
          <component :is="Component" :key="route.path" />
        </keep-alive>
      </template>
    </router-view>
  </section>
  <Footer v-if="appConfig.ui.footer" />
</template>
