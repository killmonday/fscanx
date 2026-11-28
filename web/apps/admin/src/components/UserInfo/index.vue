<script setup lang="ts">
  // 用户头像下拉（开源基础版，无认证域）：布局/主题/语言设置收编进菜单（内部版
  // BL-WEB-031 同构）——hide-on-click=false 让设置类点击不收菜单；登出与用户名随
  // 认证域移除，外链改指开源仓库。
  import { ref } from 'vue'
  import { ElDropdown, ElDropdownMenu, ElDropdownItem, ElSwitch } from 'element-plus'
  import { useI18n } from 'vue-i18n'
  import { useAppStore, type LayoutMode } from '@/store/modules/app'
  import { appConfig } from '@/config/app'
  import { useLocaleStore } from '@/store/modules/locale'
  import { useLocale } from '@/hooks/useLocale'
  import { isLocale, localeOptions } from '@/config/locale'

  const appStore = useAppStore()
  const localeStore = useLocaleStore()
  const { changeLocale } = useLocale()

  const prefixCls = 'v-user-info'

  const { t } = useI18n()

  const dropdownRef = ref<InstanceType<typeof ElDropdown>>()

  const layouts: { value: LayoutMode; label: string }[] = [
    { value: 'sidebar', label: 'layout.sidebar' },
    { value: 'top', label: 'layout.top' },
    { value: 'mixed', label: 'layout.mixed' },
    { value: 'dual', label: 'layout.dual' }
  ]

  const toggleTheme = () => {
    appStore.isDark = !appStore.isDark
  }

  const setLocale = (locale: string) => {
    if (isLocale(locale)) {
      changeLocale(locale)
    }
  }

  const toRepository = () => {
    dropdownRef.value?.handleClose()
    window.open('https://github.com/killmonday/fscanx')
  }
</script>

<template>
  <ElDropdown
    ref="dropdownRef"
    class="header-action"
    :class="prefixCls"
    trigger="click"
    :hide-on-click="false"
    popper-class="v-user-info-popper"
  >
    <div class="flex items-center">
      <img
        src="@/assets/imgs/avatar.jpg"
        alt=""
        class="w-[calc(var(--logo-height)-25px)] rounded-[50%]"
      />
    </div>
    <template #dropdown>
      <ElDropdownMenu>
        <ElDropdownItem>
          <div class="v-user-info__row" @click="toRepository">
            <Icon icon="mdi:file-document-outline" :size="16" />
            <span>{{ t('common.document') }}</span>
          </div>
        </ElDropdownItem>
        <ElDropdownItem
          v-for="item in layouts"
          :key="item.value"
          :divided="item.value === 'sidebar'"
        >
          <div class="v-user-info__row" @click="appStore.setLayout(item.value)">
            <Icon icon="mdi:view-quilt-outline" :size="16" />
            <span>{{ t(item.label) }}</span>
            <Icon
              v-if="appStore.layout === item.value"
              class="v-user-info__check"
              icon="mdi:check"
              :size="16"
            />
          </div>
        </ElDropdownItem>
        <ElDropdownItem v-if="appConfig.ui.theme">
          <div class="v-user-info__row" @click="toggleTheme">
            <Icon icon="mdi:theme-light-dark" :size="16" />
            <span>{{ t('common.darkTheme') }}</span>
            <ElSwitch
              class="v-user-info__switch"
              :model-value="appStore.isDark"
              size="small"
              @click.stop
              @change="toggleTheme"
            />
          </div>
        </ElDropdownItem>
        <template v-if="appConfig.ui.locale">
          <ElDropdownItem
            v-for="(opt, i) in localeOptions"
            :key="opt.value"
            :divided="i === 0"
          >
            <div class="v-user-info__row" @click="setLocale(opt.value)">
              <Icon icon="mdi:translate" :size="16" />
              <span>{{ opt.label }}</span>
              <Icon
                v-if="localeStore.lang === opt.value"
                class="v-user-info__check"
                icon="mdi:check"
                :size="16"
              />
            </div>
          </ElDropdownItem>
        </template>
      </ElDropdownMenu>
    </template>
  </ElDropdown>
</template>

<style lang="less" scoped>
  .v-user-info {
    &__row {
      display: flex;
      gap: 8px;
      align-items: center;
      min-width: 150px;
      color: inherit;
    }

    &__check {
      margin-left: auto;
      color: var(--el-color-primary);
    }

    &__switch {
      margin-left: auto;
    }
  }
</style>
