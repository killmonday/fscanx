<template>
  <div class="fd-page">
    <el-card shadow="never">
      <template #header>
        <div class="card-head">
          <span class="head-title">指纹在线调试</span>
          <span class="head-note">URL 实测或粘贴响应原文，立即看引擎命中——维护指纹不再「改完打包-重编译-扫描」盲试（wappalyzer/nmap 资源未接入暂不可用）</span>
        </div>
      </template>

      <div class="fd-grid">
        <!-- 左：输入 -->
        <div class="fd-col">
          <el-radio-group v-model="mode">
            <el-radio-button value="url">URL 实测</el-radio-button>
            <el-radio-button value="paste">粘贴响应</el-radio-button>
          </el-radio-group>
          <el-input
            v-if="mode === 'url'"
            v-model="form.url"
            placeholder="http://target:8080/（GET /，跟随跳转 ≤5 次）"
            style="margin-top: 10px"
            @keyup.enter="run"
          />
          <template v-else>
            <div class="field-label" style="margin-top: 10px">完整 HTTP 响应原文（状态行 + 响应头 + 体）</div>
            <el-input
              v-model="form.rawResponse"
              type="textarea"
              :rows="10"
              placeholder="HTTP/1.1 200 OK&#10;Server: nginx&#10;Content-Type: text/html&#10;&#10;<html>…"
            />
          </template>

          <div class="field-label" style="margin-top: 10px">引擎（与后端可用集同源，全选=缺省）</div>
          <div class="engine-box">
            <el-checkbox v-model="allEngines" :indeterminate="indeterminate">全选</el-checkbox>
            <el-checkbox-group v-model="form.engines" class="engine-group">
              <el-checkbox v-for="e in engineOptions" :key="e" :value="e">{{ e }}</el-checkbox>
            </el-checkbox-group>
          </div>

          <div class="fd-params">
            <div class="fd-param">
              <span class="field-label">超时(秒)</span>
              <el-input-number v-model="form.timeoutS" :min="3" :max="30" :controls="false" size="small" style="width: 100%" />
            </div>
          </div>

          <div class="actions">
            <el-button type="primary" :loading="loading" @click="run">识别</el-button>
          </div>
        </div>

        <!-- 右：结果 -->
        <div class="fd-col fd-result">
          <template v-if="result">
            <div class="meta-line">
              <el-tag v-if="result.status_code > 0" size="small" :type="result.status_code < 400 ? 'success' : 'danger'">
                {{ result.status_code }}
              </el-tag>
              <span v-if="result.title" class="meta-title">{{ result.title }}</span>
              <span v-if="result.favicon_hit" class="meta-title">favicon: {{ result.favicon_hit }}</span>
            </div>
            <div v-if="result.final_url" class="meta-url">
              {{ result.final_url }}<template v-if="result.from_url">（跳转自 {{ result.from_url }}）</template>
            </div>

            <el-table :data="result.products" size="small" border :empty-text="'无命中'" style="margin-top: 8px">
              <el-table-column prop="name" label="产品" min-width="150">
                <template #default="scope">
                  <span class="prod-name">{{ scope.row.name }}</span>
                  <el-tag v-if="scope.row.focus" size="small" type="danger" style="margin-left: 6px">focus</el-tag>
                  <el-tag v-if="scope.row.guess" size="small" type="info" style="margin-left: 6px">guess</el-tag>
                </template>
              </el-table-column>
              <el-table-column label="参与引擎" min-width="160">
                <template #default="scope">
                  <el-tag v-for="f in scope.row.froms" :key="f" size="small" type="warning" style="margin-right: 4px">{{ f }}</el-tag>
                  <span v-if="!scope.row.froms.length" class="dim">—</span>
                </template>
              </el-table-column>
              <el-table-column prop="version" label="版本" width="110">
                <template #default="scope">{{ scope.row.version || '—' }}</template>
              </el-table-column>
            </el-table>
            <div class="foot-line">
              引擎：{{ result.engines_used.join(', ') }}
            </div>
            <el-alert
              v-for="(n, i) in result.notes"
              :key="i"
              :title="n"
              type="info"
              :closable="false"
              class="note-alert"
            />
            <el-alert
              v-if="!result.products.length && !result.notes.length"
              title="无命中——可检查引擎选择、指纹库规则或目标响应"
              type="info"
              :closable="false"
              class="note-alert"
            />

            <div class="field-label" style="margin-top: 10px">响应原文{{ result.echo_truncated ? '（截断至 64KB）' : '' }}</div>
            <pre class="raw-box">{{ result.raw_echo }}</pre>
          </template>
          <el-empty v-else description="输入目标或粘贴响应，点「识别」立即看引擎命中" />
        </div>
      </div>
    </el-card>
  </div>
</template>

<script setup lang="ts">
// 指纹在线调试页（BL-TOOL-001）：双模式（URL 实测/粘贴响应）+ 可用引擎同源选择 +
// 代理三态 + 可选写入资产。同步请求不进任务引擎（模块 15 决策 1）；
// 命中证据=产品集合+参与引擎归属（引擎不暴露规则级明细——契约先行的降级口径）。
import { computed, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { fingerDebugApi, type FingerDebugResult } from '@/api/tools'

defineOptions({ name: 'FingerDebug' })

// 与后端 fingerDebugEngineOptions 同源（wappalyzer/nmap 资源未接入暂缺；新增引擎双侧同步）
// wappalyzer/nmap 排除：资源 embed 未接入（与后端 fingerDebugEngineOptions 同源口径）
const engineOptions = ['fingers', 'fingerprinthub', 'ehole', 'goby', 'favicon']

const mode = ref<'url' | 'paste'>('url')
const form = reactive({
  url: '',
  rawResponse: '',
  engines: [...engineOptions],
  timeoutS: 10
})
const allEngines = computed({
  get: () => form.engines.length === engineOptions.length,
  set: (v: boolean) => {
    form.engines = v ? [...engineOptions] : []
  }
})
const indeterminate = computed(() => form.engines.length > 0 && form.engines.length < engineOptions.length)

const loading = ref(false)
const result = ref<FingerDebugResult | null>(null)

const run = async () => {
  if (form.engines.length === 0) {
    ElMessage.warning('请至少选择一个引擎（全不选不会被解释为「全部」）')
    return
  }
  if (mode.value === 'url' && !form.url.trim()) {
    ElMessage.warning('URL 不能为空（需带 http:// 或 https://）')
    return
  }
  if (mode.value === 'paste' && !form.rawResponse.trim()) {
    ElMessage.warning('响应原文不能为空')
    return
  }
  loading.value = true
  try {
    const res = await fingerDebugApi({
      mode: mode.value,
      url: mode.value === 'url' ? form.url : undefined,
      raw_response: mode.value === 'paste' ? form.rawResponse : undefined,
      engines: form.engines,
      timeout_s: form.timeoutS,
    })
    result.value = res.data
  } catch {
    /* 校验/外呼错误文案经拦截器展示 */
  } finally {
    loading.value = false
  }
}

</script>

<style scoped>
.fd-page {
  padding: 10px;
}
.card-head {
  display: flex;
  align-items: center;
  gap: 12px;
}
.head-title {
  font-weight: 600;
  font-size: 14px;
}
.head-note {
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
.fd-grid {
  display: grid;
  grid-template-columns: 40fr 60fr;
  gap: 16px;
  align-items: start;
}
.fd-col {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.fd-result {
  min-height: 420px;
}
.field-label {
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
.engine-box {
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 4px;
  padding: 8px;
}
.engine-group {
  display: flex;
  flex-wrap: wrap;
  gap: 0 12px;
}
.fd-params {
  display: flex;
  gap: 10px;
}
.fd-param {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.write-check {
  margin-top: 2px;
}
.asset-row {
  display: flex;
  gap: 6px;
  align-items: center;
}
.actions {
  margin-top: 4px;
}
.meta-line {
  display: flex;
  align-items: center;
  gap: 8px;
}
.meta-title {
  font-weight: 600;
}
.meta-url {
  font-size: 12px;
  color: var(--el-text-color-secondary);
  word-break: break-all;
}
.prod-name {
  font-weight: 600;
}
.dim {
  color: var(--el-text-color-placeholder);
}
.foot-line {
  margin-top: 6px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
.note-alert {
  margin-top: 8px;
}
.raw-box {
  margin: 4px 0 0;
  padding: 8px;
  max-height: 300px;
  overflow-y: auto;
  background: var(--el-fill-color-light);
  border-radius: 4px;
  font-family: monospace;
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>
