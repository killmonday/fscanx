<template>
  <div class="pd-page">
    <el-card shadow="never">
      <template #header>
        <div class="card-head">
          <span class="head-title">POC 在线调试</span>
          <span class="head-note">选库内 POC 打一个目标——完整看到发出的请求、收到的响应与命中判定，替代「猜为什么没命中」</span>
        </div>
      </template>

      <div class="pd-grid">
        <!-- 左：输入 -->
        <div class="pd-col">
          <div class="field-label">POC（库内已加载：内置 + 二进制旁 pocs/）</div>
          <el-select
            v-model="form.pocName"
            filterable
            style="width: 100%"
            placeholder="搜索并选择 POC"
            :loading="pocLoading"
          >
            <el-option
              v-for="p in pocs"
              :key="p.name"
              :label="p.name + (p.always ? '（无条件型）' : '')"
              :value="p.name"
            />
          </el-select>
          <div v-if="selPoc" class="poc-meta">
            <div v-if="selPoc.description" class="dim">{{ selPoc.description }}</div>
            <div class="dim">author: {{ selPoc.author || '—' }} · version: {{ selPoc.version || '—' }}</div>
          </div>

          <div class="field-label" style="margin-top: 8px">目标</div>
          <el-input v-model="form.target" placeholder="http://target:8080（rule.Path 拼接基准）" @keyup.enter="run" />

          <div class="field-label" style="margin-top: 8px">变量覆盖（可选——覆盖 POC 的 set 变量，同名后写生效）</div>
          <div v-for="(ov, i) in overrides" :key="i" class="ov-row">
            <el-input v-model="ov.k" size="small" placeholder="变量名" style="width: 40%" />
            <el-input v-model="ov.v" size="small" placeholder="值" style="flex: 1" />
            <el-button link type="danger" size="small" @click="overrides.splice(i, 1)">删</el-button>
          </div>
          <el-button link type="primary" size="small" @click="overrides.push({ k: '', v: '' })">+ 添加覆盖</el-button>

          <div class="pd-params">
            <div class="pd-param">
              <span class="field-label">超时(秒)</span>
              <el-input-number v-model="form.timeoutS" :min="5" :max="120" :controls="false" size="small" style="width: 100%" />
            </div>
          </div>

          <div class="actions">
            <el-button type="primary" :loading="loading" @click="run">执行</el-button>
          </div>
          <div class="hint">单发同步执行；捕获上限 64 条交换（爆破组合型 POC 到顶自动截断，判定不受影响）；同时只允许一个调试执行；执行不可中途取消（整体耗时上限≈超时×交换数）。</div>
        </div>

        <!-- 右：结果 -->
        <div class="pd-col pd-result">
          <template v-if="result">
            <div class="meta-line">
              <el-tag :type="result.hit ? 'danger' : 'info'" size="large">{{ result.hit ? '命中' : '未命中' }}</el-tag>
              <span v-if="result.group" class="meta-title">分组: {{ result.group }}</span>
              <span class="dim">{{ result.poc_name }}</span>
            </div>
            <div v-if="result.detail.description" class="dim" style="margin-top: 4px">{{ result.detail.description }}</div>
            <el-alert v-for="(n, i) in result.notes" :key="i" :title="n" type="info" :closable="false" class="note-alert" />
            <el-alert
              v-if="result.success_lines.length"
              :title="`命中产出行（${result.success_lines.length}）——含 continue 型 POC 的中途命中`"
              type="warning"
              :closable="false"
              class="note-alert"
            >
              <div v-for="(l, i) in result.success_lines" :key="i" class="success-line">{{ l }}</div>
            </el-alert>

            <div class="field-label" style="margin-top: 10px">交换序列（{{ result.captures.length }} 条）</div>
            <div v-for="(c, i) in result.captures" :key="i" class="cap-box">
              <div class="cap-head">
                <el-tag size="small" :type="c.err ? 'danger' : c.status > 0 && c.status < 400 ? 'success' : 'warning'">
                  {{ c.err ? 'ERR' : c.status }}
                </el-tag>
                <span class="cap-method">{{ c.method }}</span>
                <span class="cap-url">{{ c.url }}</span>
              </div>
              <pre class="raw-box">{{ renderCapture(c) }}</pre>
            </div>
            <el-empty v-if="!result.captures.length" description="无捕获交换（POC 未发出请求——检查规则/变量）" />
          </template>
          <el-empty v-else description="选择 POC 与目标，点「执行」——完整请求/响应与命中判定即时回显" />
        </div>
      </div>
    </el-card>
  </div>
</template>

<script setup lang="ts">
// POC 在线调试页（BL-TOOL-002）：库内已加载 POC 单发执行——完整请求/响应捕获 +
// 命中判定（与任务路径同一 executePoc 漏斗，单一事实源）。同步请求不进任务引擎。
import { computed, onMounted, reactive, ref } from 'vue'
import { ElMessage } from 'element-plus'
import { getPocLoadedApi, pocDebugApi, type PocDebugCapture, type PocDebugResult, type PocLoadedItem } from '@/api/tools'

defineOptions({ name: 'PocDebug' })

const pocs = ref<PocLoadedItem[]>([])
const pocLoading = ref(false)
const loadPocs = async () => {
  pocLoading.value = true
  try {
    const res = await getPocLoadedApi()
    pocs.value = res.data.pocs || []
  } catch {
    pocs.value = []
  } finally {
    pocLoading.value = false
  }
}
const selPoc = computed(() => pocs.value.find((p) => p.name === form.pocName))

const form = reactive({
  pocName: '',
  target: '',
  timeoutS: 30
})
const overrides = ref<Array<{ k: string; v: string }>>([])

const loading = ref(false)
const result = ref<PocDebugResult | null>(null)

const renderCapture = (c: PocDebugCapture) => {
  const lines = [`${c.method} ${c.url}`]
  for (const [k, v] of Object.entries(c.headers || {})) lines.push(`${k}: ${v}`)
  if (c.body) lines.push('', c.body)
  if (c.err) {
    lines.push('', `[!] 请求失败: ${c.err}`)
    return lines.join('\n')
  }
  lines.push('', `HTTP ${c.status}`)
  for (const [k, v] of Object.entries(c.resp_headers || {})) lines.push(`${k}: ${v}`)
  lines.push('', c.resp_body || '')
  return lines.join('\n')
}

const run = async () => {
  if (!form.pocName) {
    ElMessage.warning('请选择 POC')
    return
  }
  if (!form.target.trim()) {
    ElMessage.warning('目标不能为空（需带 http:// 或 https://）')
    return
  }
  const ov: Record<string, string> = {}
  for (const o of overrides.value) {
    if (o.k.trim()) ov[o.k.trim()] = o.v
  }
  loading.value = true
  try {
    const res = await pocDebugApi({
      poc_name: form.pocName,
      target: form.target,
      overrides: Object.keys(ov).length ? ov : undefined,
      timeout_s: form.timeoutS
    })
    result.value = res.data
  } catch {
    /* 校验/执行错误文案经拦截器展示 */
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  loadPocs()
})
</script>

<style scoped>
.pd-page {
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
.pd-grid {
  display: grid;
  grid-template-columns: 38fr 62fr;
  gap: 16px;
  align-items: start;
}
.pd-col {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.pd-result {
  min-height: 420px;
}
.field-label {
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
.poc-meta {
  font-size: 12px;
}
.dim {
  color: var(--el-text-color-placeholder);
  font-size: 12px;
}
.ov-row {
  display: flex;
  gap: 6px;
  align-items: center;
}
.pd-params {
  display: flex;
  gap: 10px;
  margin-top: 4px;
}
.pd-param {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.actions {
  margin-top: 4px;
}
.hint {
  font-size: 11px;
  color: var(--el-text-color-placeholder);
  line-height: 1.7;
}
.meta-line {
  display: flex;
  align-items: center;
  gap: 10px;
}
.meta-title {
  font-weight: 600;
}
.note-alert {
  margin-top: 8px;
}
.cap-box {
  margin-top: 8px;
  border: 1px solid var(--el-border-color-lighter);
  border-radius: 4px;
  overflow: hidden;
}
.cap-head {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 8px;
  background: var(--el-fill-color-light);
}
.cap-method {
  font-family: monospace;
  font-weight: 600;
  font-size: 12px;
}
.cap-url {
  font-family: monospace;
  font-size: 12px;
  word-break: break-all;
}
.success-line {
  font-family: monospace;
  font-size: 12px;
  word-break: break-all;
}
.raw-box {
  margin: 0;
  padding: 8px;
  max-height: 260px;
  overflow-y: auto;
  font-family: monospace;
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-all;
}
</style>
