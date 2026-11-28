<template>
  <div class="dict-page">
    <!-- 内置字典（只读，BL-BRUTE-002） -->
    <el-card shadow="never" class="mb">
      <template #header>
        <div class="card-head">
          <span class="head-title">
            内置字典（只读）
            <el-tooltip placement="top" popper-class="help-tip">
              <template #content>
                <div>CLI 内置默认字典（common/config.go 硬编码），随二进制发布，不可修改。</div>
                <div style="margin-top: 6px">用户名按服务区分；密码为全局一份（所有协议共享，{user} 按用户名变形）。</div>
              </template>
              <Icon icon="mdi:help-circle" :size="14" class="help-icon" />
            </el-tooltip>
          </span>
          <el-button size="small" @click="loadBuiltin">刷新</el-button>
        </div>
      </template>
      <el-table :data="builtinRows" size="small" border>
        <el-table-column prop="service" label="服务" width="120">
          <template #default="scope">
            <el-tag size="small" type="info">{{ scope.row.service }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="count" label="用户名条目数" width="110" align="center" />
        <el-table-column label="条目预览" min-width="300">
          <template #default="scope">
            <span class="preview-text">{{ previewJoined(scope.row.entries) }}</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="80" align="center">
          <template #default="scope">
            <el-button link type="primary" size="small" @click="showEntries(`${scope.row.service} 内置用户名`, scope.row.entries)">全部</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-table :data="passwordRows" size="small" border style="margin-top: 8px">
        <el-table-column label="服务" width="120">
          <template #default>
            <el-tag size="small">全部协议</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="count" label="密码条目数" width="110" align="center" />
        <el-table-column label="条目预览" min-width="300">
          <template #default="scope">
            <span class="preview-text">{{ previewJoined(scope.row.entries) }}</span>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="80" align="center">
          <template #default="scope">
            <el-button link type="primary" size="small" @click="showEntries('内置密码字典（全部协议）', scope.row.entries)">全部</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-card>

    <!-- 自定义字典（按项目 CRUD） -->
    <el-card shadow="never">
      <template #header>
        <div class="card-head">
          <span class="head-title">自定义字典（{{ rows.length }} 条）</span>
          <div class="head-actions">
            <el-button size="small" :disabled="!hasProject" @click="load">刷新</el-button>
            <el-button type="primary" size="small" :disabled="!hasProject" @click="openAdd">+ 新建字典</el-button>
          </div>
        </div>
      </template>
      <div v-if="!hasProject" class="warn-text">请先在顶栏选择项目（或在项目管理页新建）——字典按项目隔离。</div>
      <el-table v-else :data="rows" size="small" border>
        <el-table-column prop="id" label="ID" width="60" />
        <el-table-column prop="name" label="名称" min-width="140" show-overflow-tooltip />
        <el-table-column label="服务" width="110" align="center">
          <template #default="scope">
            <el-tag size="small" :type="scope.row.service ? 'warning' : 'success'">{{ scope.row.service || '通用' }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="user_count" label="用户名" width="80" align="center" />
        <el-table-column prop="pass_count" label="密码" width="80" align="center" />
        <el-table-column label="创建时间" width="160" align="center">
          <template #default="scope">{{ fmtTime(scope.row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="170" align="center">
          <template #default="scope">
            <el-button link type="primary" size="small" @click="view(scope.row)">查看</el-button>
            <el-button link type="primary" size="small" @click="openEdit(scope.row)">编辑</el-button>
            <el-button link type="danger" size="small" @click="remove(scope.row)">删除</el-button>
          </template>
        </el-table-column>
      </el-table>
      <div class="hint">
        通用字典：用户名对任务内全部协议生效，密码替换内置密码库。服务专属字典：仅承载用户名、只对该服务的目标生效（其余协议保内置默认）——密码为任务级生效，故专属字典不带密码。
      </div>
    </el-card>

    <!-- 新建/编辑对话框 -->
    <el-dialog v-model="dlgVisible" :title="editId ? '编辑字典' : '新建字典'" width="640px" :close-on-click-modal="false">
      <el-form label-width="88px" size="small">
        <el-form-item label="名称" required>
          <el-input v-model="dlg.name" maxlength="100" placeholder="同项目内唯一（如「数据库专用」「某行业口令」）" />
        </el-form-item>
        <el-form-item label="服务" required>
          <el-select v-model="dlg.service" style="width: 100%">
            <el-option label="通用（全部协议生效）" value="" />
            <el-option v-for="svc in serviceOptions" :key="svc" :label="svc" :value="svc" />
          </el-select>
        </el-form-item>
        <el-form-item label="用户名">
          <div class="ta-head">
            <span class="field-hint">每行一个；空行与 # 注释跳过；上限 5 万条</span>
            <el-upload :auto-upload="false" :show-file-list="false" accept=".txt" :on-change="(f: any) => onFilePicked(f, 'usernames')">
              <el-button size="small" link type="primary">上传 .txt（UTF-8）</el-button>
            </el-upload>
          </div>
          <el-input v-model="dlg.usernames" type="textarea" :rows="7" placeholder="root&#10;admin&#10;{user}" />
        </el-form-item>
        <el-form-item label="密码">
          <div class="ta-head">
            <span class="field-hint">{{ dlg.service ? '服务专属字典仅承载用户名，密码不可填' : '每行一个，支持 {user} 占位符；空 = 不替换密码' }}</span>
            <el-upload v-if="!dlg.service" :auto-upload="false" :show-file-list="false" accept=".txt" :on-change="(f: any) => onFilePicked(f, 'passwords')">
              <el-button size="small" link type="primary">上传 .txt（UTF-8）</el-button>
            </el-upload>
          </div>
          <el-input v-model="dlg.passwords" type="textarea" :rows="7" :disabled="!!dlg.service" placeholder="123456&#10;{user}123" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button size="small" @click="dlgVisible = false">取消</el-button>
        <el-button type="primary" size="small" :loading="saving" @click="save">保存</el-button>
      </template>
    </el-dialog>

    <!-- 条目预览对话框 -->
    <el-dialog v-model="previewVisible" :title="previewTitle" width="560px">
      <div v-for="sec in previewSections" :key="sec.title" class="preview-sec">
        <div class="sec-label">{{ sec.title }}（{{ sec.entries.length }} 条）</div>
        <div class="entries-box">
          <div v-for="(e, i) in sec.entries" :key="i" class="entry-line">{{ e }}</div>
        </div>
      </div>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
// 字典管理页（BL-BRUTE-002）：内置字典只读展示 + 自定义字典按项目 CRUD。
// 字典按项目隔离（随项目级联删除）；管理的是「沉淀复用」的字典，任务表单在
// 控制台「弱口令」子页选择（内置默认 / 指定自定义）。
import { computed, onMounted, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import {
  addDictApi,
  deleteDictApi,
  getBuiltinDictApi,
  getDictApi,
  getDictListApi,
  editDictApi,
  type BuiltinServiceDict,
  type DictRow
} from '@/api/dict'
import { useProjectStore } from '@/store/modules/project'

defineOptions({ name: 'DictList' })

const projectStore = useProjectStore()
const hasProject = computed(() => projectStore.currentProjectId != null)

// 与后端 bruteDictServices 同源的服务键（仅收录插件真正读 Userdict[服务] 的 8 类；
// redis 无用户名语义、mongodb/memcached/netbios/rpc 无凭据循环——不提供，避免静默无效面）
const serviceOptions = ['ftp', 'mssql', 'mysql', 'oracle', 'postgresql', 'rdp', 'smb', 'ssh']

// ---- 内置字典 ----
const builtinRows = ref<Array<BuiltinServiceDict & { count: number }>>([])
const passwordRows = ref<Array<{ count: number; entries: string[] }>>([])
const loadBuiltin = async () => {
  try {
    const res = await getBuiltinDictApi()
    builtinRows.value = (res.data.services || []).map((s) => ({ ...s, count: s.entries.length }))
    passwordRows.value = [{ count: res.data.passwords?.count ?? 0, entries: res.data.passwords?.entries ?? [] }]
  } catch {
    builtinRows.value = []
    passwordRows.value = []
  }
}

// ---- 自定义字典 ----
const rows = ref<DictRow[]>([])
const load = async () => {
  if (!hasProject.value) {
    rows.value = []
    return
  }
  const pid = projectStore.currentProjectId!
  try {
    const res = await getDictListApi(pid)
    if (projectStore.currentProjectId !== pid) return // 切项目竞态守卫
    rows.value = res.data.dicts || []
  } catch {
    if (projectStore.currentProjectId === pid) rows.value = [] // 失败路径同样守卫（reviewer L2）
  }
}

const fmtTime = (ts?: number) => (ts ? new Date(ts * 1000).toLocaleString() : '—')
const previewJoined = (entries: string[]) => (entries.length <= 12 ? entries.join(' · ') : entries.slice(0, 12).join(' · ') + ' …')

// ---- 条目预览（分节：内置字典单节；自定义字典用户名/密码两节，reviewer L4）----
const previewVisible = ref(false)
const previewTitle = ref('')
const previewSections = ref<Array<{ title: string; entries: string[] }>>([])
const showSections = (title: string, sections: Array<{ title: string; entries: string[] }>) => {
  previewTitle.value = title
  previewSections.value = sections
  previewVisible.value = true
}
const showEntries = (title: string, entries: string[]) => showSections(title, [{ title: '条目', entries }])

// ---- 新建/编辑 ----
const dlgVisible = ref(false)
const saving = ref(false)
const editId = ref<number | null>(null)
const dlg = ref({ name: '', service: '', usernames: '', passwords: '' })
const openAdd = () => {
  editId.value = null
  dlg.value = { name: '', service: '', usernames: '', passwords: '' }
  dlgVisible.value = true
}
const openEdit = async (row: DictRow) => {
  try {
    const res = await getDictApi(row.id, projectStore.currentProjectId!)
    const d = res.data.dict
    editId.value = d.id
    dlg.value = { name: d.name, service: d.service, usernames: (d.usernames || []).join('\n'), passwords: (d.passwords || []).join('\n') }
    dlgVisible.value = true
  } catch {
    ElMessage.error('字典读取失败（可能已被删除或属于其他项目）')
  }
}
const view = async (row: DictRow) => {
  try {
    const res = await getDictApi(row.id, projectStore.currentProjectId!)
    const d = res.data.dict
    const sections: Array<{ title: string; entries: string[] }> = []
    if (d.usernames?.length) sections.push({ title: '用户名', entries: d.usernames })
    if (d.passwords?.length) sections.push({ title: '密码', entries: d.passwords })
    showSections(d.name, sections)
  } catch {
    ElMessage.error('字典读取失败')
  }
}
const save = async () => {
  if (!dlg.value.name.trim()) {
    ElMessage.warning('名称不能为空')
    return
  }
  if (!dlg.value.usernames.trim() && !dlg.value.passwords.trim()) {
    ElMessage.warning('用户名与密码清单不能同时为空')
    return
  }
  saving.value = true
  try {
    const pid = projectStore.currentProjectId!
    if (editId.value) {
      await editDictApi({ id: editId.value, project_id: pid, name: dlg.value.name, service: dlg.value.service, usernames: dlg.value.usernames, passwords: dlg.value.passwords })
      ElMessage.success('已保存')
    } else {
      await addDictApi({ project_id: pid, name: dlg.value.name, service: dlg.value.service, usernames: dlg.value.usernames, passwords: dlg.value.passwords })
      ElMessage.success('已创建')
    }
    dlgVisible.value = false
    load()
  } catch {
    /* 错误详情由后端 400 文案经全局拦截器展示 */
  } finally {
    saving.value = false
  }
}
const remove = async (row: DictRow) => {
  try {
    await ElMessageBox.confirm(`删除字典「${row.name}」？历史任务引用该字典的记录不受影响，但无法按原参数重放。`, '删除确认', { type: 'warning' })
  } catch {
    return
  }
  try {
    await deleteDictApi(row.id, projectStore.currentProjectId!)
    ElMessage.success('已删除')
    load()
  } catch {
    /* 错误详情由全局拦截器展示 */
  }
}

// 上传 .txt 填充对应 textarea（浏览器端读文本，UTF-8；解析规则由后端统一执行）
const onFilePicked = async (file: { raw?: File }, target: 'usernames' | 'passwords') => {
  if (!file.raw) return
  try {
    const text = await file.raw.text()
    dlg.value[target] = text
  } catch {
    ElMessage.error('文件读取失败')
  }
}

watch(
  () => projectStore.currentProjectId,
  (nv, ov) => {
    if (nv === ov) return
    dlgVisible.value = false // 编辑对话框归属旧项目上下文，切项目一并关闭（reviewer L4）
    editId.value = null
    previewVisible.value = false
    rows.value = []
    load()
  }
)

onMounted(() => {
  loadBuiltin()
  load()
})
</script>

<style scoped>
.dict-page {
  padding: 10px;
}
.mb {
  margin-bottom: 10px;
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.head-title {
  display: flex;
  align-items: center;
  gap: 6px;
  font-weight: 600;
  font-size: 14px;
}
.head-actions {
  display: flex;
  gap: 8px;
}
.help-icon {
  color: var(--el-text-color-placeholder);
  cursor: help;
}
.preview-text {
  font-size: 12px;
  color: var(--el-text-color-secondary);
  word-break: break-all;
}
.warn-text {
  font-size: 12px;
  color: var(--el-color-danger);
  margin-bottom: 8px;
}
.hint {
  margin-top: 8px;
  font-size: 11px;
  color: var(--el-text-color-placeholder);
  line-height: 1.7;
}
.ta-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
}
.field-hint {
  font-size: 11px;
  color: var(--el-text-color-placeholder);
}
.preview-sec {
  margin-bottom: 8px;
}
.sec-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--el-text-color-secondary);
  margin-bottom: 4px;
}
.entries-box {
  max-height: 380px;
  overflow-y: auto;
  font-family: monospace;
  font-size: 12px;
}
.entry-line {
  padding: 1px 0;
  border-bottom: 1px dashed var(--el-border-color-lighter);
}
</style>
