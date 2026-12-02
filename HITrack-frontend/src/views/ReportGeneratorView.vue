<template>
  <v-container class="report-generator">
    <h1 class="text-h4 mb-4 font-weight-black">Report Generator</h1>
    <v-card class="mb-4">
      <v-card-text>
        <v-radio-group v-model="scope" label="Report source" inline hide-details class="mb-4">
          <v-radio label="Images" value="images" />
          <v-radio label="Release" value="release" />
          <v-radio label="Cluster" value="cluster" />
        </v-radio-group>

        <v-select
          v-if="scope === 'release'"
          v-model="selectedRelease"
          :items="releases"
          :loading="loadingReleases"
          item-title="name"
          item-value="uuid"
          label="Select release"
          variant="outlined"
          clearable
        />
        <v-select
          v-else-if="scope === 'cluster'"
          v-model="selectedCluster"
          :items="clusters"
          :loading="loadingClusters"
          item-title="name"
          item-value="uuid"
          label="Select cluster"
          variant="outlined"
          clearable
        />
        <template v-else>
          <v-text-field
            v-model="search"
            label="Search images"
            prepend-inner-icon="mdi-magnify"
            variant="outlined"
            clearable
          />
          <v-data-table-server
            v-model="selectedImages"
            v-model:page="page"
            v-model:items-per-page="itemsPerPage"
            v-model:sort-by="sortBy"
            :headers="headers"
            :items="images"
            :items-length="totalItems"
            :items-per-page-options="[10, 20, 50, 100]"
            :loading="loadingImages"
            item-value="uuid"
            show-select
            select-strategy="page"
            hover
          >
            <template #item.name="{ item }">
              <router-link :to="{ name: 'image-detail', params: { uuid: item.uuid } }">{{ item.name }}</router-link>
            </template>
            <template #item.scan_status="{ item }">
              {{ scanLabels[item.scan_status] || item.scan_status }}
            </template>
            <template #item.updated_at="{ item }">{{ $formatDate(item.updated_at) }}</template>
          </v-data-table-server>
        </template>
      </v-card-text>
    </v-card>

    <v-card>
      <v-card-text>
        <div v-if="scope === 'images'" class="mb-2">{{ selectedImages.length }} images selected</div>
        <div v-if="loadingCoverage" role="status" class="mb-3">Checking scan coverage…</div>
        <v-alert v-else-if="coverageError" type="warning" variant="tonal" class="mb-3">
          Scan coverage could not be loaded.
          <v-btn variant="text" @click="checkCoverage(selection)">Retry</v-btn>
        </v-alert>
        <template v-else-if="coverage">
          <div class="text-subtitle-1 font-weight-medium">Scan coverage</div>
          <div class="d-flex flex-wrap ga-2 mb-4" aria-label="Scan coverage">
            <v-chip variant="outlined">{{ coverage.total }} total</v-chip>
            <v-chip color="success" variant="tonal">{{ coverage.clean }} clean</v-chip>
            <v-chip variant="tonal">{{ coverage.with_findings }} with findings</v-chip>
            <v-chip color="error" variant="tonal">{{ coverage.failed }} failed</v-chip>
            <v-chip variant="tonal">{{ coverage.unscanned }} unscanned</v-chip>
            <v-chip v-if="coverage.pending" variant="tonal">{{ coverage.pending }} queued or scanning</v-chip>
            <v-chip v-if="coverage.unknown" variant="tonal">{{ coverage.unknown }} unknown</v-chip>
          </div>
        </template>
        <v-btn
          color="primary"
          :disabled="!selection || loadingCoverage || !coverage?.total"
          :loading="generating"
          @click="generateReport"
        >
          Generate report
        </v-btn>
        <v-btn v-if="readyReport" class="ml-2" variant="tonal" @click="downloadReport">
          Download Excel report
        </v-btn>
        <p v-if="generating" role="status" class="mt-2">Preparing the workbook…</p>
      </v-card-text>
    </v-card>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import type { DataTableSortItem } from 'vuetify'
import api from '../plugins/axios'
import { notificationService } from '../plugins/notifications'
import type { Image, PaginatedResponse } from '../types/interfaces'

type Scope = 'images' | 'release' | 'cluster'
type Selection = { image_uuids: string[] } | { release_uuid: string } | { cluster_uuid: string }
type NamedItem = { uuid: string; name: string }
type ReportJob = { uuid: string; status: string; filename: string }
type Coverage = { total: number; clean: number; with_findings: number; failed: number; unscanned: number; pending: number; unknown: number }

const scope = ref<Scope>('images')
const images = ref<Image[]>([])
const selectedImages = ref<string[]>([])
const selectedRelease = ref<string | null>(null)
const selectedCluster = ref<string | null>(null)
const releases = ref<NamedItem[]>([])
const clusters = ref<NamedItem[]>([])
const loadingImages = ref(false)
const loadingReleases = ref(false)
const loadingClusters = ref(false)
const search = ref<string | null>('')
const query = ref('')
const page = ref(1)
const itemsPerPage = ref(10)
const totalItems = ref(0)
const sortBy = ref<DataTableSortItem[]>([{ key: 'updated_at', order: 'desc' }])
const coverage = ref<Coverage | null>(null)
const loadingCoverage = ref(false)
const coverageError = ref(false)
const generating = ref(false)
const readyReport = ref<{ uuid: string; filename: string } | null>(null)

const headers = [
  { title: 'Name', key: 'name' },
  { title: 'Scan status', key: 'scan_status', sortable: false },
  { title: 'Findings', key: 'findings' },
  { title: 'Components', key: 'components_count' },
  { title: 'Updated', key: 'updated_at' },
]
const scanLabels: Record<string, string> = {
  success: 'Successful', error: 'Failed', pending: 'Queued', in_process: 'Scanning', none: 'Unscanned',
}

const selection = computed<Selection | null>(() => {
  if (scope.value === 'release') return selectedRelease.value ? { release_uuid: selectedRelease.value } : null
  if (scope.value === 'cluster') return selectedCluster.value ? { cluster_uuid: selectedCluster.value } : null
  return selectedImages.value.length ? { image_uuids: [...selectedImages.value] } : null
})

let coverageRequest: AbortController | undefined
let imageRequest: AbortController | undefined
const reportRequest = new AbortController()

async function checkCoverage(source: Selection | null) {
  coverageRequest?.abort()
  coverage.value = null
  coverageError.value = false
  loadingCoverage.value = !!source
  if (!source) return

  const controller = new AbortController()
  coverageRequest = controller
  try {
    const response = await api.post<Coverage>('reports/coverage/', source, { signal: controller.signal })
    if (!controller.signal.aborted) coverage.value = response.data
  } catch {
    if (!controller.signal.aborted) coverageError.value = true
  } finally {
    if (!controller.signal.aborted) loadingCoverage.value = false
  }
}
watch(selection, checkCoverage)

watch(search, (value, _, onCleanup) => {
  const timer = window.setTimeout(() => {
    page.value = 1
    query.value = value?.trim() || ''
  }, 250)
  onCleanup(() => window.clearTimeout(timer))
})

watch([page, itemsPerPage, sortBy, query], async () => {
  imageRequest?.abort()
  const controller = new AbortController()
  imageRequest = controller
  loadingImages.value = true
  try {
    const response = await api.get<PaginatedResponse<Image>>('images/', {
      signal: controller.signal,
      params: {
        page: page.value,
        page_size: itemsPerPage.value,
        search: query.value || undefined,
        ordering: sortBy.value.map(({ key, order }) => `${order === 'desc' ? '-' : ''}${key}`).join(',') || '-updated_at',
      },
    })
    if (controller.signal.aborted) return
    images.value = response.data.results
    totalItems.value = response.data.count
  } catch {
    if (!controller.signal.aborted) notificationService.error('Failed to load images')
  } finally {
    if (!controller.signal.aborted) loadingImages.value = false
  }
}, { immediate: true })

async function loadReportSource(source: 'releases' | 'clusters') {
  const [items, loading] = source === 'releases' ? [releases, loadingReleases] : [clusters, loadingClusters]
  loading.value = true
  try {
    const response = await api.get<NamedItem[]>(`${source}/names/`, { signal: reportRequest.signal })
    items.value = response.data
  } catch {
    if (!reportRequest.signal.aborted) notificationService.error(`Failed to load ${source}`)
  } finally {
    loading.value = false
  }
}
onMounted(() => {
  void loadReportSource('releases')
  void loadReportSource('clusters')
  void restoreLatestReport()
})

async function restoreLatestReport() {
  let resumed = false
  try {
    const { data: job } = await api.get<ReportJob | null>('reports/jobs/', { signal: reportRequest.signal })
    if (!job || generating.value) return
    if (job.status === 'ready') readyReport.value = job
    else if (job.status === 'pending') {
      resumed = true
      generating.value = true
      await waitForReport(job.uuid)
    }
  } catch {
    if (resumed && !reportRequest.signal.aborted) reportError()
  } finally {
    if (resumed) generating.value = false
  }
}

async function waitForReport(uuid: string) {
  const deadline = Date.now() + 16 * 60 * 1000
  let delay = 2000
  while (Date.now() < deadline) {
    reportRequest.signal.throwIfAborted()
    const { data: report } = await api.get<ReportJob>(`reports/jobs/${uuid}/`, { signal: reportRequest.signal })
    if (report.status === 'ready') {
      readyReport.value = { uuid, filename: report.filename }
      return
    }
    if (report.status === 'failed') throw new Error('Report failed')
    await new Promise(resolve => window.setTimeout(resolve, delay))
    delay = Math.min(delay * 2, 8000)
  }
  throw new Error('Report timed out')
}

function reportError() {
  notificationService.error('Could not prepare the report. Try again or check Task Management.')
}

async function generateReport() {
  const source = selection.value
  if (!source || generating.value) return
  readyReport.value = null
  generating.value = true
  try {
    const { data: job } = await api.post<ReportJob>('reports/jobs/', source, { signal: reportRequest.signal })
    await waitForReport(job.uuid)
  } catch {
    if (!reportRequest.signal.aborted) reportError()
  } finally {
    generating.value = false
  }
}

async function downloadReport() {
  const report = readyReport.value
  if (!report) return
  try {
    const { data } = await api.get<Blob>(`reports/jobs/${report.uuid}/download/`, {
      responseType: 'blob', signal: reportRequest.signal,
    })
    const url = URL.createObjectURL(data)
    const link = document.createElement('a')
    link.href = url
    link.download = report.filename
    document.body.appendChild(link)
    link.click()
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  } catch {
    if (!reportRequest.signal.aborted) notificationService.error('Could not download the report. Try generating it again.')
  }
}

onUnmounted(() => {
  coverageRequest?.abort()
  imageRequest?.abort()
  reportRequest.abort()
})
</script>
