// ConvertFly JavaScript SDK
// Zero-dependency client for the ConvertFly v1 API (Node >= 18, native fetch).

import { createHmac, timingSafeEqual } from 'node:crypto'
import { readFile, stat } from 'node:fs/promises'
import { basename, extname } from 'node:path'

const DEFAULT_BASE_URL = 'https://convertfly.io/api/v1'

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type TaskStatus = 'waiting' | 'processing' | 'finished' | 'error'
export type JobStatus = 'waiting' | 'processing' | 'finished' | 'error'

export interface Task {
  id: string
  job_id?: string
  operation: string
  name: string | null
  status: TaskStatus
  message: string | null
  code: string | null
  percent: number
  depends_on_tasks: string[]
  payload: Record<string, unknown>
  result: any
  error: string | null
  engine: string | null
  engine_version: string | null
  credits_used: number
  started_at: string | null
  ended_at: string | null
  created_at: string
}

export interface Job {
  id: string
  status: JobStatus
  tag: string | null
  created_at: string
  started_at: string | null
  ended_at: string | null
  updated_at: string
  expires_at: string | null
  tasks: Task[]
}

export interface TaskDefinition {
  operation: string
  name?: string
  input?: string | string[]
  depends_on_task_names?: string[]
  [key: string]: unknown
}

export interface CreateJobParams {
  tasks: Record<string, TaskDefinition> | TaskDefinition[]
  tag?: string
  webhook_url?: string
}

export interface ListJobsParams {
  tag?: string
  status?: JobStatus
  page?: number
  per_page?: number
}

export interface ListTasksParams {
  job_id?: string
  status?: TaskStatus
  operation?: string
  page?: number
  per_page?: number
}

export interface Paginated<T> {
  data: T[]
  links: { first: string; last: string; prev: string | null; next: string | null }
  meta: { current_page: number; per_page: number; total: number }
}

export interface WaitOptions {
  /** Maximum total wait in milliseconds (default 300000 = 5 minutes) */
  timeout?: number
  /** Delay between polls in milliseconds (default 1000) */
  pollInterval?: number
}

export interface ConvertOptions {
  /** Target format, e.g. "pdf" */
  to: string
  /** Source format; auto-detected from the filename when omitted */
  from?: string
  /** Filename (required when passing a Buffer, optional for paths) */
  filename?: string
  /** Conversion options forwarded to the convert task (quality, density, ...) */
  options?: Record<string, unknown>
  /** Maximum total wait in milliseconds (default 300000) */
  timeout?: number
}

export interface ConvertResult {
  /** Temporary download URL of the converted file (24h) */
  url: string
  /** Output filename */
  filename: string
  /** Output size in bytes */
  size: number
  /** The finished job */
  job: Job
}

export interface ConvertFlyConfig {
  apiKey: string
  /** Override the API base URL (default https://convertfly.io/api/v1) */
  baseUrl?: string
  /** Custom fetch implementation (default globalThis.fetch) */
  fetch?: typeof fetch
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class ConvertFlyError extends Error {
  /** HTTP status code (0 for client-side errors) */
  status: number
  /** Machine-readable error code when the API provides one */
  code: string | null
  /** Raw response body */
  body: unknown

  constructor(message: string, status: number, code: string | null = null, body: unknown = null) {
    super(message)
    this.name = 'ConvertFlyError'
    this.status = status
    this.code = code
    this.body = body
  }
}

function toError(status: number, body: any): ConvertFlyError {
  // The API uses two error shapes:
  //   { code, message }            (most endpoints)
  //   { error: "message" }         (auth layer, webhooks endpoints)
  // and the documented { error: { code, message } } envelope.
  let message = `HTTP ${status}`
  let code: string | null = null
  if (body && typeof body === 'object') {
    if (typeof body.error === 'string') {
      message = body.error
    } else if (body.error && typeof body.error === 'object') {
      message = body.error.message ?? message
      code = body.error.code ?? null
    } else if (typeof body.message === 'string') {
      message = body.message
      code = typeof body.code === 'string' ? body.code : null
    }
  }
  return new ConvertFlyError(message, status, code, body)
}

// ---------------------------------------------------------------------------
// Webhook signature verification
// ---------------------------------------------------------------------------

/**
 * Compute a ConvertFly webhook signature: `v1=` + HMAC-SHA256 hex digest of
 * `${timestamp}.${body}` keyed with the webhook signing secret.
 */
export function signWebhook(body: string, secret: string, timestamp: number): string {
  const hmac = createHmac('sha256', secret)
  hmac.update(`${timestamp}.${body}`)
  return `v1=${hmac.digest('hex')}`
}

/**
 * Verify a webhook delivery.
 *
 * @param body Raw request body (exact bytes as received, before JSON parsing)
 * @param signature Value of the X-ConvertFly-Signature header (format v1=hex)
 * @param timestamp Value of the X-ConvertFly-Timestamp header (Unix seconds)
 * @param secret The webhook signing secret (whsec_...)
 * @param toleranceSeconds Maximum allowed clock skew (default 300 = 5 minutes)
 */
export function verifyWebhook(
  body: string | Buffer,
  signature: string,
  timestamp: number | string,
  secret: string,
  toleranceSeconds = 300
): boolean {
  const ts = typeof timestamp === 'string' ? Number.parseInt(timestamp, 10) : timestamp
  if (!Number.isFinite(ts)) return false

  if (Number.isFinite(toleranceSeconds)) {
    const now = Math.floor(Date.now() / 1000)
    if (Math.abs(now - ts) > toleranceSeconds) return false
  }

  const raw = typeof body === 'string' ? body : body.toString('utf8')
  const expected = signWebhook(raw, secret, ts)

  const a = Buffer.from(expected)
  const b = Buffer.from(signature)
  if (a.length !== b.length) {
    // Constant-time even on length mismatch
    timingSafeEqual(a, a)
    return false
  }
  return timingSafeEqual(a, b)
}

// ---------------------------------------------------------------------------
// MIME type guessing (minimal, for upload-confirm)
// ---------------------------------------------------------------------------

const MIME_TYPES: Record<string, string> = {
  pdf: 'application/pdf',
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  gif: 'image/gif',
  webp: 'image/webp',
  avif: 'image/avif',
  svg: 'image/svg+xml',
  tiff: 'image/tiff',
  bmp: 'image/bmp',
  heic: 'image/heic',
  mp4: 'video/mp4',
  webm: 'video/webm',
  mov: 'video/quicktime',
  mkv: 'video/x-matroska',
  mp3: 'audio/mpeg',
  wav: 'audio/wav',
  ogg: 'audio/ogg',
  flac: 'audio/flac',
  txt: 'text/plain',
  md: 'text/markdown',
  html: 'text/html',
  csv: 'text/csv',
  json: 'application/json',
  xml: 'application/xml',
  zip: 'application/zip',
  doc: 'application/msword',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xls: 'application/vnd.ms-excel',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  ppt: 'application/vnd.ms-powerpoint',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  odt: 'application/vnd.oasis.opendocument.text',
  ods: 'application/vnd.oasis.opendocument.spreadsheet',
  odp: 'application/vnd.oasis.opendocument.presentation',
  rtf: 'application/rtf',
  epub: 'application/epub+zip',
}

function guessMimeType(filename: string): string {
  const ext = extname(filename).slice(1).toLowerCase()
  return MIME_TYPES[ext] ?? 'application/octet-stream'
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

// ---------------------------------------------------------------------------
// Resources
// ---------------------------------------------------------------------------

export class JobsResource {
  constructor(private client: ConvertFly) {}

  /** POST /jobs */
  create(params: CreateJobParams): Promise<Job> {
    return this.client.request<Job>('POST', '/jobs', { body: params })
  }

  /** GET /jobs/{id} */
  get(id: string): Promise<Job> {
    return this.client.request<Job>('GET', `/jobs/${encodeURIComponent(id)}`)
  }

  /** GET /jobs */
  list(params: ListJobsParams = {}): Promise<Paginated<Job>> {
    return this.client.request<Paginated<Job>>('GET', '/jobs', { query: { ...params } })
  }

  /** DELETE /jobs/{id} */
  async delete(id: string): Promise<void> {
    await this.client.request<void>('DELETE', `/jobs/${encodeURIComponent(id)}`)
  }

  /**
   * Wait for a job to reach a terminal state (finished or error).
   * Uses the server-side long-polling endpoint GET /jobs/{id}/wait
   * (each call blocks up to ~28s) and retries until the timeout elapses.
   */
  async wait(id: string, options: WaitOptions = {}): Promise<Job> {
    const timeout = options.timeout ?? 300_000
    const pollInterval = options.pollInterval ?? 1000
    const deadline = Date.now() + timeout

    for (;;) {
      const { status, data } = await this.client.requestRaw<Job>(
        'GET',
        `/jobs/${encodeURIComponent(id)}/wait`
      )
      if (status === 200) return data
      // 202: still processing after the server-side wait window
      if (Date.now() >= deadline) {
        throw new ConvertFlyError(
          `Timed out after ${timeout}ms waiting for job ${id} (last status: ${data?.status ?? 'unknown'})`,
          0,
          'WAIT_TIMEOUT',
          data
        )
      }
      await sleep(pollInterval)
    }
  }
}

export class TasksResource {
  constructor(private client: ConvertFly) {}

  /** GET /tasks/{id} */
  get(id: string): Promise<Task> {
    return this.client.request<Task>('GET', `/tasks/${encodeURIComponent(id)}`)
  }

  /** GET /tasks */
  list(params: ListTasksParams = {}): Promise<Paginated<Task>> {
    return this.client.request<Paginated<Task>>('GET', '/tasks', { query: { ...params } })
  }

  /** POST /tasks/{id}/cancel */
  cancel(id: string): Promise<Task> {
    return this.client.request<Task>('POST', `/tasks/${encodeURIComponent(id)}/cancel`)
  }

  /** POST /tasks/{id}/retry */
  retry(id: string): Promise<Task> {
    return this.client.request<Task>('POST', `/tasks/${encodeURIComponent(id)}/retry`)
  }

  /** POST /tasks/{id}/upload-confirm */
  confirmUpload(
    id: string,
    params: { s3_key: string; filename: string; mime_type: string; file_size: number }
  ): Promise<unknown> {
    return this.client.request('POST', `/tasks/${encodeURIComponent(id)}/upload-confirm`, {
      body: params,
    })
  }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

export class ConvertFly {
  readonly jobs: JobsResource
  readonly tasks: TasksResource

  private apiKey: string
  private baseUrl: string
  private fetchImpl: typeof fetch

  constructor(config: ConvertFlyConfig) {
    if (!config?.apiKey) {
      throw new ConvertFlyError('Missing apiKey. Pass new ConvertFly({ apiKey: "cvfly_sk_..." })', 0)
    }
    this.apiKey = config.apiKey
    this.baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/$/, '')
    this.fetchImpl = config.fetch ?? fetch
    this.jobs = new JobsResource(this)
    this.tasks = new TasksResource(this)
  }

  // -------------------------------------------------------------------------
  // Low-level HTTP
  // -------------------------------------------------------------------------

  async requestRaw<T>(
    method: string,
    path: string,
    opts: { body?: unknown; query?: Record<string, unknown> } = {}
  ): Promise<{ status: number; data: T; headers: Headers }> {
    let url = this.baseUrl + path
    if (opts.query) {
      const qs = new URLSearchParams()
      for (const [k, v] of Object.entries(opts.query)) {
        if (v !== undefined && v !== null) qs.set(k, String(v))
      }
      const s = qs.toString()
      if (s) url += `?${s}`
    }

    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.apiKey}`,
      Accept: 'application/json',
    }
    let body: string | undefined
    if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json'
      body = JSON.stringify(opts.body)
    }

    const res = await this.fetchImpl(url, { method, headers, body })
    let data: any = null
    if (res.status !== 204) {
      const text = await res.text()
      if (text) {
        try {
          data = JSON.parse(text)
        } catch {
          data = text
        }
      }
    }

    if (!res.ok && res.status !== 202) {
      throw toError(res.status, data)
    }
    return { status: res.status, data: data as T, headers: res.headers }
  }

  async request<T>(
    method: string,
    path: string,
    opts: { body?: unknown; query?: Record<string, unknown> } = {}
  ): Promise<T> {
    const { data } = await this.requestRaw<T>(method, path, opts)
    return data
  }

  // -------------------------------------------------------------------------
  // High-level helpers
  // -------------------------------------------------------------------------

  /** GET /operations (public) */
  operations(): Promise<{ data: Array<Record<string, unknown>> }> {
    return this.request('GET', '/operations')
  }

  /**
   * Convert a local file (path or Buffer) and return the output download URL.
   *
   * Creates an import/upload + convert + export/url job, uploads the file to
   * the presigned URL, confirms the upload, waits for the job to finish and
   * returns the temporary download URL (valid 24 hours).
   */
  async convert(input: string | Buffer | Uint8Array, opts: ConvertOptions): Promise<ConvertResult> {
    if (!opts?.to) {
      throw new ConvertFlyError('Missing "to" option (target format, e.g. { to: "pdf" })', 0)
    }

    // ---- Read the input ----------------------------------------------------
    let bytes: Buffer
    let filename: string
    if (typeof input === 'string') {
      await stat(input) // throws early with a clear ENOENT
      bytes = await readFile(input)
      filename = opts.filename ?? basename(input)
    } else {
      if (!opts.filename) {
        throw new ConvertFlyError('The "filename" option is required when passing a Buffer', 0)
      }
      bytes = Buffer.isBuffer(input) ? input : Buffer.from(input)
      filename = opts.filename
    }

    const inputFormat = opts.from ?? (extname(filename).slice(1).toLowerCase() || undefined)

    // ---- Create the job ----------------------------------------------------
    const convertTask: TaskDefinition = {
      operation: 'convert',
      input: 'import-1',
      output_format: opts.to,
    }
    if (inputFormat) convertTask.input_format = inputFormat
    if (opts.options) convertTask.options = opts.options

    const job = await this.jobs.create({
      tasks: {
        'import-1': { operation: 'import/upload', filename },
        'convert-1': convertTask,
        'export-1': { operation: 'export/url', input: 'convert-1' },
      },
    })

    // ---- Upload to the presigned URL --------------------------------------
    const importTask = job.tasks.find((t) => t.operation === 'import/upload')
    const upload = importTask?.result?.upload
    if (!importTask || !upload?.url || !upload?.s3_key) {
      throw new ConvertFlyError(
        'Job created but no presigned upload URL was returned by the import/upload task',
        0,
        'NO_UPLOAD_URL',
        job
      )
    }
    if (upload.max_size && bytes.length > upload.max_size) {
      throw new ConvertFlyError(
        `File is ${bytes.length} bytes but the plan limit is ${upload.max_size} bytes`,
        0,
        'FILE_TOO_LARGE'
      )
    }

    const putRes = await this.fetchImpl(upload.url, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: new Uint8Array(bytes),
    })
    if (!putRes.ok) {
      throw new ConvertFlyError(
        `Upload to presigned URL failed with HTTP ${putRes.status}`,
        putRes.status,
        'UPLOAD_FAILED'
      )
    }

    // ---- Confirm the upload ------------------------------------------------
    await this.tasks.confirmUpload(importTask.id, {
      s3_key: upload.s3_key,
      filename,
      mime_type: guessMimeType(filename),
      file_size: bytes.length,
    })

    return this.waitForOutput(job.id, opts.timeout)
  }

  /**
   * Convert a file that is already online and return the output download URL.
   *
   * Creates an import/url + convert + export/url job: nothing is uploaded from
   * this machine, ConvertFly fetches the file itself.
   */
  async convertUrl(sourceUrl: string, opts: ConvertOptions): Promise<ConvertResult> {
    if (!opts?.to) {
      throw new ConvertFlyError('Missing "to" option (target format, e.g. { to: "pdf" })', 0)
    }
    const importTask: TaskDefinition = { operation: 'import/url', url: sourceUrl }
    if (opts.filename) importTask.filename = opts.filename
    const convertTask: TaskDefinition = { operation: 'convert', input: 'import-1', output_format: opts.to }
    if (opts.from) convertTask.input_format = opts.from
    if (opts.options) convertTask.options = opts.options

    const job = await this.jobs.create({
      tasks: {
        'import-1': importTask,
        'convert-1': convertTask,
        'export-1': { operation: 'export/url', input: 'convert-1' },
      },
    })
    return this.waitForOutput(job.id, opts.timeout)
  }

  /** Wait for a job and return its first exported file. */
  private async waitForOutput(jobId: string, timeout?: number): Promise<ConvertResult> {
    const finished = await this.jobs.wait(jobId, { timeout: timeout ?? 300_000 })

    if (finished.status === 'error') {
      const failed = finished.tasks.find((t) => t.status === 'error')
      throw new ConvertFlyError(
        `Conversion failed: ${failed?.error ?? failed?.message ?? 'unknown error'}`,
        0,
        failed?.code ?? 'JOB_FAILED',
        finished
      )
    }

    const exportTask = finished.tasks.find((t) => t.operation === 'export/url')
    const file = exportTask?.result?.files?.[0]
    if (!file?.url) {
      throw new ConvertFlyError('Job finished but no export URL was produced', 0, 'NO_OUTPUT', finished)
    }

    return { url: file.url, filename: file.filename, size: file.size, job: finished }
  }

  /**
   * Verify a webhook delivery signature (see also the standalone
   * verifyWebhook export, which does not require a client instance).
   */
  verifyWebhook(
    body: string | Buffer,
    signature: string,
    timestamp: number | string,
    secret: string,
    toleranceSeconds = 300
  ): boolean {
    return verifyWebhook(body, signature, timestamp, secret, toleranceSeconds)
  }
}

export default ConvertFly
