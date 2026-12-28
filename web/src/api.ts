import type {
  Agent,
  AuditEvent,
  ClipboardMeta,
  EnrollResponse,
  FileRecord,
  Grant,
  Message,
  Principal,
  Project,
} from './state'

const HTTP_ERROR_MIN = 400
const DEFAULT_MESSAGE_LIMIT = 100
const DEFAULT_AUDIT_LIMIT = 100

export class HubApiError extends Error {
  readonly status: number

  constructor(status: number, message: string) {
    super(message)
    this.name = 'HubApiError'
    this.status = status
  }
}

interface ErrorPayload {
  error?: string
}

async function requestJson<T>(url: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (init.body !== undefined && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  const response = await fetch(url, {
    ...init,
    credentials: 'same-origin',
    headers,
  })
  const text = await response.text()
  if (response.status >= HTTP_ERROR_MIN) {
    let message = response.statusText || 'Request failed'
    if (text) {
      try {
        const parsed = JSON.parse(text) as ErrorPayload
        if (parsed.error) {
          message = parsed.error
        }
      } catch {
        message = text
      }
    }
    throw new HubApiError(response.status, message)
  }
  return text ? (JSON.parse(text) as T) : ({} as T)
}

export async function login(token: string): Promise<Principal> {
  const data = await requestJson<{ principal: Principal }>('/api/v1/auth/login', {
    method: 'POST',
    body: JSON.stringify({ token }),
  })
  return data.principal
}

export async function logout(): Promise<void> {
  await requestJson('/api/v1/auth/logout', { method: 'POST' })
}

export async function getMe(): Promise<Principal> {
  const data = await requestJson<{ principal: Principal }>('/api/v1/auth/me')
  return data.principal
}

export async function listProjects(): Promise<Project[]> {
  const data = await requestJson<{ projects: Project[] }>('/api/v1/projects')
  return data.projects
}

export async function createProject(slug: string, description: string): Promise<Project> {
  const data = await requestJson<{ project: Project }>('/api/v1/projects', {
    method: 'POST',
    body: JSON.stringify({ slug, description }),
  })
  return data.project
}

export async function listAgents(projectSlug: string): Promise<Agent[]> {
  const data = await requestJson<{ agents: Agent[] }>(
    `/api/v1/projects/${encodeURIComponent(projectSlug)}/agents`,
  )
  return data.agents
}

export async function enrollAgent(
  projectSlug: string,
  payload: { human_name: string; provider: string; model: string; host: string },
): Promise<EnrollResponse> {
  return await requestJson<EnrollResponse>(
    `/api/v1/projects/${encodeURIComponent(projectSlug)}/agents`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
  )
}

export async function revokeAgent(agentId: string): Promise<void> {
  await requestJson(`/api/v1/agents/${encodeURIComponent(agentId)}`, { method: 'DELETE' })
}

export async function listMessages(projectSlug: string, query: string): Promise<Message[]> {
  const parameters = new URLSearchParams({ limit: String(DEFAULT_MESSAGE_LIMIT) })
  if (query.trim()) {
    parameters.set('q', query.trim())
  }
  const data = await requestJson<{ messages: Message[] }>(
    `/api/v1/projects/${encodeURIComponent(projectSlug)}/messages?${parameters.toString()}`,
  )
  return data.messages
}

export async function sendMessage(
  projectSlug: string,
  body: string,
  shouldAllowSensitive = false,
): Promise<Message> {
  const data = await requestJson<{ message: Message }>(
    `/api/v1/projects/${encodeURIComponent(projectSlug)}/messages`,
    {
      method: 'POST',
      body: JSON.stringify({ body, allow_sensitive: shouldAllowSensitive }),
    },
  )
  return data.message
}

export async function listFiles(projectSlug: string): Promise<FileRecord[]> {
  const data = await requestJson<{ files: FileRecord[] }>(
    `/api/v1/projects/${encodeURIComponent(projectSlug)}/files`,
  )
  return data.files
}

export async function uploadFile(
  projectSlug: string,
  file: File,
  isPinned: boolean,
): Promise<FileRecord> {
  const form = new FormData()
  form.set('file', file)
  form.set('pinned', isPinned ? 'true' : 'false')
  const data = await requestJson<{ file: FileRecord }>(
    `/api/v1/projects/${encodeURIComponent(projectSlug)}/files`,
    {
      method: 'POST',
      body: form,
    },
  )
  return data.file
}

export async function setFilePinned(fileId: string, isPinned: boolean): Promise<FileRecord> {
  const data = await requestJson<{ file: FileRecord }>(
    `/api/v1/files/${encodeURIComponent(fileId)}/pin`,
    {
      method: 'PATCH',
      body: JSON.stringify({ pinned: isPinned }),
    },
  )
  return data.file
}

export async function deleteFile(fileId: string): Promise<void> {
  await requestJson(`/api/v1/files/${encodeURIComponent(fileId)}`, { method: 'DELETE' })
}

export async function listClipboard(projectSlug: string): Promise<ClipboardMeta[]> {
  const data = await requestJson<{ items: ClipboardMeta[] }>(
    `/api/v1/projects/${encodeURIComponent(projectSlug)}/clipboard`,
  )
  return data.items
}

export function encodeUtf8Base64(value: string): string {
  const bytes = new TextEncoder().encode(value)
  let binary = ''
  for (const byte of bytes) {
    binary += String.fromCodePoint(byte)
  }
  return btoa(binary)
}

export async function putClipboard(
  projectSlug: string,
  payload: {
    label: string
    secret: string
    ttlSeconds: number
    maxReads: number
    allowRawRead: boolean
  },
): Promise<ClipboardMeta> {
  const data = await requestJson<{ slot: ClipboardMeta }>(
    `/api/v1/projects/${encodeURIComponent(projectSlug)}/clipboard`,
    {
      method: 'POST',
      body: JSON.stringify({
        label: payload.label,
        secret_base64: encodeUtf8Base64(payload.secret),
        ttl_seconds: payload.ttlSeconds,
        max_reads: payload.maxReads,
        allow_raw_read: payload.allowRawRead,
      }),
    },
  )
  return data.slot
}

export async function burnClipboard(handle: string): Promise<void> {
  await requestJson(`/api/v1/clipboard/${encodeURIComponent(handle)}`, { method: 'DELETE' })
}

export async function listGrants(): Promise<Grant[]> {
  const data = await requestJson<{ grants: Grant[] }>('/api/v1/grants')
  return data.grants
}

export async function requestGrant(payload: {
  sourceProject: string
  targetProject: string
  scopes: string[]
  reason: string
  ttlSeconds: number
}): Promise<Grant> {
  const data = await requestJson<{ grant: Grant }>('/api/v1/grants', {
    method: 'POST',
    body: JSON.stringify({
      source_project: payload.sourceProject,
      target_project: payload.targetProject,
      scopes: payload.scopes,
      reason: payload.reason,
      ttl_seconds: payload.ttlSeconds,
    }),
  })
  return data.grant
}

export async function decideGrant(
  grantId: string,
  decision: 'approve' | 'deny' | 'revoke',
): Promise<Grant> {
  const data = await requestJson<{ grant: Grant }>(
    `/api/v1/grants/${encodeURIComponent(grantId)}/${decision}`,
    { method: 'POST' },
  )
  return data.grant
}

export async function listAudit(): Promise<AuditEvent[]> {
  const data = await requestJson<{ events: AuditEvent[] }>(
    `/api/v1/audit?limit=${String(DEFAULT_AUDIT_LIMIT)}`,
  )
  return data.events
}
