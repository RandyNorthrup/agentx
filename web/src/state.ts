export type ThemeMode = 'dark' | 'light' | 'system'
export type ActiveTab = 'chat' | 'files' | 'clipboard' | 'grants' | 'audit'
export type ConnectionStatus = 'connected' | 'connecting' | 'offline'

export interface Principal {
  Role: string
  AgentID: string
  ProjectID: string
  ProjectSlug: string
  DisplayName: string
  Handle: string
}

export interface Project {
  id: string
  slug: string
  description: string
  created_at: string
}

export interface Agent {
  id: string
  project_id: string
  project_slug: string
  human_name: string
  handle: string
  display_name: string
  provider: string
  model: string
  host: string
  role: string
  created_at: string
  last_seen_at?: string
  revoked_at?: string
}

export interface Message {
  id: string
  project_id: string
  project_slug: string
  sender_agent_id: string
  sender_display_name: string
  sender_handle: string
  body: string
  reply_to_id?: string
  created_at: string
}

export interface FileRecord {
  id: string
  project_id: string
  project_slug: string
  uploader_agent_id: string
  uploader_display_name: string
  original_name: string
  content_type: string
  size_bytes: number
  sha256: string
  pinned: boolean
  created_at: string
  expires_at?: string
}

export interface ClipboardMeta {
  id: string
  handle: string
  project_id: string
  project_slug: string
  creator_agent_id: string
  creator_display_name: string
  label: string
  allow_raw_read: boolean
  max_reads: number
  remaining_reads: number
  size_bytes: number
  created_at: string
  expires_at: string
}

export interface Grant {
  id: string
  source_project_id: string
  source_project_slug: string
  target_project_id: string
  target_project_slug: string
  requester_agent_id: string
  requester_display_name: string
  scopes: string[]
  reason: string
  status: string
  approved_by?: string
  created_at: string
  expires_at: string
}

export interface AuditEvent {
  id: string
  actor_id: string
  actor_display: string
  action: string
  project_id?: string
  target_id?: string
  outcome: string
  detail?: string
  remote_ip?: string
  created_at: string
}

export interface EnrollResponse {
  agent: Agent
  token: string
  ca_sha256: string
}

export interface AppState {
  theme: ThemeMode
  connection: ConnectionStatus
  principal: Principal | null
  projects: Project[]
  activeProjectSlug: string
  activeTab: ActiveTab
  agents: Agent[]
  messages: Message[]
  messageSearch: string
  files: FileRecord[]
  clipboard: ClipboardMeta[]
  grants: Grant[]
  audit: AuditEvent[]
  errorBanner: string
  statusNotice: string
  lastEnrolled: EnrollResponse | null
  lastCreatedClipHandle: string
  navOpen: boolean
}

const BYTES_PER_KIB = 1024
const BYTES_PER_MIB = BYTES_PER_KIB * BYTES_PER_KIB
const SHORT_SHA_LEN = 12
const THEME_CYCLE: readonly ThemeMode[] = ['dark', 'light', 'system']

export function createInitialState(): AppState {
  return {
    theme: 'dark',
    connection: 'offline',
    principal: null,
    projects: [],
    activeProjectSlug: '',
    activeTab: 'chat',
    agents: [],
    messages: [],
    messageSearch: '',
    files: [],
    clipboard: [],
    grants: [],
    audit: [],
    errorBanner: '',
    statusNotice: '',
    lastEnrolled: null,
    lastCreatedClipHandle: '',
    navOpen: false,
  }
}

export function nextTheme(current: ThemeMode): ThemeMode {
  const index = THEME_CYCLE.indexOf(current)
  const nextIndex = (index + 1) % THEME_CYCLE.length
  return THEME_CYCLE[nextIndex] ?? 'dark'
}

export function pendingGrantCount(grants: readonly Grant[]): number {
  let count = 0
  for (const grant of grants) {
    if (grant.status === 'pending') {
      count++
    }
  }
  return count
}

export function formatBytes(bytes: number): string {
  if (bytes >= BYTES_PER_MIB) {
    return `${(bytes / BYTES_PER_MIB).toFixed(1)} MiB`
  }
  if (bytes >= BYTES_PER_KIB) {
    return `${(bytes / BYTES_PER_KIB).toFixed(1)} KiB`
  }
  return `${String(bytes)} B`
}

export function shortDigest(sha256: string): string {
  return sha256.slice(0, SHORT_SHA_LEN)
}

export function appendUniqueMessage(messages: readonly Message[], incoming: Message): Message[] {
  return messages.some((item) => item.id === incoming.id) ? [...messages] : [...messages, incoming]
}

export function upsertGrant(grants: readonly Grant[], incoming: Grant): Grant[] {
  const filtered = grants.filter((item) => item.id !== incoming.id)
  return [incoming, ...filtered]
}
