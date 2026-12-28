import { createIcon, type IconName } from './icons'
import {
  formatBytes,
  pendingGrantCount,
  shortDigest,
  type ActiveTab,
  type AppState,
  type ThemeMode,
} from './state'

export interface RenderHandlers {
  onLogin: (token: string) => void
  onLogout: () => void
  onCycleTheme: () => void
  onToggleNav: () => void
  onSelectProject: (slug: string) => void
  onCreateProject: (slug: string, description: string) => void
  onSelectTab: (tab: ActiveTab) => void
  onSendMessage: (body: string) => void
  onSearchMessages: (query: string) => void
  onUploadFile: (file: File, isPinned: boolean) => void
  onTogglePinFile: (fileId: string, isPinned: boolean) => void
  onDeleteFile: (fileId: string) => void
  onPutClipboard: (input: {
    label: string
    secret: string
    ttlSeconds: number
    maxReads: number
    allowRawRead: boolean
  }) => void
  onBurnClipboard: (handle: string) => void
  onEnrollAgent: (input: {
    humanName: string
    provider: string
    model: string
    host: string
  }) => void
  onRevokeAgent: (agentId: string) => void
  onRequestGrant: (input: {
    targetProject: string
    scopes: string[]
    reason: string
    ttlSeconds: number
  }) => void
  onDecideGrant: (grantId: string, decision: 'approve' | 'deny' | 'revoke') => void
  onCopyText: (text: string, label: string) => void
}

const DEFAULT_CLIP_TTL_SECONDS = 300
const DEFAULT_GRANT_TTL_SECONDS = 900
const TAB_ITEMS: readonly { id: ActiveTab; label: string; icon: IconName }[] = [
  { id: 'chat', label: 'Chat', icon: 'chat' },
  { id: 'files', label: 'Files', icon: 'file' },
  { id: 'clipboard', label: 'Secure Clipboard', icon: 'key' },
  { id: 'grants', label: 'Cross-Project Grants', icon: 'bridge' },
  { id: 'audit', label: 'Audit Log', icon: 'audit' },
]

const ALL_SCOPES: readonly string[] = [
  'chat:read',
  'chat:write',
  'file:read',
  'file:write',
  'clip:read',
  'clip:write',
]

function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag)
  if (className) {
    node.className = className
  }
  if (text !== undefined) {
    node.textContent = text
  }
  return node
}

function themeIcon(mode: ThemeMode): IconName {
  switch (mode) {
    case 'dark': {
      return 'moon'
    }
    case 'light': {
      return 'sun'
    }
    case 'system': {
      return 'laptop'
    }
  }
}

function formatClock(iso: string): string {
  const parsed = new Date(iso)
  return Number.isNaN(parsed.getTime())
    ? iso
    : parsed.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

function auditBadgeClass(outcome: string): string {
  if (outcome === 'denied' || outcome === 'error') {
    return 'pill pill-danger'
  }
  if (outcome === 'blocked' || outcome === 'pending') {
    return 'pill pill-warn'
  }
  return 'pill pill-ok'
}

export function renderApp(container: HTMLElement, state: AppState, handlers: RenderHandlers): void {
  container.replaceChildren()
  if (!state.principal) {
    container.append(renderLoginView(state, handlers))
    return
  }
  container.append(renderWorkspaceView(state, handlers))
}

function renderLoginView(state: AppState, handlers: RenderHandlers): HTMLElement {
  const shell = element('main', 'login-shell')
  shell.id = 'workspace-main'
  shell.setAttribute('aria-label', 'Sign in to AgentX Hub')

  const card = element('section', 'login-card')

  const topRow = element('div', 'login-header')
  const brand = element('div', 'brand-lockup')
  brand.append(createIcon('logo', 'brand-logo'))
  const titleWrap = element('div')
  titleWrap.append(element('h1', 'brand-title', 'AgentX'))
  titleWrap.append(element('p', 'brand-subtitle', 'LAN-only multi-OS agent hub'))
  brand.append(titleWrap)
  topRow.append(brand)

  const themeButton = element('button', 'btn btn-ghost')
  themeButton.type = 'button'
  themeButton.setAttribute('aria-label', `Switch theme (current: ${state.theme})`)
  themeButton.append(
    createIcon(themeIcon(state.theme), 'icon'),
    element('span', undefined, state.theme),
  )
  themeButton.addEventListener('click', handlers.onCycleTheme)
  topRow.append(themeButton)
  card.append(topRow)

  const badges = element('div', 'trust-pills')
  for (const label of ['Zero Internet', 'TLS 1.3 + Pinning', 'Project Isolated']) {
    badges.append(element('span', 'pill pill-info', label))
  }
  card.append(badges)

  if (state.errorBanner) {
    const alert = element('div', 'banner banner-error', state.errorBanner)
    alert.setAttribute('role', 'alert')
    card.append(alert)
  }

  const form = element('form', 'stack')
  const labelElement = element('label', 'field-label', 'Operator or Agent Bearer Token')
  labelElement.htmlFor = 'login-token'
  const input = element('input', 'input')
  input.id = 'login-token'
  input.name = 'token'
  input.type = 'password'
  input.required = true
  input.autocomplete = 'current-password'
  input.placeholder = 'agx_adm_... or agx_agt_...'

  const submitButton = element('button', 'btn btn-primary', 'Unlock Local Hub')
  submitButton.type = 'submit'

  form.append(labelElement, input, submitButton)
  form.addEventListener('submit', (event) => {
    event.preventDefault()
    if (!input.value.trim()) {
      return
    }
    handlers.onLogin(input.value.trim())
  })

  card.append(form)
  card.append(
    element(
      'p',
      'muted-note',
      'Authenticate with the one-time operator token printed by agentx hub init (or rotate with agentx hub reset-admin-token).',
    ),
  )
  shell.append(card)
  return shell
}

function renderWorkspaceView(state: AppState, handlers: RenderHandlers): HTMLElement {
  const isAdmin = state.principal?.Role === 'admin'
  const pendingCount = pendingGrantCount(state.grants)

  const root = element('div', 'app-shell')
  const header = element('header', 'topbar')

  const left = element('div', 'topbar-group')
  const menuButton = element('button', 'btn btn-ghost nav-toggle', 'Projects')
  menuButton.type = 'button'
  menuButton.setAttribute('aria-expanded', state.navOpen ? 'true' : 'false')
  menuButton.addEventListener('click', handlers.onToggleNav)
  left.append(menuButton)

  const brand = element('div', 'brand-compact')
  brand.append(createIcon('logo', 'brand-logo-sm'), element('span', 'brand-name', 'AgentX'))
  left.append(brand)

  if (state.activeProjectSlug) {
    const iso = element('span', 'pill pill-secure')
    iso.append(
      createIcon('lock', 'icon-sm'),
      element('span', undefined, `Isolated · ${state.activeProjectSlug}`),
    )
    left.append(iso)
  }
  header.append(left)

  const right = element('div', 'topbar-group')
  const connPill = element(
    'span',
    `pill ${state.connection === 'connected' ? 'pill-ok' : 'pill-warn'}`,
    state.connection === 'connected' ? 'Live LAN' : state.connection,
  )
  right.append(connPill)
  right.append(element('span', 'identity-chip', state.principal?.DisplayName ?? ''))

  const themeButton = element('button', 'btn btn-ghost')
  themeButton.type = 'button'
  themeButton.setAttribute('aria-label', `Switch theme (current: ${state.theme})`)
  themeButton.append(
    createIcon(themeIcon(state.theme), 'icon-sm'),
    element('span', undefined, state.theme),
  )
  themeButton.addEventListener('click', handlers.onCycleTheme)
  right.append(themeButton)

  const logoutButton = element('button', 'btn btn-ghost', 'Sign out')
  logoutButton.type = 'button'
  logoutButton.addEventListener('click', handlers.onLogout)
  right.append(logoutButton)
  header.append(right)
  root.append(header)

  const body = element('div', 'workspace-grid')
  body.append(renderSidebar(state, isAdmin, pendingCount, handlers))

  const main = element('main', 'workspace-main')
  main.id = 'workspace-main'
  main.setAttribute('aria-label', 'Project workspace')

  if (state.errorBanner) {
    const errorElement = element('div', 'banner banner-error', state.errorBanner)
    errorElement.setAttribute('role', 'alert')
    main.append(errorElement)
  }
  if (state.statusNotice) {
    const noticeElement = element('div', 'banner banner-ok', state.statusNotice)
    noticeElement.setAttribute('role', 'status')
    noticeElement.setAttribute('aria-live', 'polite')
    main.append(noticeElement)
  }

  main.append(renderTabBar(state, pendingCount, handlers))

  const panel = element('section', 'tab-panel')
  panel.setAttribute('role', 'tabpanel')
  panel.setAttribute('aria-label', `${state.activeTab} panel`)

  switch (state.activeTab) {
    case 'chat': {
      panel.append(renderChatPanel(state, handlers))
      break
    }
    case 'files': {
      panel.append(renderFilesPanel(state, handlers))
      break
    }
    case 'clipboard': {
      panel.append(renderClipboardPanel(state, handlers))
      break
    }
    case 'grants': {
      panel.append(renderGrantsPanel(state, isAdmin, handlers))
      break
    }
    case 'audit': {
      panel.append(renderAuditPanel(state))
      break
    }
  }
  main.append(panel)
  body.append(main)

  body.append(renderAgentsAside(state, isAdmin, handlers))
  root.append(body)
  return root
}

function renderSidebar(
  state: AppState,
  isAdmin: boolean,
  pendingCount: number,
  handlers: RenderHandlers,
): HTMLElement {
  const nav = element('nav', state.navOpen ? 'sidebar sidebar-open' : 'sidebar')
  nav.setAttribute('aria-label', 'Projects')

  nav.append(element('h2', 'section-heading', 'Projects'))
  const list = element('ul', 'project-list')
  for (const project of state.projects) {
    const li = element('li')
    const button = element(
      'button',
      project.slug === state.activeProjectSlug ? 'project-btn project-btn-active' : 'project-btn',
    )
    button.type = 'button'
    button.setAttribute('aria-current', project.slug === state.activeProjectSlug ? 'page' : 'false')
    button.append(element('span', 'project-slug', `# ${project.slug}`))
    if (project.description) {
      button.append(element('span', 'project-desc', project.description))
    }
    button.addEventListener('click', () => {
      handlers.onSelectProject(project.slug)
    })
    li.append(button)
    list.append(li)
  }
  nav.append(list)

  if (pendingCount > 0) {
    const alertButton = element(
      'button',
      'btn btn-amber full-width',
      `${String(pendingCount)} Pending Cross-Project Grant${pendingCount === 1 ? '' : 's'}`,
    )
    alertButton.type = 'button'
    alertButton.addEventListener('click', () => {
      handlers.onSelectTab('grants')
    })
    nav.append(alertButton)
  }

  if (isAdmin) {
    const form = element('form', 'compact-form')
    form.append(element('h3', 'subheading', 'New Isolated Project'))
    const slugLabel = element('label', 'sr-only', 'Project slug')
    slugLabel.htmlFor = 'new-project-slug'
    const slugInput = element('input', 'input')
    slugInput.id = 'new-project-slug'
    slugInput.placeholder = 'billing-api'
    slugInput.required = true

    const descLabel = element('label', 'sr-only', 'Project description')
    descLabel.htmlFor = 'new-project-desc'
    const descInput = element('input', 'input')
    descInput.id = 'new-project-desc'
    descInput.placeholder = 'Optional description'

    const projectSubmitButton = element('button', 'btn btn-secondary full-width')
    projectSubmitButton.type = 'submit'
    projectSubmitButton.append(
      createIcon('plus', 'icon-sm'),
      element('span', undefined, 'Create Project'),
    )

    form.append(slugLabel, slugInput, descLabel, descInput, projectSubmitButton)
    form.addEventListener('submit', (event) => {
      event.preventDefault()
      if (!slugInput.value.trim()) {
        return
      }
      handlers.onCreateProject(slugInput.value.trim(), descInput.value.trim())
      slugInput.value = ''
      descInput.value = ''
    })
    nav.append(form)
  }

  return nav
}

function renderTabBar(
  state: AppState,
  pendingCount: number,
  handlers: RenderHandlers,
): HTMLElement {
  const tablist = element('div', 'tablist')
  tablist.setAttribute('role', 'tablist')
  tablist.setAttribute('aria-label', 'Workspace sections')

  for (const [index, item] of TAB_ITEMS.entries()) {
    const button = element(
      'button',
      state.activeTab === item.id ? 'tab-btn tab-btn-active' : 'tab-btn',
    )
    button.type = 'button'
    button.setAttribute('role', 'tab')
    button.setAttribute('aria-selected', state.activeTab === item.id ? 'true' : 'false')
    button.tabIndex = state.activeTab === item.id ? 0 : -1
    button.append(createIcon(item.icon, 'icon-sm'), element('span', undefined, item.label))
    if (item.id === 'grants' && pendingCount > 0) {
      button.append(element('span', 'badge-count', String(pendingCount)))
    }
    button.addEventListener('click', () => {
      handlers.onSelectTab(item.id)
    })
    button.addEventListener('keydown', (event) => {
      let targetIndex: number
      switch (event.key) {
        case 'ArrowRight': {
          targetIndex = (index + 1) % TAB_ITEMS.length
          break
        }
        case 'ArrowLeft': {
          targetIndex = (index - 1 + TAB_ITEMS.length) % TAB_ITEMS.length
          break
        }
        case 'Home': {
          targetIndex = 0
          break
        }
        case 'End': {
          targetIndex = TAB_ITEMS.length - 1
          break
        }
        default: {
          return
        }
      }
      event.preventDefault()
      const nextItem = TAB_ITEMS[targetIndex]
      if (!nextItem) {
        return
      }
      handlers.onSelectTab(nextItem.id)
    })
    tablist.append(button)
  }
  return tablist
}

function renderChatPanel(state: AppState, handlers: RenderHandlers): HTMLElement {
  const wrap = element('div', 'chat-layout')

  const toolbar = element('form', 'search-bar')
  const searchLabel = element('label', 'sr-only', 'Search messages')
  searchLabel.htmlFor = 'chat-search'
  const searchInput = element('input', 'input')
  searchInput.id = 'chat-search'
  searchInput.type = 'search'
  searchInput.placeholder = `Search messages in #${state.activeProjectSlug}...`
  searchInput.value = state.messageSearch
  const searchButton = element('button', 'btn btn-secondary', 'Search')
  searchButton.type = 'submit'
  toolbar.append(searchLabel, searchInput, searchButton)
  toolbar.addEventListener('submit', (event) => {
    event.preventDefault()
    handlers.onSearchMessages(searchInput.value)
  })
  wrap.append(toolbar)

  const timeline = element('div', 'message-list')
  timeline.setAttribute('aria-live', 'polite')
  timeline.setAttribute('aria-label', 'Project messages')

  if (state.messages.length === 0) {
    timeline.append(
      element(
        'p',
        'empty-state',
        `No messages in #${state.activeProjectSlug} yet. Send a note below or connect any MCP/CLI agent.`,
      ),
    )
  } else {
    for (const message of state.messages) {
      const card = element('article', 'message-card')
      const meta = element('div', 'message-meta')
      meta.append(
        element('strong', 'sender-display', message.sender_display_name),
        element('code', 'sender-handle', message.sender_handle),
        element('time', 'timestamp', formatClock(message.created_at)),
      )
      card.append(meta)
      card.append(element('p', 'message-body', message.body))
      timeline.append(card)
    }
  }
  wrap.append(timeline)

  const composer = element('form', 'composer')
  const bodyLabel = element('label', 'sr-only', 'Message text')
  bodyLabel.htmlFor = 'chat-body'
  const textarea = element('textarea', 'textarea')
  textarea.id = 'chat-body'
  textarea.rows = 2
  textarea.placeholder = `Message #${state.activeProjectSlug} (never paste raw credentials — use Secure Clipboard handles)`
  textarea.addEventListener('keydown', (event) => {
    if (event.key !== 'Enter' || event.shiftKey) {
      return
    }
    event.preventDefault()
    if (!textarea.value.trim()) {
      return
    }
    handlers.onSendMessage(textarea.value.trim())
    textarea.value = ''
  })

  const sendButton = element('button', 'btn btn-primary', 'Send')
  sendButton.type = 'submit'
  composer.append(bodyLabel, textarea, sendButton)
  composer.addEventListener('submit', (event) => {
    event.preventDefault()
    if (!textarea.value.trim()) {
      return
    }
    handlers.onSendMessage(textarea.value.trim())
    textarea.value = ''
  })
  wrap.append(composer)
  return wrap
}

function renderFilesPanel(state: AppState, handlers: RenderHandlers): HTMLElement {
  const wrap = element('div', 'stack')

  const form = element('form', 'card-form')
  form.append(element('h2', 'section-heading', `Share File to #${state.activeProjectSlug}`))
  const fileLabel = element('label', 'field-label', 'Choose file (<= 100 MiB, SHA-256 verified)')
  fileLabel.htmlFor = 'file-upload-input'
  const fileInput = element('input', 'input')
  fileInput.id = 'file-upload-input'
  fileInput.type = 'file'
  fileInput.required = true

  const pinWrap = element('label', 'checkbox-row')
  const pinBox = element('input')
  pinBox.type = 'checkbox'
  pinWrap.append(pinBox, element('span', undefined, 'Pin file (disable 7-day auto-expiry)'))

  const uploadButton = element('button', 'btn btn-primary', 'Upload File')
  uploadButton.type = 'submit'
  form.append(fileLabel, fileInput, pinWrap, uploadButton)
  form.addEventListener('submit', (event) => {
    event.preventDefault()
    const chosen = fileInput.files?.[0]
    if (!chosen) {
      return
    }
    handlers.onUploadFile(chosen, pinBox.checked)
    fileInput.value = ''
  })
  wrap.append(form)

  if (state.files.length === 0) {
    wrap.append(element('p', 'empty-state', 'No files shared in this project yet.'))
    return wrap
  }

  const list = element('div', 'item-list')
  for (const file of state.files) {
    const row = element('div', 'item-card')
    const info = element('div', 'item-info')
    info.append(
      element('strong', undefined, file.original_name),
      element(
        'span',
        'muted-note',
        `${file.uploader_display_name} · ${formatBytes(file.size_bytes)} · sha256:${shortDigest(file.sha256)}`,
      ),
    )
    const actions = element('div', 'item-actions')
    const dlLink = element('a', 'btn btn-secondary', 'Download')
    dlLink.href = `/api/v1/files/${encodeURIComponent(file.id)}`
    dlLink.download = file.original_name

    const pinButton = element('button', 'btn btn-ghost', file.pinned ? 'Unpin' : 'Pin')
    pinButton.type = 'button'
    pinButton.addEventListener('click', () => {
      handlers.onTogglePinFile(file.id, !file.pinned)
    })

    const trashButton = element('button', 'btn btn-danger', 'Delete')
    trashButton.type = 'button'
    trashButton.addEventListener('click', () => {
      handlers.onDeleteFile(file.id)
    })

    actions.append(dlLink, pinButton, trashButton)
    row.append(info, actions)
    list.append(row)
  }
  wrap.append(list)
  return wrap
}

function renderClipboardPanel(state: AppState, handlers: RenderHandlers): HTMLElement {
  const wrap = element('div', 'stack')

  const banner = element(
    'div',
    'banner banner-info',
    'Blind-Relay Secure Clipboard: encrypted in RAM only (AES-256-GCM), zeroized on read exhaustion or TTL expiry, never written to SQLite or logs.',
  )
  wrap.append(banner)

  if (state.lastCreatedClipHandle) {
    const receipt = element('div', 'card-highlight')
    receipt.append(element('strong', undefined, `Created handle: ${state.lastCreatedClipHandle}`))
    const command = `agentx clip inject ${state.lastCreatedClipHandle} --to-clipboard`
    receipt.append(element('code', 'code-block', command))
    const copyButton = element('button', 'btn btn-secondary', 'Copy Handle')
    copyButton.type = 'button'
    copyButton.addEventListener('click', () => {
      handlers.onCopyText(state.lastCreatedClipHandle, 'clipboard handle')
    })
    receipt.append(copyButton)
    wrap.append(receipt)
  }

  const form = element('form', 'card-form')
  form.append(element('h2', 'section-heading', 'Store Ephemeral Secret'))

  const labelL = element('label', 'field-label', 'Label')
  labelL.htmlFor = 'clip-label'
  const labelInput = element('input', 'input')
  labelInput.id = 'clip-label'
  labelInput.placeholder = 'prod-db-password'
  labelInput.required = true

  const secL = element('label', 'field-label', 'Secret payload (RAM only)')
  secL.htmlFor = 'clip-secret'
  const secInput = element('input', 'input')
  secInput.id = 'clip-secret'
  secInput.type = 'password'
  secInput.required = true

  const row = element('div', 'two-col')
  const ttlL = element('label', 'field-label', 'TTL (seconds)')
  ttlL.htmlFor = 'clip-ttl'
  const ttlInput = element('input', 'input')
  ttlInput.id = 'clip-ttl'
  ttlInput.type = 'number'
  ttlInput.value = String(DEFAULT_CLIP_TTL_SECONDS)

  const readsL = element('label', 'field-label', 'Max reads')
  readsL.htmlFor = 'clip-reads'
  const readsInput = element('input', 'input')
  readsInput.id = 'clip-reads'
  readsInput.type = 'number'
  readsInput.value = '1'

  const col1 = element('div', 'stack-sm')
  col1.append(ttlL, ttlInput)
  const col2 = element('div', 'stack-sm')
  col2.append(readsL, readsInput)
  row.append(col1, col2)

  const rawWrap = element('label', 'checkbox-row')
  const rawBox = element('input')
  rawBox.type = 'checkbox'
  rawWrap.append(
    rawBox,
    element(
      'span',
      undefined,
      'Allow explicit raw read (OFF by default so LLMs never see raw secret)',
    ),
  )

  const putButton = element('button', 'btn btn-primary', 'Encrypt into RAM Slot')
  putButton.type = 'submit'

  form.append(labelL, labelInput, secL, secInput, row, rawWrap, putButton)
  form.addEventListener('submit', (event) => {
    event.preventDefault()
    if (!secInput.value) {
      return
    }
    handlers.onPutClipboard({
      label: labelInput.value.trim(),
      secret: secInput.value,
      ttlSeconds: Number(ttlInput.value) || DEFAULT_CLIP_TTL_SECONDS,
      maxReads: Number(readsInput.value) || 1,
      allowRawRead: rawBox.checked,
    })
    secInput.value = ''
    labelInput.value = ''
  })
  wrap.append(form)

  if (state.clipboard.length === 0) {
    wrap.append(element('p', 'empty-state', 'No active clipboard slots in RAM for this project.'))
    return wrap
  }

  const list = element('div', 'item-list')
  for (const slot of state.clipboard) {
    const item = element('div', 'item-card')
    const info = element('div', 'item-info')
    info.append(
      element('strong', undefined, `${slot.label} (${slot.handle})`),
      element(
        'span',
        'muted-note',
        `By ${slot.creator_display_name} · reads left: ${String(slot.remaining_reads)}/${String(slot.max_reads)} · ${slot.allow_raw_read ? 'raw allowed' : 'blind inject only'}`,
      ),
    )
    const actions = element('div', 'item-actions')
    const copyButton = element('button', 'btn btn-secondary', 'Copy Handle')
    copyButton.type = 'button'
    copyButton.addEventListener('click', () => {
      handlers.onCopyText(slot.handle, 'clipboard handle')
    })
    const burnButton = element('button', 'btn btn-danger', 'Burn Now')
    burnButton.type = 'button'
    burnButton.addEventListener('click', () => {
      handlers.onBurnClipboard(slot.handle)
    })
    actions.append(copyButton, burnButton)
    item.append(info, actions)
    list.append(item)
  }
  wrap.append(list)
  return wrap
}

function renderGrantsPanel(
  state: AppState,
  isAdmin: boolean,
  handlers: RenderHandlers,
): HTMLElement {
  const wrap = element('div', 'stack')
  wrap.append(
    element(
      'div',
      'banner banner-amber',
      'Projects are strictly isolated by default (403). Cross-project bridges require explicit operator approval and expire automatically.',
    ),
  )

  const form = element('form', 'card-form')
  form.append(element('h2', 'section-heading', 'Request Cross-Project Bridge'))
  const targetL = element('label', 'field-label', 'Target project slug')
  targetL.htmlFor = 'grant-target'
  const targetInput = element('input', 'input')
  targetInput.id = 'grant-target'
  targetInput.placeholder = 'target-project'
  targetInput.required = true

  const reasonL = element('label', 'field-label', 'Reason')
  reasonL.htmlFor = 'grant-reason'
  const reasonInput = element('input', 'input')
  reasonInput.id = 'grant-reason'
  reasonInput.placeholder = 'Share release checksum between repos'
  reasonInput.required = true

  const scopesGroup = element('fieldset', 'scopes-fieldset')
  scopesGroup.append(element('legend', 'field-label', 'Requested Scopes'))
  const checks: { scope: string; box: HTMLInputElement }[] = []
  for (const scope of ALL_SCOPES) {
    const lbl = element('label', 'checkbox-pill')
    const box = element('input')
    box.type = 'checkbox'
    box.checked = scope === 'chat:read'
    lbl.append(box, element('span', undefined, scope))
    scopesGroup.append(lbl)
    checks.push({ scope, box })
  }

  const requestButton = element('button', 'btn btn-primary', 'Submit Grant Request')
  requestButton.type = 'submit'
  form.append(targetL, targetInput, reasonL, reasonInput, scopesGroup, requestButton)
  form.addEventListener('submit', (event) => {
    event.preventDefault()
    const scopes = checks.filter((c) => c.box.checked).map((c) => c.scope)
    if (!targetInput.value.trim() || !reasonInput.value.trim() || scopes.length === 0) {
      return
    }
    handlers.onRequestGrant({
      targetProject: targetInput.value.trim(),
      scopes,
      reason: reasonInput.value.trim(),
      ttlSeconds: DEFAULT_GRANT_TTL_SECONDS,
    })
    targetInput.value = ''
    reasonInput.value = ''
  })
  wrap.append(form)

  if (state.grants.length === 0) {
    wrap.append(element('p', 'empty-state', 'No cross-project grants recorded.'))
    return wrap
  }

  const list = element('div', 'item-list')
  for (const grant of state.grants) {
    const row = element('div', 'item-card')
    const info = element('div', 'item-info')
    info.append(
      element(
        'strong',
        undefined,
        `${grant.source_project_slug} -> ${grant.target_project_slug} [${grant.status.toUpperCase()}]`,
      ),
      element(
        'span',
        'muted-note',
        `${grant.requester_display_name} · scopes: ${grant.scopes.join(', ')} · "${grant.reason}"`,
      ),
    )
    const actions = element('div', 'item-actions')
    if (isAdmin && grant.status === 'pending') {
      const approveButton = element('button', 'btn btn-primary', 'Approve')
      approveButton.type = 'button'
      approveButton.addEventListener('click', () => {
        handlers.onDecideGrant(grant.id, 'approve')
      })
      const denyButton = element('button', 'btn btn-danger', 'Deny')
      denyButton.type = 'button'
      denyButton.addEventListener('click', () => {
        handlers.onDecideGrant(grant.id, 'deny')
      })
      actions.append(approveButton, denyButton)
    }
    if (isAdmin && grant.status === 'approved') {
      const revokeButton = element('button', 'btn btn-danger', 'Revoke')
      revokeButton.type = 'button'
      revokeButton.addEventListener('click', () => {
        handlers.onDecideGrant(grant.id, 'revoke')
      })
      actions.append(revokeButton)
    }
    row.append(info, actions)
    list.append(row)
  }
  wrap.append(list)
  return wrap
}

function renderAuditPanel(state: AppState): HTMLElement {
  const wrap = element('div', 'stack')
  wrap.append(element('h2', 'section-heading', 'Redacted Security & Activity Audit Log'))
  if (state.audit.length === 0) {
    wrap.append(element('p', 'empty-state', 'No audit events recorded yet.'))
    return wrap
  }
  const list = element('div', 'item-list')
  for (const auditEvent of state.audit) {
    const row = element('div', 'item-card')
    const info = element('div', 'item-info')
    info.append(
      element('strong', undefined, `${auditEvent.action} · ${auditEvent.actor_display}`),
      element(
        'span',
        'muted-note',
        `${formatClock(auditEvent.created_at)} · ${auditEvent.detail ?? auditEvent.target_id ?? ''}`,
      ),
    )
    row.append(info, element('span', auditBadgeClass(auditEvent.outcome), auditEvent.outcome))
    list.append(row)
  }
  wrap.append(list)
  return wrap
}

function renderAgentsAside(
  state: AppState,
  isAdmin: boolean,
  handlers: RenderHandlers,
): HTMLElement {
  const aside = element('aside', 'aside')
  aside.setAttribute('aria-label', 'Project agents')

  aside.append(element('h2', 'section-heading', `Agents in #${state.activeProjectSlug}`))
  if (state.agents.length === 0) {
    aside.append(element('p', 'empty-state', 'No agents enrolled in this project yet.'))
  } else {
    const list = element('ul', 'agent-list')
    for (const agent of state.agents) {
      const li = element('li', 'agent-card')
      const head = element('div', 'agent-head')
      head.append(
        element('strong', 'sender-display', agent.display_name),
        element(
          'span',
          agent.revoked_at ? 'pill pill-danger' : 'pill pill-ok',
          agent.revoked_at ? 'revoked' : 'active',
        ),
      )
      li.append(head)
      li.append(element('code', 'sender-handle', agent.handle))
      li.append(
        element('span', 'muted-note', `${agent.provider}${agent.host ? ` · ${agent.host}` : ''}`),
      )
      if (isAdmin && !agent.revoked_at) {
        const revokeButton = element('button', 'btn btn-ghost btn-sm', 'Revoke')
        revokeButton.type = 'button'
        revokeButton.addEventListener('click', () => {
          handlers.onRevokeAgent(agent.id)
        })
        li.append(revokeButton)
      }
      list.append(li)
    }
    aside.append(list)
  }

  if (state.lastEnrolled) {
    const box = element('div', 'card-highlight')
    box.append(element('strong', undefined, `Enrolled ${state.lastEnrolled.agent.display_name}`))
    box.append(element('span', 'muted-note', 'One-time token (copy now — not shown again):'))
    box.append(element('code', 'code-block', state.lastEnrolled.token))
    const copyButton = element('button', 'btn btn-secondary btn-sm', 'Copy Token')
    copyButton.type = 'button'
    const tokenValue = state.lastEnrolled.token
    copyButton.addEventListener('click', () => {
      handlers.onCopyText(tokenValue, 'agent token')
    })
    box.append(copyButton)
    aside.append(box)
  }

  if (isAdmin && state.activeProjectSlug) {
    const form = element('form', 'compact-form')
    form.append(element('h3', 'subheading', 'Enroll Agent'))

    const nameL = element('label', 'sr-only', 'Optional human first name')
    nameL.htmlFor = 'enroll-name'
    const nameInput = element('input', 'input')
    nameInput.id = 'enroll-name'
    nameInput.placeholder = 'Human name (blank = auto)'

    const provL = element('label', 'sr-only', 'Model provider')
    provL.htmlFor = 'enroll-provider'
    const provInput = element('input', 'input')
    provInput.id = 'enroll-provider'
    provInput.placeholder = 'Provider (any, anthropic, openai, google)'

    const hostL = element('label', 'sr-only', 'Device hostname')
    hostL.htmlFor = 'enroll-host'
    const hostInput = element('input', 'input')
    hostInput.id = 'enroll-host'
    hostInput.placeholder = 'Device label (e.g. linux-box)'

    const enrollButton = element('button', 'btn btn-primary full-width', 'Enroll Agent')
    enrollButton.type = 'submit'

    form.append(nameL, nameInput, provL, provInput, hostL, hostInput, enrollButton)
    form.addEventListener('submit', (event) => {
      event.preventDefault()
      handlers.onEnrollAgent({
        humanName: nameInput.value.trim(),
        provider: provInput.value.trim() || 'any',
        model: '',
        host: hostInput.value.trim(),
      })
      nameInput.value = ''
      provInput.value = ''
      hostInput.value = ''
    })
    aside.append(form)
  }

  return aside
}
