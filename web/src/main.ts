import './styles.css'

import * as api from './api'
import { renderApp, type RenderHandlers } from './render'
import {
  appendUniqueMessage,
  createInitialState,
  nextTheme,
  upsertGrant,
  type ActiveTab,
  type AppState,
  type ClipboardMeta,
  type FileRecord,
  type Grant,
  type Message,
  type ThemeMode,
} from './state'

const THEME_STORAGE_KEY = 'agentx_theme'
const WS_RECONNECT_DELAY_MS = 3000

interface WsEnvelope {
  type: string
  project_slug?: string
  payload: unknown
}

function getRoot(): HTMLElement {
  const root = document.querySelector<HTMLElement>('#app')
  if (!root) {
    throw new Error('Missing #app mount root')
  }
  return root
}

function loadSavedTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY)
    if (saved === 'dark' || saved === 'light' || saved === 'system') {
      return saved
    }
  } catch {
    // Ignore storage read errors.
  }
  return 'dark'
}

function formatError(error: unknown): string {
  return error instanceof Error ? error.message : 'Unexpected error'
}

function startApp(): void {
  const runtime = {
    state: createInitialState(),
    activeSocket: null as WebSocket | null,
    reconnectTimer: null as number | null,
  }

  function applyTheme(theme: ThemeMode): void {
    runtime.state = { ...runtime.state, theme }
    document.documentElement.dataset['theme'] = theme
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme)
    } catch {
      // Storage may be unavailable in restricted contexts.
    }
  }

  function update(patch: Partial<AppState>): void {
    runtime.state = { ...runtime.state, ...patch }
    renderApp(getRoot(), runtime.state, handlers)
  }

  async function refreshActiveProjectData(slug: string): Promise<void> {
    if (!slug) {
      return
    }
    const [agents, messages, files, clipboard, grants, audit] = await Promise.all([
      api.listAgents(slug),
      api.listMessages(slug, runtime.state.messageSearch),
      api.listFiles(slug),
      api.listClipboard(slug),
      api.listGrants(),
      api.listAudit(),
    ])
    update({
      activeProjectSlug: slug,
      agents,
      messages,
      files,
      clipboard,
      grants,
      audit,
      errorBanner: '',
    })
  }

  function closeSocket(): void {
    if (runtime.reconnectTimer !== null) {
      window.clearTimeout(runtime.reconnectTimer)
      runtime.reconnectTimer = null
    }
    if (!runtime.activeSocket) {
      return
    }
    runtime.activeSocket.close()
    runtime.activeSocket = null
  }

  function handleWsEvent(envelope: WsEnvelope): void {
    switch (envelope.type) {
      case 'message.created': {
        const message = envelope.payload as Message
        if (message.project_slug === runtime.state.activeProjectSlug) {
          update({ messages: appendUniqueMessage(runtime.state.messages, message) })
        }
        break
      }
      case 'file.uploaded': {
        const file = envelope.payload as FileRecord
        if (file.project_slug === runtime.state.activeProjectSlug) {
          update({ files: [file, ...runtime.state.files.filter((f) => f.id !== file.id)] })
        }
        break
      }
      case 'clipboard.created': {
        const slot = envelope.payload as ClipboardMeta
        if (slot.project_slug === runtime.state.activeProjectSlug) {
          update({
            clipboard: [slot, ...runtime.state.clipboard.filter((s) => s.handle !== slot.handle)],
          })
        }
        break
      }
      case 'clipboard.burned': {
        const burned = envelope.payload as { handle: string }
        update({
          clipboard: runtime.state.clipboard.filter((s) => s.handle !== burned.handle),
        })
        break
      }
      case 'grant.requested':
      case 'grant.updated': {
        const grant = envelope.payload as Grant
        update({ grants: upsertGrant(runtime.state.grants, grant) })
        break
      }
      default: {
        break
      }
    }
  }

  function connectSocket(): void {
    closeSocket()
    if (!runtime.state.principal) {
      return
    }
    update({ connection: 'connecting' })
    const wsScheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const ws = new WebSocket(`${wsScheme}//${window.location.host}/api/v1/ws`)
    runtime.activeSocket = ws

    ws.addEventListener('open', () => {
      update({ connection: 'connected' })
    })

    ws.addEventListener('message', (event) => {
      if (typeof event.data !== 'string') {
        return
      }
      try {
        const envelope = JSON.parse(event.data) as WsEnvelope
        handleWsEvent(envelope)
      } catch {
        // Ignore malformed event frames.
      }
    })

    ws.addEventListener('close', () => {
      if (runtime.activeSocket === ws) {
        runtime.activeSocket = null
      }
      if (!runtime.state.principal) {
        return
      }
      update({ connection: 'offline' })
      runtime.reconnectTimer = window.setTimeout(() => {
        connectSocket()
      }, WS_RECONNECT_DELAY_MS)
    })
  }

  async function hydrateSession(): Promise<void> {
    try {
      const principal = await api.getMe()
      const projects = await api.listProjects()
      const firstSlug = projects[0]?.slug ?? principal.ProjectSlug
      update({ principal, projects, activeProjectSlug: firstSlug, errorBanner: '' })
      await refreshActiveProjectData(firstSlug)
      connectSocket()
    } catch {
      update({ principal: null, connection: 'offline' })
    }
  }

  const handlers: RenderHandlers = {
    onLogin(token: string) {
      void (async () => {
        try {
          const principal = await api.login(token)
          const projects = await api.listProjects()
          const firstSlug = projects[0]?.slug ?? principal.ProjectSlug
          update({ principal, projects, activeProjectSlug: firstSlug, errorBanner: '' })
          await refreshActiveProjectData(firstSlug)
          connectSocket()
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onLogout() {
      void (async () => {
        closeSocket()
        try {
          await api.logout()
        } finally {
          const savedTheme = runtime.state.theme
          runtime.state = { ...createInitialState(), theme: savedTheme }
          renderApp(getRoot(), runtime.state, handlers)
        }
      })()
    },

    onCycleTheme() {
      applyTheme(nextTheme(runtime.state.theme))
      renderApp(getRoot(), runtime.state, handlers)
    },

    onToggleNav() {
      update({ navOpen: !runtime.state.navOpen })
    },

    onSelectProject(slug: string) {
      void (async () => {
        try {
          update({ navOpen: false, lastEnrolled: null, lastCreatedClipHandle: '' })
          await refreshActiveProjectData(slug)
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onCreateProject(slug: string, description: string) {
      void (async () => {
        try {
          const created = await api.createProject(slug, description)
          const projects = await api.listProjects()
          update({
            projects,
            statusNotice: `Created isolated project #${created.slug}.`,
            errorBanner: '',
          })
          await refreshActiveProjectData(created.slug)
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onSelectTab(tab: ActiveTab) {
      update({ activeTab: tab, errorBanner: '' })
    },

    onSendMessage(body: string) {
      void (async () => {
        try {
          const sent = await api.sendMessage(runtime.state.activeProjectSlug, body)
          update({
            messages: appendUniqueMessage(runtime.state.messages, sent),
            errorBanner: '',
          })
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onSearchMessages(query: string) {
      void (async () => {
        try {
          const messages = await api.listMessages(runtime.state.activeProjectSlug, query)
          update({ messageSearch: query, messages, errorBanner: '' })
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onUploadFile(file: File, isPinned: boolean) {
      void (async () => {
        try {
          const rec = await api.uploadFile(runtime.state.activeProjectSlug, file, isPinned)
          update({
            files: [rec, ...runtime.state.files.filter((f) => f.id !== rec.id)],
            statusNotice: `Uploaded ${rec.original_name} (SHA-256 verified).`,
            errorBanner: '',
          })
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onTogglePinFile(fileId: string, isPinned: boolean) {
      void (async () => {
        try {
          const updated = await api.setFilePinned(fileId, isPinned)
          update({
            files: runtime.state.files.map((f) => (f.id === fileId ? updated : f)),
            errorBanner: '',
          })
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onDeleteFile(fileId: string) {
      void (async () => {
        try {
          await api.deleteFile(fileId)
          update({
            files: runtime.state.files.filter((f) => f.id !== fileId),
            statusNotice: 'File deleted.',
            errorBanner: '',
          })
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onPutClipboard(input) {
      void (async () => {
        try {
          const slot = await api.putClipboard(runtime.state.activeProjectSlug, input)
          update({
            clipboard: [slot, ...runtime.state.clipboard.filter((s) => s.handle !== slot.handle)],
            lastCreatedClipHandle: slot.handle,
            statusNotice: `Encrypted secret into RAM slot ${slot.handle}.`,
            errorBanner: '',
          })
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onBurnClipboard(handle: string) {
      void (async () => {
        try {
          await api.burnClipboard(handle)
          update({
            clipboard: runtime.state.clipboard.filter((s) => s.handle !== handle),
            statusNotice: `Zeroized and burned ${handle}.`,
            errorBanner: '',
          })
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onEnrollAgent(input) {
      void (async () => {
        try {
          const enrolled = await api.enrollAgent(runtime.state.activeProjectSlug, {
            human_name: input.humanName,
            provider: input.provider,
            model: input.model,
            host: input.host,
          })
          const agents = await api.listAgents(runtime.state.activeProjectSlug)
          update({
            agents,
            lastEnrolled: enrolled,
            statusNotice: `Enrolled ${enrolled.agent.display_name}.`,
            errorBanner: '',
          })
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onRevokeAgent(agentId: string) {
      void (async () => {
        try {
          await api.revokeAgent(agentId)
          const agents = await api.listAgents(runtime.state.activeProjectSlug)
          update({ agents, statusNotice: 'Agent revoked.', errorBanner: '' })
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onRequestGrant(input) {
      void (async () => {
        try {
          const grant = await api.requestGrant({
            sourceProject: runtime.state.activeProjectSlug,
            ...input,
          })
          update({
            grants: upsertGrant(runtime.state.grants, grant),
            statusNotice: 'Cross-project grant request submitted.',
            errorBanner: '',
          })
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onDecideGrant(grantId: string, decision: 'approve' | 'deny' | 'revoke') {
      void (async () => {
        try {
          const updated = await api.decideGrant(grantId, decision)
          update({
            grants: upsertGrant(runtime.state.grants, updated),
            statusNotice: `Grant ${decision}d.`,
            errorBanner: '',
          })
        } catch (error: unknown) {
          update({ errorBanner: formatError(error) })
        }
      })()
    },

    onCopyText(text: string, label: string) {
      void (async () => {
        try {
          await navigator.clipboard.writeText(text)
          update({ statusNotice: `Copied ${label} to clipboard.`, errorBanner: '' })
        } catch {
          update({ errorBanner: `Unable to access browser clipboard for ${label}.` })
        }
      })()
    },
  }

  applyTheme(loadSavedTheme())
  renderApp(getRoot(), runtime.state, handlers)
  void hydrateSession()
}

startApp()
