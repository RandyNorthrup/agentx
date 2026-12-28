import axe from 'axe-core'
import { describe, expect, it, vi } from 'vitest'

import * as api from '../src/api'
import { renderApp, type RenderHandlers } from '../src/render'
import {
  appendUniqueMessage,
  createInitialState,
  formatBytes,
  nextTheme,
  pendingGrantCount,
  shortDigest,
  upsertGrant,
  type AppState,
} from '../src/state'

function stubHandlers(overrides: Partial<RenderHandlers> = {}): RenderHandlers {
  return {
    onLogin: vi.fn(),
    onLogout: vi.fn(),
    onCycleTheme: vi.fn(),
    onToggleNav: vi.fn(),
    onSelectProject: vi.fn(),
    onCreateProject: vi.fn(),
    onSelectTab: vi.fn(),
    onSendMessage: vi.fn(),
    onSearchMessages: vi.fn(),
    onUploadFile: vi.fn(),
    onTogglePinFile: vi.fn(),
    onDeleteFile: vi.fn(),
    onPutClipboard: vi.fn(),
    onBurnClipboard: vi.fn(),
    onEnrollAgent: vi.fn(),
    onRevokeAgent: vi.fn(),
    onRequestGrant: vi.fn(),
    onDecideGrant: vi.fn(),
    onCopyText: vi.fn(),
    ...overrides,
  }
}

function sampleAuthedState(overrides: Partial<AppState> = {}): AppState {
  return {
    ...createInitialState(),
    connection: 'connected',
    principal: {
      Role: 'admin',
      AgentID: 'admin',
      ProjectID: '',
      ProjectSlug: '',
      DisplayName: 'Operator · admin',
      Handle: 'operator@admin',
    },
    projects: [
      {
        id: 'p1',
        slug: 'billing-api',
        description: 'Billing service',
        created_at: '2026-12-28T12:00:00Z',
      },
      { id: 'p2', slug: 'frontend', description: 'Web app', created_at: '2026-12-28T12:00:00Z' },
    ],
    activeProjectSlug: 'billing-api',
    agents: [
      {
        id: 'a1',
        project_id: 'p1',
        project_slug: 'billing-api',
        human_name: 'Maya',
        handle: 'maya@billing-api',
        display_name: 'Maya · billing-api',
        provider: 'anthropic',
        model: 'claude',
        host: 'linux-box',
        role: 'agent',
        created_at: '2026-12-28T12:00:00Z',
      },
    ],
    messages: [
      {
        id: 'm1',
        project_id: 'p1',
        project_slug: 'billing-api',
        sender_agent_id: 'a1',
        sender_display_name: 'Maya · billing-api',
        sender_handle: 'maya@billing-api',
        body: 'Tests green <script>alert(1)</script> — check clip:abc123',
        created_at: '2026-12-28T12:01:00Z',
      },
    ],
    files: [
      {
        id: 'f1',
        project_id: 'p1',
        project_slug: 'billing-api',
        uploader_agent_id: 'a1',
        uploader_display_name: 'Maya · billing-api',
        original_name: 'schema.sql',
        content_type: 'text/plain',
        size_bytes: 2048,
        sha256: 'a'.repeat(64),
        pinned: false,
        created_at: '2026-12-28T12:01:00Z',
      },
    ],
    clipboard: [
      {
        id: 'c1',
        handle: 'clip:abc123',
        project_id: 'p1',
        project_slug: 'billing-api',
        creator_agent_id: 'a1',
        creator_display_name: 'Maya · billing-api',
        label: 'db-pass',
        allow_raw_read: false,
        max_reads: 1,
        remaining_reads: 1,
        size_bytes: 24,
        created_at: '2026-12-28T12:01:00Z',
        expires_at: '2026-12-28T12:06:00Z',
      },
    ],
    grants: [
      {
        id: 'g1',
        source_project_id: 'p1',
        source_project_slug: 'billing-api',
        target_project_id: 'p2',
        target_project_slug: 'frontend',
        requester_agent_id: 'a1',
        requester_display_name: 'Maya · billing-api',
        scopes: ['chat:read'],
        reason: 'Coordinate release tag',
        status: 'pending',
        created_at: '2026-12-28T12:01:00Z',
        expires_at: '2026-12-28T12:16:00Z',
      },
      {
        id: 'g2',
        source_project_id: 'p2',
        source_project_slug: 'frontend',
        target_project_id: 'p1',
        target_project_slug: 'billing-api',
        requester_agent_id: 'a2',
        requester_display_name: 'Ethan · frontend',
        scopes: ['file:read'],
        reason: 'Read API schema',
        status: 'approved',
        created_at: '2026-12-28T12:02:00Z',
        expires_at: '2026-12-28T12:17:00Z',
      },
    ],
    audit: [
      {
        id: 'ev1',
        actor_id: 'a1',
        actor_display: 'Maya · billing-api',
        action: 'chat:read',
        outcome: 'denied',
        detail: 'cross-project isolation boundary',
        created_at: '2026-12-28T12:01:00Z',
      },
      {
        id: 'ev2',
        actor_id: 'a1',
        actor_display: 'Maya · billing-api',
        action: 'chat.secret_blocked',
        outcome: 'blocked',
        detail: 'github_pat',
        created_at: '2026-12-28T12:02:00Z',
      },
      {
        id: 'ev3',
        actor_id: 'admin',
        actor_display: 'Operator · admin',
        action: 'project.create',
        outcome: 'ok',
        detail: 'billing-api',
        created_at: 'not-a-date',
      },
    ],
    ...overrides,
  }
}

describe('state helpers', () => {
  it('cycles theme modes and computes helpers cleanly', () => {
    expect(nextTheme('dark')).toBe('light')
    expect(nextTheme('light')).toBe('system')
    expect(nextTheme('system')).toBe('dark')
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(2048)).toBe('2.0 KiB')
    expect(formatBytes(2 * 1024 * 1024)).toBe('2.0 MiB')
    expect(shortDigest('abcdef0123456789')).toBe('abcdef012345')

    const state = sampleAuthedState()
    expect(pendingGrantCount(state.grants)).toBe(1)
    expect(appendUniqueMessage(state.messages, state.messages[0]!)).toHaveLength(1)
    expect(
      appendUniqueMessage(state.messages, { ...state.messages[0]!, id: 'm2', body: 'second' }),
    ).toHaveLength(2)
    expect(upsertGrant(state.grants, { ...state.grants[0]!, status: 'approved' })[0]?.status).toBe(
      'approved',
    )
  })
})

describe('renderApp accessibility, XSS safety, and full interactive workflows', () => {
  it('renders login screen with error banner and light/system theme icons, submits token, zero axe violations', async () => {
    document.body.innerHTML = '<div id="app"></div>'
    const root = document.querySelector<HTMLElement>('#app')!
    const onLogin = vi.fn()
    renderApp(
      root,
      { ...createInitialState(), theme: 'light', errorBanner: 'Invalid token' },
      stubHandlers({ onLogin }),
    )
    expect(root.querySelector('[role="alert"]')?.textContent).toBe('Invalid token')

    // Empty submit does nothing.
    root.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }))
    expect(onLogin).not.toHaveBeenCalled()

    const input = root.querySelector<HTMLInputElement>('#login-token')!
    input.value = 'agx_adm_example'
    root.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }))
    expect(onLogin).toHaveBeenCalledWith('agx_adm_example')

    const results = await axe.run(root)
    expect(results.violations).toEqual([])
  })

  it('renders workspace with attribution, zero XSS, keyboard tab nav, and zero axe violations across all tabs', async () => {
    document.body.innerHTML = '<div id="app"></div>'
    const root = document.querySelector<HTMLElement>('#app')!
    const onSelectTab = vi.fn()
    const onSelectProject = vi.fn()
    const onCreateProject = vi.fn()
    const onSendMessage = vi.fn()
    const onSearchMessages = vi.fn()
    const onEnrollAgent = vi.fn()
    const onRevokeAgent = vi.fn()
    const onCopyText = vi.fn()

    renderApp(
      root,
      sampleAuthedState({
        theme: 'system',
        errorBanner: 'Sample warning',
        statusNotice: 'Saved',
        lastEnrolled: {
          agent: sampleAuthedState().agents[0]!,
          token: 'agx_agt_once',
          ca_sha256: 'b'.repeat(64),
        },
      }),
      stubHandlers({
        onSelectTab,
        onSelectProject,
        onCreateProject,
        onSendMessage,
        onSearchMessages,
        onEnrollAgent,
        onRevokeAgent,
        onCopyText,
      }),
    )

    const main = root.querySelector('main')
    expect(main?.getAttribute('aria-label')).toBe('Project workspace')
    expect(root.textContent).toContain('Maya · billing-api')
    expect(root.textContent).toContain('maya@billing-api')
    expect(root.querySelectorAll('script')).toHaveLength(0)

    // Keyboard tab navigation: ArrowRight, ArrowLeft, Home, End, and benign key.
    const tabs = [...root.querySelectorAll<HTMLButtonElement>('[role="tab"]')]
    const chatTab = tabs[0]!
    const rightEvent = new KeyboardEvent('keydown', { key: 'ArrowRight', cancelable: true })
    chatTab.dispatchEvent(rightEvent)
    expect(rightEvent.defaultPrevented).toBe(true)
    expect(onSelectTab).toHaveBeenCalledWith('files')

    chatTab.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', cancelable: true }))
    expect(onSelectTab).toHaveBeenCalledWith('audit')

    chatTab.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', cancelable: true }))
    chatTab.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', cancelable: true }))
    expect(onSelectTab).toHaveBeenCalledWith('chat')

    const benignEvent = new KeyboardEvent('keydown', { key: 'a', cancelable: true })
    chatTab.dispatchEvent(benignEvent)
    expect(benignEvent.defaultPrevented).toBe(false)

    // Sidebar project selection + pending grant shortcut + create project.
    const projectButtons = [...root.querySelectorAll<HTMLButtonElement>('.project-btn')]
    projectButtons[1]?.click()
    expect(onSelectProject).toHaveBeenCalledWith('frontend')

    root.querySelector<HTMLButtonElement>('.btn-amber')?.click()
    expect(onSelectTab).toHaveBeenCalledWith('grants')

    const slugInput = root.querySelector<HTMLInputElement>('#new-project-slug')!
    slugInput.value = 'ops'
    slugInput.form!.dispatchEvent(new Event('submit', { cancelable: true }))
    expect(onCreateProject).toHaveBeenCalledWith('ops', '')

    // Chat search + composer Enter submit + button submit.
    const searchInput = root.querySelector<HTMLInputElement>('#chat-search')!
    searchInput.value = 'green'
    searchInput.form!.dispatchEvent(new Event('submit', { cancelable: true }))
    expect(onSearchMessages).toHaveBeenCalledWith('green')

    const composer = root.querySelector<HTMLTextAreaElement>('#chat-body')!
    composer.value = 'Hello from keyboard'
    composer.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', cancelable: true }))
    expect(onSendMessage).toHaveBeenCalledWith('Hello from keyboard')

    composer.value = 'Hello from submit'
    composer.form!.dispatchEvent(new Event('submit', { cancelable: true }))
    expect(onSendMessage).toHaveBeenCalledWith('Hello from submit')

    // Aside: revoke agent, copy enrolled token, enroll new agent.
    const revokeAgentButton = [...root.querySelectorAll('button')].find(
      (b) => b.textContent === 'Revoke',
    )
    revokeAgentButton?.click()
    expect(onRevokeAgent).toHaveBeenCalledWith('a1')

    const copyTokenButton = [...root.querySelectorAll('button')].find(
      (b) => b.textContent === 'Copy Token',
    )
    copyTokenButton?.click()
    expect(onCopyText).toHaveBeenCalledWith('agx_agt_once', 'agent token')

    const enrollHost = root.querySelector<HTMLInputElement>('#enroll-host')!
    enrollHost.value = 'mac-pc'
    enrollHost.form!.dispatchEvent(new Event('submit', { cancelable: true }))
    expect(onEnrollAgent).toHaveBeenCalledWith({
      humanName: '',
      provider: 'any',
      model: '',
      host: 'mac-pc',
    })

    // Run axe-core WCAG audit on every tab.
    for (const tab of ['chat', 'files', 'clipboard', 'grants', 'audit'] as const) {
      renderApp(root, sampleAuthedState({ activeTab: tab }), stubHandlers())
      const auditResult = await axe.run(root)
      expect(auditResult.violations).toEqual([])
    }
  })

  it('exercises files, clipboard, grants forms and empty states cleanly', () => {
    document.body.innerHTML = '<div id="app"></div>'
    const root = document.querySelector<HTMLElement>('#app')!

    // Files tab actions.
    const onTogglePinFile = vi.fn()
    const onDeleteFile = vi.fn()
    renderApp(
      root,
      sampleAuthedState({ activeTab: 'files' }),
      stubHandlers({ onTogglePinFile, onDeleteFile }),
    )
    ;[...root.querySelectorAll('button')].find((b) => b.textContent === 'Pin')?.click()
    expect(onTogglePinFile).toHaveBeenCalledWith('f1', true)
    ;[...root.querySelectorAll('button')].find((b) => b.textContent === 'Delete')?.click()
    expect(onDeleteFile).toHaveBeenCalledWith('f1')

    // Clipboard tab form + copy + burn.
    const onPutClipboard = vi.fn()
    const onBurnClipboard = vi.fn()
    const onCopyText = vi.fn()
    renderApp(
      root,
      sampleAuthedState({ activeTab: 'clipboard', lastCreatedClipHandle: 'clip:new1' }),
      stubHandlers({ onPutClipboard, onBurnClipboard, onCopyText }),
    )
    const clipLabel = root.querySelector<HTMLInputElement>('#clip-label')!
    const clipSecret = root.querySelector<HTMLInputElement>('#clip-secret')!
    clipLabel.value = 'api-key'
    clipSecret.value = 'secret-val'
    clipLabel.form!.dispatchEvent(new Event('submit', { cancelable: true }))
    expect(onPutClipboard).toHaveBeenCalledWith({
      label: 'api-key',
      secret: 'secret-val',
      ttlSeconds: 300,
      maxReads: 1,
      allowRawRead: false,
    })
    ;[...root.querySelectorAll('button')].find((b) => b.textContent === 'Copy Handle')?.click()
    expect(onCopyText).toHaveBeenCalledWith('clip:new1', 'clipboard handle')
    ;[...root.querySelectorAll('button')].find((b) => b.textContent === 'Burn Now')?.click()
    expect(onBurnClipboard).toHaveBeenCalledWith('clip:abc123')

    // Grants tab form + approve/deny/revoke.
    const onRequestGrant = vi.fn()
    const onDecideGrant = vi.fn()
    renderApp(
      root,
      sampleAuthedState({ activeTab: 'grants' }),
      stubHandlers({ onRequestGrant, onDecideGrant }),
    )
    const targetInput = root.querySelector<HTMLInputElement>('#grant-target')!
    const reasonInput = root.querySelector<HTMLInputElement>('#grant-reason')!
    targetInput.value = 'frontend'
    reasonInput.value = 'Need build artifacts'
    targetInput.form!.dispatchEvent(new Event('submit', { cancelable: true }))
    expect(onRequestGrant).toHaveBeenCalledWith({
      targetProject: 'frontend',
      scopes: ['chat:read'],
      reason: 'Need build artifacts',
      ttlSeconds: 900,
    })
    ;[...root.querySelectorAll('button')].find((b) => b.textContent === 'Approve')?.click()
    ;[...root.querySelectorAll('button')].find((b) => b.textContent === 'Deny')?.click()
    expect(onDecideGrant).toHaveBeenCalledWith('g1', 'approve')
    expect(onDecideGrant).toHaveBeenCalledWith('g1', 'deny')

    // Empty states for all tabs.
    for (const tab of ['chat', 'files', 'clipboard', 'grants', 'audit'] as const) {
      renderApp(
        root,
        sampleAuthedState({
          activeTab: tab,
          agents: [],
          messages: [],
          files: [],
          clipboard: [],
          grants: [],
          audit: [],
        }),
        stubHandlers(),
      )
      expect(root.querySelector('.empty-state')).not.toBeNull()
    }
  })
})

describe('api client', () => {
  it('covers all REST endpoints and error handling explicitly', async () => {
    expect(api.encodeUtf8Base64('hello-secret')).toBe('aGVsbG8tc2VjcmV0')

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        Response.json({ error: 'project isolation boundary' }, { status: 403 }),
      )
      .mockResolvedValueOnce(new Response('plain error', { status: 500 }))
      .mockResolvedValueOnce(Response.json({ principal: { Role: 'admin' } }))
      .mockResolvedValueOnce(new Response('', { status: 200 }))
      .mockResolvedValueOnce(Response.json({ principal: { Role: 'admin' } }))
      .mockResolvedValueOnce(Response.json({ projects: [{ id: 'p1', slug: 'alpha' }] }))
      .mockResolvedValueOnce(Response.json({ project: { id: 'p2', slug: 'beta' } }))
      .mockResolvedValueOnce(Response.json({ agents: [] }))
      .mockResolvedValueOnce(Response.json({ agent: { id: 'a1' }, token: 't', ca_sha256: 'c' }))
      .mockResolvedValueOnce(new Response('', { status: 200 }))
      .mockResolvedValueOnce(Response.json({ messages: [] }))
      .mockResolvedValueOnce(Response.json({ message: { id: 'm1', body: 'hi' } }))
      .mockResolvedValueOnce(Response.json({ files: [] }))
      .mockResolvedValueOnce(Response.json({ file: { id: 'f1' } }))
      .mockResolvedValueOnce(Response.json({ file: { id: 'f1', pinned: true } }))
      .mockResolvedValueOnce(new Response('', { status: 200 }))
      .mockResolvedValueOnce(Response.json({ items: [] }))
      .mockResolvedValueOnce(Response.json({ slot: { handle: 'clip:123' } }))
      .mockResolvedValueOnce(new Response('', { status: 200 }))
      .mockResolvedValueOnce(Response.json({ grants: [] }))
      .mockResolvedValueOnce(Response.json({ grant: { id: 'g1' } }))
      .mockResolvedValueOnce(Response.json({ grant: { id: 'g1', status: 'approved' } }))
      .mockResolvedValueOnce(Response.json({ events: [] }))

    vi.stubGlobal('fetch', fetchMock)
    await expect(api.listMessages('beta', '')).rejects.toThrow('project isolation boundary')
    await expect(api.listMessages('beta', 'q')).rejects.toThrow('plain error')
    const loggedIn = await api.login('tok')
    expect(loggedIn.Role).toBe('admin')
    await api.logout()
    const me = await api.getMe()
    expect(me.Role).toBe('admin')
    expect(await api.listProjects()).toHaveLength(1)
    const createdProject = await api.createProject('beta', 'desc')
    expect(createdProject.slug).toBe('beta')
    expect(await api.listAgents('alpha')).toEqual([])
    const enrolled = await api.enrollAgent('alpha', {
      human_name: '',
      provider: 'any',
      model: '',
      host: '',
    })
    expect(enrolled.token).toBe('t')
    await api.revokeAgent('a1')
    expect(await api.listMessages('alpha', 'search')).toEqual([])
    const sentMessage = await api.sendMessage('alpha', 'hi')
    expect(sentMessage.id).toBe('m1')
    expect(await api.listFiles('alpha')).toEqual([])
    const mockFile = new File(['abc'], 'a.txt', { type: 'text/plain' })
    const uploaded = await api.uploadFile('alpha', mockFile, true)
    expect(uploaded.id).toBe('f1')
    const pinned = await api.setFilePinned('f1', true)
    expect(pinned.pinned).toBe(true)
    await api.deleteFile('f1')
    expect(await api.listClipboard('alpha')).toEqual([])
    const slot = await api.putClipboard('alpha', {
      label: 'k',
      secret: 'v',
      ttlSeconds: 60,
      maxReads: 1,
      allowRawRead: false,
    })
    expect(slot.handle).toBe('clip:123')
    await api.burnClipboard('clip:123')
    expect(await api.listGrants()).toEqual([])
    const requestedGrant = await api.requestGrant({
      sourceProject: 'alpha',
      targetProject: 'beta',
      scopes: ['chat:read'],
      reason: 'sync',
      ttlSeconds: 60,
    })
    expect(requestedGrant.id).toBe('g1')
    const approvedGrant = await api.decideGrant('g1', 'approve')
    expect(approvedGrant.status).toBe('approved')
    expect(await api.listAudit()).toEqual([])
    vi.unstubAllGlobals()
  })
})
