import { execFile, spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { expect, test, type Page } from '@playwright/test'

const username = 'e2e-admin'
const password = 'local-ui-fixture'
const actor = `${username} (admin)`

async function signIn(page: Page, enteredPassword = password) {
  await page.getByLabel('username').fill(username)
  await page.getByLabel('password').fill(enteredPassword)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
}

async function openTab(page: Page, name: string) {
  await page.getByRole('navigation').getByRole('button', { name, exact: true }).click()
  await expect(page.getByRole('heading', { name, exact: true })).toBeVisible()
}

function rowWithCell(page: Page, name: string) {
  return page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) })
}

test('local sign-in rejects a wrong password, persists across reload and logs out', async ({ page }) => {
  await page.goto('/ui/')
  const signInButton = page.getByRole('button', { name: 'Sign in', exact: true })
  await expect(page.getByText('Sign in with a local admin account.')).toBeVisible()
  await expect(signInButton).toBeDisabled()

  await signIn(page, 'incorrect')
  await expect(page.getByText('invalid username or password')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Log out' })).toHaveCount(0)

  await signIn(page)
  await expect(page.getByRole('banner')).toContainText(actor)
  await page.reload()
  await expect(page.getByRole('banner')).toContainText(actor)
  await expect(page.getByRole('heading', { name: 'Agents', exact: true })).toBeVisible()

  await page.getByRole('button', { name: 'Log out' }).click()
  await expect(signInButton).toBeVisible()
  await page.reload()
  await expect(signInButton).toBeVisible()
})

test('keeps policy edits after restarting the gateway with the same database', async ({ page, request }) => {
  const workDir = await mkdtemp(join(tmpdir(), 'gateway-ui-restart-'))
  const binary = join(workDir, 'spidercob')
  let stopGateway: (() => Promise<void>) | undefined
  try {
    const listener = createServer().listen(0, '127.0.0.1')
    await once(listener, 'listening')
    const address = listener.address()
    await new Promise<void>((resolve, reject) => {
      listener.close((error) => error ? reject(error) : resolve())
    })
    if (!address || typeof address === 'string') throw new Error('missing fixture port')

    const listen = `127.0.0.1:${address.port}`
    const baseURL = `http://${listen}`
    const startGateway = async () => {
      const gateway = spawn(binary, ['-config', 'config.json'], { cwd: workDir, stdio: ['ignore', 'ignore', 'pipe'] })
      let logs = ''
      gateway.stderr.on('data', (chunk) => { logs += chunk })
      gateway.on('error', (error) => { logs += error.message })
      const closed = new Promise<void>((resolve) => { gateway.once('close', () => resolve()) })
      stopGateway = async () => {
        gateway.kill('SIGTERM')
        await closed
      }
      await expect.poll(async () => {
        if (gateway.exitCode !== null || !gateway.pid) return logs
        try {
          return (await request.get(`${baseURL}/readyz`, { timeout: 1000 })).status()
        } catch {
          return 'not ready'
        }
      }).toBe(200)
    }
    await writeFile(join(workDir, 'users.csv'), `username,password,groups\n${username},${password},admin\n`)
    await writeFile(join(workDir, 'config.json'), JSON.stringify({
      listen,
      issuer: baseURL,
      store_db_path: 'spidercob.db',
      local_admin_group: 'admin',
      seed_users_csv_path: 'users.csv',
      nodes: [{ name: 'echo', transport: 'streamable_http', upstream_url: `${baseURL}/missing-upstream` }],
      policies: [{ group: 'admin', node: 'echo', rule_type: 'allow', methods: ['initialize'] }],
    }))
    await promisify(execFile)('go', ['build', '-o', binary, './cmd/spidercob'], {
      cwd: fileURLToPath(new URL('../../', import.meta.url)),
    })

    const openPolicies = async () => {
      await page.goto(`${baseURL}/ui/`)
      await signIn(page)
      await openTab(page, 'Policies')
    }
    const methods = page.getByRole('row')
      .filter({ has: page.locator('input[value="admin"]') }).getByRole('textbox').nth(2)

    await startGateway()
    await openPolicies()
    await expect(methods).toHaveValue('initialize')
    await methods.fill('tools/list')
    const saved = page.waitForResponse((response) =>
      response.request().method() === 'PUT' && new URL(response.url()).pathname === '/admin/policies')
    page.once('dialog', (dialog) => dialog.accept())
    await page.getByRole('button', { name: 'Save policy set' }).click()
    expect((await saved).status()).toBe(204)

    await stopGateway?.()
    await page.context().clearCookies()
    await startGateway()
    await openPolicies()
    await expect(methods).toHaveValue('tools/list')
  } finally {
    await stopGateway?.()
    await rm(workDir, { recursive: true, force: true })
  }
})

test.describe('signed-in admin', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/ui/')
    await signIn(page)
    await expect(page.getByRole('banner')).toContainText(actor)
  })

  for (const kind of ['agent', 'proxy'] as const) {
    test(`creates, lists and revokes a ${kind}`, async ({ page }) => {
      await openTab(page, kind === 'agent' ? 'Agents' : 'Proxies')
      const name = `ui-${kind}-${randomUUID()}`
      await page.getByPlaceholder(`new ${kind} name`).fill(name)
      await page.getByRole('button', { name: `Create ${kind}` }).click()

      const dismiss = page.getByRole('button', { name: "I've copied it, dismiss" })
      const credentials = page.getByText(/client_id: .*secret: \S+/)
      await expect(credentials).toBeVisible()
      const row = rowWithCell(page, name)
      await expect(row.getByRole('cell', { name: 'active', exact: true })).toBeVisible()
      await dismiss.click()
      await expect(credentials).toHaveCount(0)

      await row.getByRole('button', { name: 'Revoke' }).click()
      await expect(row.getByRole('cell', { name: /^revoked / })).toBeVisible()
      await expect(row.getByRole('button', { name: 'Revoke' })).toHaveCount(0)
    })
  }

  test('creates a group, manages membership and deletes it', async ({ page }) => {
    await openTab(page, 'Groups')
    const name = `ui-group-${randomUUID()}`
    const groupName = page.getByPlaceholder('new group name')
    const create = page.getByRole('button', { name: 'Create group' })
    await groupName.fill(name)
    await create.click()
    const row = rowWithCell(page, name)
    await expect(row).toBeVisible()

    await groupName.fill(name)
    await create.click()
    await expect(page.getByText('group already exists')).toBeVisible()

    await page.getByRole('combobox').filter({ has: page.getByRole('option', { name, exact: true }) }).selectOption(name)
    const identifier = page.getByPlaceholder('username or client_id')
    await identifier.fill(username)
    await page.getByRole('button', { name: 'Add to group' }).click()
    await expect(identifier).toHaveValue('')
    await identifier.fill(username)
    const removed = page.waitForResponse((response) =>
      response.request().method() === 'DELETE' &&
      new URL(response.url()).pathname === `/admin/groups/${name}/members/user/${username}`)
    await page.getByRole('button', { name: 'Remove from group' }).click()
    expect((await removed).status()).toBe(204)

    await row.getByRole('button', { name: 'Delete' }).click()
    await expect(row).toHaveCount(0)
  })

  test('saves a rule, inspects it in the matrix and confirms its removal', async ({ page }) => {
    await openTab(page, 'Policies')
    const matrix = page.getByRole('button', { name: 'Matrix', exact: true })
    const save = page.getByRole('button', { name: 'Save policy set' })
    const adminRow = page.getByRole('row').filter({
      has: page.getByRole('rowheader', { name: 'admin', exact: true }),
    })
    await matrix.click()
    await expect(page.getByRole('columnheader', { name: 'echo', exact: true })).toBeVisible()
    await expect(adminRow.getByRole('cell', { name: '—', exact: true })).toBeVisible()

    await page.getByRole('button', { name: 'List', exact: true }).click()
    await page.getByRole('button', { name: 'Add rule' }).click()
    const draft = page.getByRole('row').filter({ has: page.getByRole('button', { name: 'Remove', exact: true }) }).last()
    const [group, node, methods, tools] = [0, 1, 2, 3].map((index) => draft.getByRole('textbox').nth(index))
    await group.fill('admin')
    await node.fill('echo')
    await methods.pressSequentially('tools/list,tools/call,')
    await tools.pressSequentially('first, second,')
    await expect(methods).toHaveValue('tools/list,tools/call,')
    await expect(tools).toHaveValue('first, second,')
    await save.click()

    await matrix.click()
    await adminRow.getByRole('cell', { name: 'partial', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'admin → echo' })).toBeVisible()
    await expect(page.getByRole('listitem')).toContainText('allow — methods: tools/list, tools/call, tools: first, second')
    await page.getByRole('button', { name: 'Edit in list view' }).click()
    const persisted = page.getByRole('row').filter({ has: page.locator('input[value="admin"]') })
    await persisted.getByRole('button', { name: 'Remove' }).click()
    await expect(page.getByText('1 existing rule(s) will be removed if you save now.')).toBeVisible()
    page.once('dialog', (dialog) => dialog.accept())
    await save.click()
    await matrix.click()
    await expect(adminRow.getByRole('cell', { name: 'partial', exact: true })).toHaveCount(0)
    await expect(adminRow.getByRole('cell', { name: '—', exact: true })).toBeVisible()
  })

  test('omits empty policy restrictions and keeps the draft when saving fails', async ({ page }) => {
    const existingRule = {
      group: 'session-fixtures',
      node: 'echo',
      rule_type: 'allow',
      methods: ['initialize'],
      tools: ['one,two'],
    }
    await page.route('**/admin/policies', async (route) => {
      if (route.request().method() === 'GET') {
        await route.fulfill({ json: [existingRule] })
      } else {
        await route.fulfill({ status: 500, json: { error: { message: 'Policy save failed' } } })
      }
    })
    await openTab(page, 'Policies')
    await page.getByRole('button', { name: 'Add rule' }).click()
    const draft = page.getByRole('row').filter({ has: page.getByRole('button', { name: 'Remove', exact: true }) }).last()
    const [group, node, methods, tools] = [0, 1, 2, 3].map((index) => draft.getByRole('textbox').nth(index))
    await group.fill('admin')
    await node.fill('echo')
    await methods.pressSequentially(', ,')
    await tools.pressSequentially(' ,')
    await page.getByRole('button', { name: 'Matrix', exact: true }).click()
    await page.getByRole('button', { name: 'List', exact: true }).click()
    await expect(methods).toHaveValue(', ,')
    await expect(tools).toHaveValue(' ,')

    const submitted = page.waitForRequest((request) =>
      request.method() === 'PUT' && new URL(request.url()).pathname === '/admin/policies')
    await page.getByRole('button', { name: 'Save policy set' }).click()
    expect((await submitted).postDataJSON()).toEqual([existingRule, {
      group: 'admin',
      node: 'echo',
      rule_type: 'allow',
    }])
    await expect(page.getByText('Policy save failed')).toBeVisible()
    await expect(methods).toHaveValue(', ,')
    await expect(tools).toHaveValue(' ,')
  })

  test('registers, lists and deletes a node', async ({ page }) => {
    await openTab(page, 'Nodes')
    const name = `ui-node-${randomUUID()}`
    await page.getByPlaceholder('node name').fill(name)
    const register = page.getByRole('button', { name: 'Register node' })
    await register.click()
    await expect(page.getByText('streamable_http nodes need an upstream URL')).toBeVisible()
    await page.getByRole('combobox').selectOption('stdio')
    await page.getByPlaceholder('command', { exact: true }).fill('./echoserver')
    await register.click()

    const row = rowWithCell(page, name)
    await expect(row.getByRole('cell', { name: 'stdio', exact: true })).toBeVisible()
    await expect(row.getByRole('cell', { name: 'admin', exact: true })).toBeVisible()
    await row.getByRole('button', { name: 'Delete' }).click()
    await expect(row).toHaveCount(0)
  })

  test('lists and kills a real MCP session', async ({ page, request }) => {
    await openTab(page, 'Sessions')
    const empty = page.getByText('No sessions currently live.')
    await expect(empty).toBeVisible()

    const token = await request.post('/token', {
      form: {
        grant_type: 'client_credentials',
        client_id: 'agt-ui-session',
        client_secret: 'local-session-fixture',
        resource: 'echo',
      },
    })
    expect(token.status()).toBe(200)
    const { access_token: accessToken } = await token.json()
    const initialize = await request.post('/mcp/echo/', {
      headers: { Authorization: `Bearer ${accessToken}` },
      data: { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
    })
    expect(initialize.status()).toBe(200)
    const sessionId = initialize.headers()['mcp-session-id']
    expect(sessionId).toBeTruthy()

    await openTab(page, 'Agents')
    await openTab(page, 'Sessions')
    const row = rowWithCell(page, sessionId)
    await expect(row.getByRole('cell', { name: 'echo', exact: true })).toBeVisible()
    await expect(row.getByRole('cell', { name: 'agent:agt-ui-session', exact: true })).toBeVisible()
    await row.getByRole('button', { name: 'Kill' }).click()
    await expect(empty).toBeVisible()
  })

  test('keeps Sessions empty after an upstream rejects MCP initialize', async ({ page, request }) => {
    await openTab(page, 'Sessions')
    const empty = page.getByText('No sessions currently live.')
    await expect(empty).toBeVisible()

    const node = await page.request.post('/admin/nodes', {
      data: {
        name: 'failing',
        transport: 'streamable_http',
        upstream_url: new URL('/missing-upstream', page.url()).href,
      },
    })
    expect(node.status()).toBe(201)
    try {
      const token = await request.post('/token', {
        form: {
          grant_type: 'client_credentials',
          client_id: 'agt-ui-session',
          client_secret: 'local-session-fixture',
          resource: 'failing',
        },
      })
      expect(token.status()).toBe(200)
      const { access_token: accessToken } = await token.json()
      const initialize = await request.post('/mcp/failing/', {
        headers: { Authorization: `Bearer ${accessToken}` },
        data: { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      })
      expect(initialize.status()).toBe(404)
      expect(await initialize.text()).toContain('404 page not found')

      await openTab(page, 'Agents')
      await openTab(page, 'Sessions')
      await expect(empty).toBeVisible()
    } finally {
      expect((await page.request.delete('/admin/nodes/failing')).status()).toBe(204)
    }
  })

  test('shows an admin action and its actor and resource in Audit', async ({ page }) => {
    await openTab(page, 'Groups')
    const name = `ui-audit-${randomUUID()}`
    await page.getByPlaceholder('new group name').fill(name)
    await page.getByRole('button', { name: 'Create group' }).click()
    await expect(rowWithCell(page, name)).toBeVisible()

    await openTab(page, 'Audit')
    const event = rowWithCell(page, name).filter({
      has: page.getByRole('cell', { name: 'create_group', exact: true }),
    })
    await expect(event.getByRole('cell', { name: actor, exact: true })).toBeVisible()
  })
})
