import { randomUUID } from 'node:crypto'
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

  test.describe('agent config snippet', () => {
    let secondNode = ''

    test.beforeEach(async ({ page }) => {
      secondNode = ''
      await openTab(page, 'Nodes')
      secondNode = `ui-node-${randomUUID()}`
      const registered = await page.request.post('/admin/nodes', {
        data: { name: secondNode, transport: 'stdio', command: './echoserver' },
      })
      expect(registered.status()).toBe(201)
      await openTab(page, 'Agents')
      await page.getByPlaceholder('new agent name').fill(`ui-snippet-${randomUUID()}`)
      await page.getByRole('button', { name: 'Create agent', exact: true }).click()
    })

    test.afterEach(async ({ page }) => {
      if (!secondNode) return
      const deleted = await page.request.delete(`/admin/nodes/${secondNode}`)
      expect([204, 404]).toContain(deleted.status())
    })

    test('clears the snippet and copy button when switching nodes', async ({ page }) => {
      const node = page.getByRole('combobox')
      const generate = page.getByRole('button', { name: 'Generate config snippet', exact: true })
      const copy = page.getByRole('button', { name: 'Copy snippet', exact: true })
      const snippet = page.locator('.config-snippet pre')
      const expiry = page.getByText(/This token expires in/)
      await node.selectOption('echo')
      await generate.click()
      await expect(copy).toBeVisible()
      await expect(expiry).toBeVisible()

      await node.selectOption(secondNode)
      await expect(copy).toHaveCount(0)
      await expect(snippet).toHaveCount(0)
      await expect(expiry).toHaveCount(0)

      await generate.click()
      await expect(snippet).toContainText(`/mcp/${secondNode}/`)
    })

    test('clears a token error when switching nodes', async ({ page }) => {
      const node = page.getByRole('combobox')
      await node.selectOption(secondNode)
      const deleted = await page.request.delete(`/admin/nodes/${secondNode}`)
      expect(deleted.status()).toBe(204)
      await page.getByRole('button', { name: 'Generate config snippet', exact: true }).click()
      const error = page.getByText('resource must name a registered node')
      await expect(error).toBeVisible()

      await node.selectOption('echo')
      await expect(error).toHaveCount(0)
    })

    test('ignores a token response that arrives after switching nodes', async ({ page }) => {
      const node = page.getByRole('combobox')
      const generate = page.getByRole('button', { name: 'Generate config snippet', exact: true })
      const copy = page.getByRole('button', { name: 'Copy snippet', exact: true })
      let releaseResponse!: () => void
      const holdResponse = new Promise<void>((resolve) => { releaseResponse = resolve })
      await page.route('**/token', async (route) => {
        const response = await route.fetch()
        await holdResponse
        await route.fulfill({ response })
      }, { times: 1 })

      const tokenFinished = page.waitForEvent('requestfinished', {
        predicate: (request) => new URL(request.url()).pathname === '/token',
      })
      await node.selectOption('echo')
      try {
        await generate.click()
        await expect(page.getByRole('button', { name: 'Generating…', exact: true })).toBeDisabled()
        await node.selectOption(secondNode)
      } finally {
        releaseResponse()
      }

      const response = await (await tokenFinished).response()
      expect(response?.status()).toBe(200)
      // Allow the browser to process the response and paint any resulting snippet.
      await page.evaluate(() => new Promise((resolve) =>
        requestAnimationFrame(() => requestAnimationFrame(resolve))))
      await expect(generate).toBeEnabled()
      await expect(copy).toHaveCount(0)
    })
  })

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

  for (const { missing, groupValue, nodeValue, methodsValue, message } of [
    { missing: 'Node', groupValue: 'admin', nodeValue: '', methodsValue: 'tools/list', message: 'Node is required.' },
    { missing: 'Group', groupValue: '   ', nodeValue: 'echo', methodsValue: 'tools/list', message: 'Group is required.' },
    { missing: 'Group and Node', groupValue: '', nodeValue: '', methodsValue: '', message: 'Group and Node are required.' },
  ]) {
    test(`blocks saving a draft rule missing ${missing}`, async ({ page }) => {
      await openTab(page, 'Policies')
      const rows = page.getByRole('row').filter({ has: page.getByRole('button', { name: 'Remove', exact: true }) })
      const add = page.getByRole('button', { name: 'Add rule' })
      await expect(add).toBeVisible()
      const ruleNumber = (await rows.count()) + 1
      await add.click()
      const draft = rows.nth(ruleNumber - 1)
      const [group, node, methods] = [0, 1, 2].map((index) => draft.getByRole('textbox').nth(index))
      await group.fill(groupValue)
      await node.fill(nodeValue)
      await methods.fill(methodsValue)

      const submissions: string[] = []
      page.on('request', (request) => {
        if (request.method() === 'PUT' && new URL(request.url()).pathname === '/admin/policies') {
          submissions.push(request.url())
        }
      })
      await page.getByRole('button', { name: 'Save policy set' }).click()

      await expect(page.getByText(`Rule ${ruleNumber}: ${message}`, { exact: true })).toBeVisible()
      expect(submissions).toEqual([])
      await expect(rows).toHaveCount(ruleNumber)
      await expect(group).toHaveValue(groupValue)
      await expect(node).toHaveValue(nodeValue)
      await expect(methods).toHaveValue(methodsValue)
    })
  }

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

  for (const [text, expected] of [
    ['--one --two', ['--one', '--two']],
    ['--config "my file.json"', ['--config', 'my file.json']],
    [`--label 'two  spaces' ""`, ['--label', 'two  spaces', '']],
  ] as const) {
    test(`preserves and stores stdio args: ${text}`, async ({ page }) => {
      await openTab(page, 'Nodes')
      const name = `ui-node-${randomUUID()}`
      await page.getByPlaceholder('node name').fill(name)
      await page.getByRole('combobox').selectOption('stdio')
      await page.getByPlaceholder('command', { exact: true }).fill('./echoserver')
      const args = page.getByPlaceholder('args (space-separated)')
      await args.pressSequentially(text)
      await expect.soft(args).toHaveValue(text)
      await page.getByRole('button', { name: 'Register node' }).click()
      const row = rowWithCell(page, name)
      await expect(row).toBeVisible()

      const response = await page.request.get('/admin/nodes')
      expect(response.ok()).toBe(true)
      expect(await response.json()).toContainEqual(expect.objectContaining({ name, args: expected }))
      await row.getByRole('button', { name: 'Delete' }).click()
      await expect(args).toHaveCount(0)
      await page.getByRole('combobox').selectOption('stdio')
      await expect(args).toHaveValue('')
    })
  }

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
