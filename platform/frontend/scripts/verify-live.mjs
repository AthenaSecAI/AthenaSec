import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { preview } from 'vite'

const require = createRequire(process.env.TEST_BROWSER_MODULES
  ? resolve(process.env.TEST_BROWSER_MODULES, '../package.json')
  : import.meta.url)
const executablePath = process.env.TEST_CHROMIUM_EXECUTABLE
const { chromium } = require(executablePath ? 'playwright-core' : 'playwright')
const portable = process.env.TEST_PORTABLE_CHROMIUM ? require('@sparticuz/chromium').default : null
const server = await preview({ preview: { host: '127.0.0.1', port: 0, strictPort: true } })
const address = server.httpServer.address()

let browser
try {
  assert(address && typeof address === 'object', 'The private Vite preview failed to bind')
  const base = `http://127.0.0.1:${address.port}`
  browser = await chromium.launch(portable
    ? { executablePath: await portable.executablePath(), args: portable.args, headless: true }
    : { executablePath, headless: true })
  const page = await browser.newPage()
  let backendOnline = false
  let showAlert = false
  let showResponse = false
  let role = 'Analyst'
  let submittedPolicy = null
  let rejectedPolicy = null
  let responseMode = 'SUPERVISED'
  let stopped = false
  let stopRequests = 0
  const queueRequests = []
  const savedReports = []
  const alertId = 'test-wazuh-alert'
  const policy = {
    version: 7,
    whitelist: [],
    blacklist: ['block_ip_permanent', 'delete_logs', 'disable_security_control',
      'modify_privileged_account', 'isolate_critical_host', 'change_policy']
      .map((action) => ({ action, required: true })),
    never_block: [
      { value: '127.0.0.0/8', label: 'Loopback', required: true },
      { value: '10.0.0.0/8', label: 'Internal range', required: false },
      { value: '172.16.0.0/12', label: 'Internal range', required: false },
      { value: '192.168.0.0/16', label: 'Internal range', required: false },
      { value: '203.0.113.44', label: 'Fixture protection', required: false },
      { value: '203.0.113.46', label: 'Second fixture protection', required: false },
    ],
    never_isolate: [],
    authorized_block_targets: null,
  }
  const errors = []
  page.on('pageerror', (error) => errors.push(error.message))
  await page.route('**/api/v1/**', async (route) => {
    const url = new URL(route.request().url())
    const path = url.pathname
    if (!backendOnline) return route.abort()
    if (path.endsWith('/auth/me')) {
      return route.fulfill({ json: {
        user: { name: 'Fixture Analyst', email: 'analyst@example.test', role },
        csrf_token: 'test-csrf',
      } })
    }
    if (path.endsWith('/runtime/status')) {
      return route.fulfill({ json: {
        response_mode: responseMode, operator_execution_enabled: !stopped, effective_execution_enabled: false, browser_stop_available: true,
      } })
    }
    if (path.endsWith('/runtime/control/mode')) {
      assert.equal(role, 'Administrator')
      assert.equal(route.request().method(), 'PUT')
      assert.equal(route.request().headers()['x-athenasec-csrf'], 'test-csrf')
      const body = route.request().postDataJSON()
      assert.deepEqual(Object.keys(body), ['response_mode'])
      responseMode = body.response_mode
      return route.fulfill({ json: {
        response_mode: responseMode, operator_execution_enabled: !stopped,
        effective_execution_enabled: false, browser_stop_available: true,
      } })
    }
    if (path.endsWith('/runtime/control/stop')) {
      assert.equal(role, 'Administrator')
      assert.equal(route.request().method(), 'POST')
      assert.equal(route.request().headers()['x-athenasec-csrf'], 'test-csrf')
      stopRequests += 1
      stopped = true
      return route.fulfill({ json: {
        response_mode: responseMode, operator_execution_enabled: false, effective_execution_enabled: false, browser_stop_available: true,
      } })
    }
    if (path.endsWith('/response-capabilities')) {
      return route.fulfill({ json: { temporary_ip: {
        execution_disabled: true, dispatch_adapter: false, verification_adapter: false, rollback_adapter: false,
      } } })
    }
    if (path.endsWith('/policies/actions')) {
      if (route.request().method() === 'PUT') {
        const body = route.request().postDataJSON()
        assert.equal(body.base_version, 7)
        assert.equal(route.request().headers()['x-athenasec-csrf'], 'test-csrf')
        if (body.whitelist.some(({ action, mode }) => action === 'kill_process' && mode === 'automatic')) {
          rejectedPolicy = body
          return route.fulfill({ status: 422, json: { detail: 'Process termination requires approval.' } })
        }
        submittedPolicy = body
        return route.fulfill({ json: { ...policy, ...body, version: 8 } })
      }
      return route.fulfill({ json: policy })
    }
    if (path.endsWith(`/investigations/${alertId}/responses`)) {
      return route.fulfill({ json: {
        total: 1, proposals: [], items: [{
          response_action_id: 'fixture-completed-action', proposed_action_id: 'fixture-proposal',
          action_type: 'block_ip', target: '192.0.2.1', duration_minutes: 5,
          executor: 'cortex', status: 'completed', policy_outcome: 'AUTO_ALLOWED',
          policy_id: 'SCOPED-FIXTURE', action_policy_version: 4,
          result: { status: 'completed', cortex_job_id: 'fixture-block-job' },
          verification: { status: 'SUCCESS', message: 'Independent membership confirmed' },
          expiry_status: 'COMPLETED', restoration_status: 'restored',
          rollback: { status: 'completed', action_type: 'unblock_ip', cortex_job_id: 'fixture-rollback-job' },
        }],
      } })
    }
    if (path.endsWith('/responses') && showResponse) {
      return route.fulfill({ json: { total: 1, next_cursor: null, items: [{
        response_action_id: 'fixture-response', incident_id: 'fixture-incident',
        created_at: '2026-01-01T12:00:00Z', status: 'started', executor: 'cortex', recovery_outcome: 'unknown',
      }] } })
    }
    if (path.endsWith('/approvals')) {
      return route.fulfill({ json: { total: 1, next_cursor: null, items: [{
        approval_id: 'fixture-approval', incident_id: 'fixture-incident',
        status: 'PENDING', requested_at: null, expires_at: 'invalid date',
      }] } })
    }
    if (path.endsWith('/approvals/fixture-approval/action')) {
      return route.fulfill({ json: {
        proposed_action: { action_type: 'block_ip', target: null, reason: { unexpected: true }, parameters: null },
        policy_decision: { outcome: 'APPROVAL_REQUIRED', reason: null },
      } })
    }
    if (path.endsWith('/alerts') && showAlert) {
      if (url.searchParams.has('group_by_incident')) queueRequests.push(url.searchParams)
      return route.fulfill({ json: { total: 1, next_cursor: null, queue_counts: { open: 1, closed: 0, all: 1 }, items: [{
        alert_id: alertId, observed_at: '2026-01-01T12:00:00Z', classification: 'brute_force',
        risk_assessment: { score: 80, band: 'high' }, alert_metadata: { rule_description: 'Fixture alert' },
      }] } })
    }
    if (path.endsWith(`/investigations/${alertId}`)) {
      return route.fulfill({ json: {
        incident_id: 'fixture-incident',
        analysis: { evidence_details: '{"first_result":["one",null]}' },
        response_plan: { response_allowed: false, policy_id: 'LEGACY-FIXTURE' },
        execution_result: null,
        normalized_event: 'Fixture evidence',
        evidence_records: ['{invalid JSON', { confidence_missing: null }],
      } })
    }
    if (path.endsWith('/system/health')) return route.fulfill({ json: { services: [] } })
    if (path.endsWith('/dashboard/summary')) {
      assert.equal(url.searchParams.get('group_by_incident'), 'true')
      return route.fulfill({ json: { alerts: { total: 1 }, cases: { active: 1, by_status: { open: 1 } } } })
    }
    if (path.endsWith('/incidents/fixture-incident/report')) {
      return route.fulfill({ json: { detections: { related_detection_count: 2 }, investigation_revisions: [] } })
    }
    if (path.endsWith('/incidents/fixture-incident/report/versions')) {
      if (route.request().method() === 'POST') {
        assert.equal(route.request().headers()['x-athenasec-csrf'], 'test-csrf')
        const snapshot = {
          version: 1, captured_at: '2026-01-02T12:00:00Z',
          report: { detections: { related_detection_count: 2 } },
        }
        savedReports.push(snapshot)
        return route.fulfill({ json: snapshot })
      }
      return route.fulfill({ json: savedReports })
    }
    if (path.endsWith('/incidents/fixture-incident/report/versions/1')) {
      return route.fulfill({ json: savedReports[0] })
    }
    return route.fulfill({ json: { items: [], total: 0, next_cursor: null } })
  })

  await page.goto(base)
  await page.getByRole('button', { name: 'Retry connection' }).waitFor()
  assert.equal(await page.getByText('Demo mode', { exact: true }).count(), 0)

  backendOnline = true
  await page.getByRole('button', { name: 'Retry connection' }).click()
  await page.getByRole('heading', { name: 'Security Dashboard' }).waitFor()
  await page.getByText(/No alerts yet/).waitFor()

  backendOnline = false
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await page.getByText(/Alerts last loaded at/).waitFor()
  await page.getByRole('heading', { name: 'Security Dashboard' }).waitFor()
  backendOnline = true
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await page.getByText(/Alerts last loaded at/).waitFor({ state: 'hidden' })
  showAlert = true
  await page.goto(`${base}/app/alerts`)
  await page.getByRole('button', { name: /All alerts/ }).click()
  await page.getByText('Fixture alert', { exact: true }).first().waitFor()
  await page.getByText('First result', { exact: true }).waitFor()
  await page.getByText('Incident report', { exact: true }).click()
  await page.getByRole('button', { name: 'Save current report' }).click()
  const reportVersion = page.getByRole('combobox', { name: 'Incident report version' })
  await reportVersion.locator('option[value="1"]').waitFor({ state: 'attached' })
  assert.equal(await reportVersion.inputValue(), '1')
  await reportVersion.selectOption('')
  await reportVersion.selectOption('1')
  await page.getByText('Incident report', { exact: true }).click()
  const sort = page.getByRole('combobox', { name: 'Sort alerts' })
  assert.equal(await sort.inputValue(), 'recent')
  await sort.selectOption('oldest')
  await page.getByRole('button', { name: 'Include low-priority events' }).click()
  await page.getByRole('searchbox', { name: 'Search alerts' }).fill('fixture')
  await page.getByRole('combobox', { name: 'Filter by risk score' }).selectOption('high')
  await page.waitForResponse((response) => {
    const query = new URL(response.url()).searchParams
    return query.get('order') === 'oldest' && query.get('search') === 'fixture' && query.get('risk_band') === 'high'
  })
  assert(queueRequests.some((query) => query.get('include_low_priority') === 'true'))
  await page.getByRole('tab', { name: 'Response' }).click()
  await page.getByText('fixture-block-job', { exact: true }).waitFor()
  await page.getByText('fixture-rollback-job', { exact: true }).waitFor()
  await page.getByText('Yes — Automatically authorized', { exact: true }).waitFor()
  assert.equal(await page.getByText('LEGACY-FIXTURE', { exact: true }).count(), 0)
  await page.getByRole('tab', { name: 'Evidence' }).click()
  await page.getByText('{invalid JSON', { exact: true }).waitFor()
  await page.getByText('Technical evidence', { exact: true }).click()
  await page.locator('pre').filter({ hasText: 'evidence_records' }).waitFor()

  showResponse = true
  await page.goto(`${base}/app/incident`)
  await page.locator('[data-record-id="fixture-response"] .run-result').filter({ hasText: 'Unverified' }).waitFor()
  await page.getByText('Technical evidence', { exact: true }).click()
  await page.locator('pre').filter({ hasText: 'fixture-incident' }).waitFor()

  await page.getByText('Execution or rollback outcome unknown. Analyst review required.', { exact: true }).waitFor()
  await page.goto(`${base}/app/cases`)
  await page.getByRole('heading', { name: 'Case Management' }).waitFor()
  await page.getByText('No matching cases', { exact: true }).first().waitFor()
  await page.goto(`${base}/app/approvals`)
  await page.getByRole('heading', { name: 'Action details unavailable' }).waitFor()
  await page.getByText('deadline unavailable', { exact: true }).waitFor()
  assert.equal(await page.getByRole('button', { name: 'Approve', exact: true }).isDisabled(), true)
  await page.getByText('Technical evidence', { exact: true }).click()
  await page.locator('pre').filter({ hasText: 'unexpected' }).waitFor()

  await page.goto(`${base}/app/response-policies`)
  await page.getByRole('heading', { name: 'Security Dashboard' }).waitFor()
  assert.equal(await page.getByRole('heading', { name: 'Response Policies' }).count(), 0)
  const heldSwitch = page.getByRole('button', { name: 'Kill Switch. Execution held', exact: true })
  await heldSwitch.waitFor()
  assert.equal(await heldSwitch.isDisabled(), true)
  role = 'Administrator'
  await page.goto(`${base}/app/response-policies`)
  await heldSwitch.waitFor()
  page.once('dialog', (dialog) => dialog.accept())
  await heldSwitch.click()
  const stoppedSwitch = page.getByRole('button', { name: 'Kill Switch. Stopped', exact: true })
  const mode = page.getByRole('group', { name: 'Response mode', exact: true })
  assert.equal(await page.getByRole('combobox', { name: 'Response mode' }).count(), 0)
  const autonomous = mode.getByRole('button', { name: 'Autonomous', exact: true })
  const supervised = mode.getByRole('button', { name: 'Supervised', exact: true })
  await autonomous.click()
  await mode.getByRole('button', { name: 'Autonomous', exact: true, pressed: true }).waitFor()
  await page.reload()
  await mode.getByRole('button', { name: 'Autonomous', exact: true, pressed: true }).waitFor()
  await stoppedSwitch.waitFor()
  await supervised.click()
  await mode.getByRole('button', { name: 'Supervised', exact: true, pressed: true }).waitFor()
  if (process.env.TEST_SCREENSHOT_DIR) {
    await page.screenshot({ path: resolve(process.env.TEST_SCREENSHOT_DIR, 'admin-desktop.png') })
    await page.setViewportSize({ width: 390, height: 844 })
    const closeMenu = page.getByRole('button', { name: 'Close navigation menu' })
    if (await closeMenu.isVisible()) await closeMenu.click()
    await mode.scrollIntoViewIfNeeded()
    await page.screenshot({ path: resolve(process.env.TEST_SCREENSHOT_DIR, 'admin-mobile.png'), animations: 'disabled' })
    await page.setViewportSize({ width: 1280, height: 720 })
  }

  await stoppedSwitch.waitFor()
  assert.equal(await stoppedSwitch.isDisabled(), true)
  assert.equal(stopRequests, 1)
  await page.reload()
  await stoppedSwitch.waitFor()
  assert.equal(stopRequests, 1)
  await page.getByRole('checkbox', { name: 'Restrict temporary IP blocks to these scopes' }).check()
  await page.getByLabel('One IPv4 address, IPv6 address, or CIDR per line').fill('203.0.113.0/24\n2001:db8::4')
  await page.getByRole('button', { name: 'Whitelist block_ip', exact: true }).click()
  await page.getByText('Blocking an IP changes network access.', { exact: true }).waitFor()
  for (const action of ['block_ip', 'capture_telemetry', 'kill_process', 'lock_account',
    'reset_password', 'suspend_user_session', 'quarantine_file', 'get_logs']) {
    if (action !== 'block_ip') await page.getByRole('button', { name: `Whitelist ${action}`, exact: true }).click()
    const selector = page.getByRole('group', { name: `${action}: how it runs`, exact: true })
    for (const choice of ['Automatic', 'Needs approval']) {
      await selector.getByRole('button', { name: choice, exact: true }).click()
      await selector.getByRole('button', { name: choice, exact: true, pressed: true }).waitFor()
    }
    if (!['block_ip', 'kill_process'].includes(action)) {
      await page.getByRole('button', { name: `Remove ${action} from the whitelist`, exact: true }).click()
    }
  }
  assert.equal(await page.getByText('Approval is required.', { exact: false }).count(), 0)
  const processMode = page.getByRole('group', { name: 'kill_process: how it runs', exact: true })
  await processMode.getByRole('button', { name: 'Automatic', exact: true }).click()
  await page.getByLabel('Reason for the policy change').fill('Verify unsupported mode stays a draft')
  await page.getByRole('button', { name: 'Save changes' }).click()
  await page.getByText('Not saved: Process termination requires approval.').waitFor()
  assert.equal(rejectedPolicy.whitelist.find(({ action }) => action === 'kill_process').mode, 'automatic')
  assert.equal(submittedPolicy, null)
  await page.getByText('Published policy version 7', { exact: true }).waitFor()
  await page.getByRole('button', { name: 'Remove kill_process from the whitelist', exact: true }).click()
  assert.ok(await page.locator('[data-target="127.0.0.0/8"] [data-field="required"]').isVisible())
  assert.equal(await page.getByRole('button', { name: 'Edit 127.0.0.0/8', exact: true }).count(), 0)
  for (const range of ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']) {
    assert.ok(await page.getByRole('button', { name: `Edit ${range}`, exact: true }).isEnabled())
  }
  await page.getByRole('button', { name: '+ Add to Never block' }).click()
  await page.getByLabel('Address or range', { exact: true }).fill('2001:db8::47')
  await page.getByRole('button', { name: 'Add', exact: true }).click()
  await page.getByRole('button', { name: 'Edit 203.0.113.44', exact: true }).click()
  await page.getByLabel('New value for 203.0.113.44').fill('203.0.113.45')
  await page.getByRole('button', { name: 'Apply edit' }).click()
  await page.getByRole('button', { name: 'Disable protection for 203.0.113.45' }).click()
  await page.getByRole('button', { name: 'Enable protection for 203.0.113.45' }).click()
  await page.getByRole('button', { name: 'Disable protection for 203.0.113.45' }).click()
  await page.getByRole('button', { name: 'Remove 203.0.113.46 from Never block' }).click()
  await page.getByRole('button', { name: 'Approval limits for block_ip', exact: true }).click()
  await page.getByLabel('Default duration (minutes)', { exact: false }).fill('12')
  await page.getByRole('button', { name: 'Blacklist get_logs', exact: true }).click()
  await page.getByLabel('Reason for the policy change').fill('Limit the test policy')
  await page.getByRole('button', { name: 'Save changes' }).click()
  await page.getByText('Saved. The change is in the audit log.').waitFor()
  assert.deepEqual(submittedPolicy.authorized_block_targets, ['203.0.113.0/24', '2001:db8::4'])
  assert.equal(submittedPolicy.whitelist.find(({ action }) => action === 'block_ip').mode, 'approval')
  assert.equal(submittedPolicy.whitelist.find(({ action }) => action === 'block_ip').limits.default_minutes, 12)
  assert.ok(submittedPolicy.blacklist.some(({ action }) => action === 'get_logs'))
  assert.equal(submittedPolicy.never_block.find(({ value }) => value === '203.0.113.45').enabled, false)
  assert.ok(submittedPolicy.never_block.some(({ value, required }) => value === '127.0.0.0/8' && required))
  assert.ok(!submittedPolicy.never_block.some(({ value }) => value === '203.0.113.46'))
  assert.ok(submittedPolicy.never_block.some(({ value }) => value === '2001:db8::47'))
  await page.getByRole('tab', { name: 'Action catalogue' }).click()
  await page.getByText('Response execution is disabled.', { exact: true }).waitFor()
  await page.getByText('Execution adapter unavailable', { exact: true }).first().waitFor()
  await page.goto(`${base}/app/service-panel?view=health`)
  await page.getByRole('heading', { name: 'Service Health' }).waitFor()
  assert.equal(await page.getByText('Processing Totals', { exact: true }).count(), 0)
  for (const [path, heading] of [
    ['configuration', 'Configuration'], ['user-management', 'User Management'],
    ['audit-logs', 'Audit Logs'], ['settings', 'Settings'], ['profile', 'Profile'],
  ]) {
    await page.goto(`${base}/app/${path}`)
    await page.getByRole('heading', { name: heading, exact: true }).first().waitFor()
  }
  assert.deepEqual(errors, [])
  console.log('Passed startup outage, retry, authenticated outage, recovery, evidence rendering, unverified response display, approval safeguards, policy editing, service health and operational routes.')
} finally {
  await browser?.close()
  await server.close()
}
