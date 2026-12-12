// Network smoke tests against the live API (https://convertfly.io/api/v1).
// No API key required: these only exercise public behavior.
//
// - GET /openapi.json: 200 once the spec route is deployed; 404 is accepted
//   today and reported as "pending deploy".
// - POST /jobs without a key must return 401 with an error body.

import { test } from 'node:test'
import assert from 'node:assert/strict'

const BASE = process.env.CONVERTFLY_BASE_URL || 'https://convertfly.io/api/v1'

test('GET /openapi.json is live, or 404 while deploy is pending', async () => {
  const res = await fetch(`${BASE}/openapi.json`)
  if (res.status === 404) {
    console.log('openapi.json not deployed yet (404) - accepted as pending deploy')
    return
  }
  assert.equal(res.status, 200, `expected 200 or 404, got ${res.status}`)
  const spec = await res.json()
  assert.equal(spec.openapi?.startsWith('3.1'), true, 'expected an OpenAPI 3.1 document')
  assert.ok(spec.paths?.['/jobs'], 'spec must document /jobs')
})

test('POST /jobs without an API key returns 401 with an error body', async () => {
  const res = await fetch(`${BASE}/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ tasks: [{ operation: 'import/url', url: 'https://example.com/x.png' }] }),
  })
  assert.equal(res.status, 401, `expected 401, got ${res.status}`)
  const body = await res.json()
  // Accepted shapes: { error: "..." } or { error: { code, message } }
  assert.ok('error' in body, 'response body must contain an "error" field')
  const err = body.error
  assert.ok(
    typeof err === 'string' || (typeof err === 'object' && err !== null),
    '"error" must be a string or an object'
  )
})
