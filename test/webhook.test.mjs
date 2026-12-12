// Offline unit tests for webhook signature verification.
// The reference vector below was computed with Node's crypto module:
//   createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { verifyWebhook, signWebhook, ConvertFly } from '../dist/index.js'

const SECRET = 'whsec_9f1c2ab34cd56ef7089a1b2c3d4e5f60718293a4'
const TIMESTAMP = 1755600000
const BODY =
  '{"event":"job.finished","data":{"job_id":"job_01HZXK9G7Q"},"created_at":"2026-08-19T10:40:00.000Z"}'
// Precomputed reference signature (known-answer test vector)
const EXPECTED_SIG = 'v1=1746bb5d98ff36eaae421db89dae74492cc4db0fe064c60d3ba88f5279205599'

test('signWebhook matches the precomputed Node crypto vector', () => {
  assert.equal(signWebhook(BODY, SECRET, TIMESTAMP), EXPECTED_SIG)
})

test('signWebhook agrees with a live HMAC computation', () => {
  const live = 'v1=' + createHmac('sha256', SECRET).update(`${TIMESTAMP}.${BODY}`).digest('hex')
  assert.equal(signWebhook(BODY, SECRET, TIMESTAMP), live)
})

test('verifyWebhook accepts a valid signature (tolerance disabled)', () => {
  assert.equal(verifyWebhook(BODY, EXPECTED_SIG, TIMESTAMP, SECRET, Infinity), true)
})

test('verifyWebhook accepts a Buffer body and a string timestamp', () => {
  assert.equal(
    verifyWebhook(Buffer.from(BODY, 'utf8'), EXPECTED_SIG, String(TIMESTAMP), SECRET, Infinity),
    true
  )
})

test('verifyWebhook accepts a fresh signature within default tolerance', () => {
  const now = Math.floor(Date.now() / 1000)
  const sig = signWebhook(BODY, SECRET, now)
  assert.equal(verifyWebhook(BODY, sig, now, SECRET), true)
})

test('verifyWebhook rejects a tampered body', () => {
  const tampered = BODY.replace('job.finished', 'job.failed')
  assert.equal(verifyWebhook(tampered, EXPECTED_SIG, TIMESTAMP, SECRET, Infinity), false)
})

test('verifyWebhook rejects a wrong secret', () => {
  assert.equal(verifyWebhook(BODY, EXPECTED_SIG, TIMESTAMP, 'whsec_wrong', Infinity), false)
})

test('verifyWebhook rejects a shifted timestamp (signature no longer matches)', () => {
  assert.equal(verifyWebhook(BODY, EXPECTED_SIG, TIMESTAMP + 1, SECRET, Infinity), false)
})

test('verifyWebhook rejects a stale timestamp with default tolerance', () => {
  // TIMESTAMP is fixed in the past, far beyond the 5 minute window
  assert.equal(verifyWebhook(BODY, EXPECTED_SIG, TIMESTAMP, SECRET), false)
})

test('verifyWebhook rejects malformed signatures without throwing', () => {
  assert.equal(verifyWebhook(BODY, 'v1=deadbeef', TIMESTAMP, SECRET, Infinity), false)
  assert.equal(verifyWebhook(BODY, '', TIMESTAMP, SECRET, Infinity), false)
  assert.equal(verifyWebhook(BODY, EXPECTED_SIG, 'not-a-number', SECRET, Infinity), false)
})

test('client method ConvertFly#verifyWebhook delegates correctly', () => {
  const client = new ConvertFly({ apiKey: 'cvfly_sk_test' })
  assert.equal(client.verifyWebhook(BODY, EXPECTED_SIG, TIMESTAMP, SECRET, Infinity), true)
  assert.equal(client.verifyWebhook(BODY, 'v1=00', TIMESTAMP, SECRET, Infinity), false)
})
