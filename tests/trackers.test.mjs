import test from 'node:test'
import assert from 'node:assert/strict'
import { loadUtility } from './helpers.mjs'

const oauth = await loadUtility('../src/shared/trackerOAuth.ts')
const fmt = await loadUtility('../src/renderer/src/lib/trackers/format.ts')

test('isSafeHttpsUrl accepts HTTPS tracker URLs and rejects unsafe schemes', () => {
  assert.equal(oauth.isSafeHttpsUrl('https://mangabaka.org/auth/oauth2/authorize?client_id=abc'), true)
  assert.equal(oauth.isSafeHttpsUrl('http://mangabaka.org/auth'), false)
  assert.equal(oauth.isSafeHttpsUrl('javascript:alert(1)'), false)
  assert.equal(oauth.isSafeHttpsUrl('file:///etc/passwd'), false)
  assert.equal(oauth.isSafeHttpsUrl(''), false)
  assert.equal(oauth.isSafeHttpsUrl(null), false)
})

test('buildTrackerOAuthUrl appends JSON state without clobbering PKCE parameters', () => {
  const authUrl =
    'https://mangabaka.org/auth/oauth2/authorize?client_id=abc&code_challenge=xyz&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fsuwayomi.org%2Ftracker-oauth'
  const built = oauth.buildTrackerOAuthUrl(authUrl, {
    redirectUrl: 'http://127.0.0.1:43210/tracker/oauth',
    clientName: 'Kagami',
    nonce: 'deadbeef',
  })

  const parsed = new URL(built)
  assert.equal(parsed.searchParams.get('code_challenge'), 'xyz')
  assert.equal(parsed.searchParams.get('code_challenge_method'), 'S256')
  assert.deepEqual(JSON.parse(parsed.searchParams.get('state')), {
    redirectUrl: 'http://127.0.0.1:43210/tracker/oauth',
    clientName: 'Kagami',
    nonce: 'deadbeef',
  })
  assert.throws(() =>
    oauth.buildTrackerOAuthUrl('http://insecure.example/auth', {
      redirectUrl: 'http://127.0.0.1:43210/tracker/oauth',
      clientName: 'Kagami',
      nonce: 'deadbeef',
    }),
  )
})

test('verifyTrackerOAuthCallback enforces CSRF nonce and payload checks', () => {
  const state = encodeURIComponent(
    JSON.stringify({ redirectUrl: 'http://127.0.0.1:1234/tracker/oauth', clientName: 'Kagami', nonce: 'n1' }),
  )

  assert.deepEqual(
    oauth.verifyTrackerOAuthCallback(`http://127.0.0.1:1234/tracker/oauth?code=secret&state=${state}`, 'n1'),
    { ok: true },
  )
  assert.deepEqual(
    oauth.verifyTrackerOAuthCallback(
      `http://127.0.0.1:1234/tracker/oauth#access_token=tok&state=${state}`,
      'n1',
    ),
    { ok: true },
  )
  assert.deepEqual(
    oauth.verifyTrackerOAuthCallback(`http://127.0.0.1:1234/tracker/oauth?code=secret&state=${state}`, 'wrong'),
    { ok: false, reason: 'nonce_mismatch' },
  )
  assert.deepEqual(
    oauth.verifyTrackerOAuthCallback(`http://127.0.0.1:1234/tracker/oauth?state=${state}`, 'n1'),
    { ok: false, reason: 'missing_token' },
  )
  assert.deepEqual(
    oauth.verifyTrackerOAuthCallback(
      `http://127.0.0.1:1234/tracker/oauth?error=access_denied&error_description=User+cancelled&state=${state}`,
      'n1',
    ),
    { ok: false, reason: 'oauth_error', error: 'access_denied: User cancelled' },
  )
})

test('normalizeManualCallbackUrl accepts valid pasted OAuth URLs and rejects noise', () => {
  assert.equal(
    oauth.normalizeManualCallbackUrl('  https://suwayomi.org/tracker-oauth?code=abc123  '),
    'https://suwayomi.org/tracker-oauth?code=abc123',
  )
  assert.equal(
    oauth.normalizeManualCallbackUrl('tachiyomi://anilist-auth#access_token=xyz'),
    'tachiyomi://anilist-auth#access_token=xyz',
  )
  assert.equal(oauth.normalizeManualCallbackUrl('https://suwayomi.org/tracker-oauth'), null)
  assert.equal(oauth.normalizeManualCallbackUrl('javascript:alert(1)?code=abc'), null)
  assert.equal(oauth.normalizeManualCallbackUrl('not a url'), null)
})

test('reading dates round-trip between UTC YYYY-MM-DD and Suwayomi LongString epoch ms', () => {
  const ms = fmt.dateInputToEpochMs('2026-11-21')
  assert.equal(ms, String(Date.UTC(2026, 10, 21)))
  assert.equal(fmt.epochMsToDateInput(ms), '2026-11-21')
  assert.equal(fmt.epochMsToDateInput('0'), '')
  assert.equal(fmt.epochMsToDateInput(''), '')
  assert.equal(fmt.dateInputToEpochMs(''), '0')
  assert.equal(fmt.dateInputToEpochMs('2026-02-31'), '0')
})

test('chapter progress parsing handles decimals and rejects invalid numbers', () => {
  assert.equal(fmt.parseChapterInput('0'), 0)
  assert.equal(fmt.parseChapterInput('42.5'), 42.5)
  assert.equal(fmt.parseChapterInput('12,5'), 12.5)
  assert.equal(fmt.parseChapterInput('-1'), null)
  assert.equal(fmt.parseChapterInput('abc'), null)
  assert.equal(fmt.formatChapterProgress(12.5, 48), '12.5 / 48')
  assert.equal(fmt.formatChapterProgress(12, 0), '12')
})
