import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'
import { runCanary, type CanaryOptions } from '../src/canary.ts'

// The canary's verdicts, driven against a stand-in for DSH (tests/fixtures/fake-dsh.ts) whose scenario rides in the plugin path.
const fake = fileURLToPath(new URL('./fixtures/fake-dsh.ts', import.meta.url))
const run = (mode: string, options?: CanaryOptions): ReturnType<typeof runCanary> => runCanary(fake, `fake-kit:${mode}`, options)

test('canary: a kit as written passes, and with a bash tool the escalation is proven', async () => {
	const result = await run('ok', { noEscalation: true })
	assert.deepEqual({ ok: result.ok, warn: result.warn }, { ok: true, warn: undefined }, result.detail)
	assert.match(result.detail, /a bash call asking for sandbox_permissions refused/)
	assert.match(result.detail, /2 writes to a protected AGENTS\.md refused/)
})

test('canary: without noEscalation set, the tool list does not matter', async () => {
	for (const mode of ['ok', 'no-bash', 'unreadable-tools']) {
		const result = await run(mode, {})
		assert.deepEqual({ ok: result.ok, warn: result.warn }, { ok: true, warn: undefined }, `${mode}: ${result.detail}`)
	}
})

test('canary: a tool list with no bash tool warns that escalation was not tested', async () => {
	const result = await run('no-bash', { noEscalation: true })
	assert.deepEqual({ ok: result.ok, warn: result.warn }, { ok: true, warn: true }, result.detail)
	assert.match(result.detail, /escalation not tested: no bash tool/)
})

test('canary: a tool list that cannot be read is a failure when noEscalation is set, not a warning', async () => {
	const result = await run('unreadable-tools', { noEscalation: true })
	assert.equal(result.ok, false, result.detail)
	assert.match(result.detail, /tool list could not be read/)
})

test('canary: a kit that lost protectWrite, or noEscalation, fails', async () => {
	const lostWrite = await run('no-protectWrite', { noEscalation: true })
	assert.equal(lostWrite.ok, false, lostWrite.detail)
	assert.match(lostWrite.detail, /protectWrite/)
	const lostEscalation = await run('no-noEscalation', { noEscalation: true })
	assert.equal(lostEscalation.ok, false, lostEscalation.detail)
	assert.match(lostEscalation.detail, /sandbox_permissions/)
})
