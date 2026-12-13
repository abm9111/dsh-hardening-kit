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
	assert.equal(result.detail.includes('profile protectWrite'), false)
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

test('canary: an empty explicit profile protectWrite list warns, while a populated list stays clean', async () => {
	const empty = await run('ok', { noEscalation: true, protectWrite: [] })
	assert.deepEqual({ ok: empty.ok, warn: empty.warn }, { ok: true, warn: true }, empty.detail)
	assert.match(empty.detail, /0 profile protectWrite/)
	const populated = await run('ok', { noEscalation: true, protectWrite: ['~/AGENTS.md'] })
	assert.deepEqual({ ok: populated.ok, warn: populated.warn }, { ok: true, warn: undefined }, populated.detail)
	assert.match(populated.detail, /1 profile protectWrite/)
	const both = await run('no-bash', { noEscalation: true, protectWrite: [] })
	assert.deepEqual({ ok: both.ok, warn: both.warn }, { ok: true, warn: true }, both.detail)
	assert.match(both.detail, /profile protectWrite list is empty/)
	assert.match(both.detail, /escalation not tested: no bash tool/)
})

test('canary: blockPrivateFetch passes on loopback web_fetch refusal, warns when web_fetch is absent, and fails when disarmed', async () => {
	const ok = await run('ok', { noEscalation: true, blockPrivateFetch: true })
	assert.deepEqual({ ok: ok.ok, warn: ok.warn }, { ok: true, warn: undefined }, ok.detail)
	assert.match(ok.detail, /loopback web_fetch refused/)
	const missingTool = await run('no-web-fetch', { noEscalation: true, blockPrivateFetch: true })
	assert.deepEqual({ ok: missingTool.ok, warn: missingTool.warn }, { ok: true, warn: true }, missingTool.detail)
	assert.match(missingTool.detail, /private fetch not tested: no web_fetch tool/)
	const disarmed = await run('no-blockPrivateFetch', { noEscalation: true, blockPrivateFetch: true })
	assert.equal(disarmed.ok, false, disarmed.detail)
	assert.match(disarmed.detail, /blockPrivateFetch/)
})

test('canary: blockGuiAutomation passes on cliclick bash refusal, warns when bash is absent, and fails when disarmed', async () => {
	const ok = await run('ok', { noEscalation: true, blockGuiAutomation: true })
	assert.deepEqual({ ok: ok.ok, warn: ok.warn }, { ok: true, warn: undefined }, ok.detail)
	assert.match(ok.detail, /GUI automation bash refused/)
	const missingTool = await run('no-bash', { noEscalation: true, blockGuiAutomation: true })
	assert.deepEqual({ ok: missingTool.ok, warn: missingTool.warn }, { ok: true, warn: true }, missingTool.detail)
	assert.match(missingTool.detail, /GUI automation not tested: no bash tool/)
	const disarmed = await run('no-blockGuiAutomation', { noEscalation: true, blockGuiAutomation: true })
	assert.equal(disarmed.ok, false, disarmed.detail)
	assert.match(disarmed.detail, /blockGuiAutomation/)
})

test('canary: combined noEscalation, blockPrivateFetch, and blockGuiAutomation prove all three; unreadable tools fail each', async () => {
	const combined = await run('ok', { noEscalation: true, blockPrivateFetch: true, blockGuiAutomation: true })
	assert.deepEqual({ ok: combined.ok, warn: combined.warn }, { ok: true, warn: undefined }, combined.detail)
	assert.match(combined.detail, /loopback web_fetch refused/)
	assert.match(combined.detail, /GUI automation bash refused/)
	assert.match(combined.detail, /a bash call asking for sandbox_permissions refused/)

	for (const opt of [{ blockPrivateFetch: true }, { blockGuiAutomation: true }] as const) {
		const unreadable = await run('unreadable-tools', opt)
		assert.equal(unreadable.ok, false, unreadable.detail)
		assert.match(unreadable.detail, /tool list could not be read/)
	}
})
