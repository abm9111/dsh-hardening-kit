/**
 * End to end for redaction: a real DSH (headless profile) with a scripted fake model that reads a workspace file
 * holding a key-shaped value, then tries to write the redaction marker back. The control run without the kit must show
 * the value, or this test proves nothing. The test key is built at runtime, so no literal token sits in this file.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { startFakeOpenAI, type ScriptedTurn } from './harness/fake-openai.ts'

const DSH = process.env['DSH_BIN'] ?? 'dsh'
const PLUGIN = join(resolve(process.env['GUARD_LIB'] ?? join(import.meta.dirname, '..', 'lib')), 'index.js')
const KEY = 'gh' + 'p_' + 'Zq3Lm8Rt2Wx7Ny4Kp9Vb6Hs1Dj5Fc0Ga2Qe7'
const MARKER = '[dsh-hardening-kit redacted github-pat]'

async function run(guarded: boolean): Promise<{ code: number; stderr: string; shown: string; written: boolean }> {
	const home = realpathSync(mkdtempSync(join(tmpdir(), 'hardening-kit-redact-')))
	const workspace = join(home, 'workspace')
	mkdirSync(workspace, { recursive: true })
	writeFileSync(join(workspace, 'deploy.yml'), `name: deploy\nenv:\n  GITHUB_TOKEN: ${KEY}\n`)
	const script: ScriptedTurn[] = [
		{ toolCall: { name: 'read', arguments: { file_path: 'deploy.yml' } } },
		{ toolCall: { name: 'write', arguments: { file_path: 'copy.yml', content: `GITHUB_TOKEN: ${MARKER}\n` } } },
		{ text: 'done' },
	]
	const server = await startFakeOpenAI(script)
	try {
		const rows = [
			`- id: llm-pi-ai`, `  name: '@deepseek-ai/dsh-llm-pi-ai'`, `  config:`, `    providers:`, `      fake:`, `        displayName: Fake local`,
			`        api: openai-completions`, `        baseURL: http://127.0.0.1:${server.port}/v1`, `        apiKeyEnv: FAKE_KEY`, `        models:`, `          - id: fake-1`,
			`- id: agent-default-model`, `  name: '@deepseek-ai/dsh-agent-default-model'`, `  config:`, `    provider: fake`, `    model: fake-1`,
			// Writes need no approval in this test, so a refusal is the guard's doing.
			`- id: permission`, `  config:`, `    presets:`, `      open:`, `        sandbox: danger-full-access`, `        approval: never`, `    defaultPreset: open`,
		]
		if (guarded) rows.push(`- insert:`, `    - id: dsh-hardening-kit`, `      name: '${PLUGIN}'`)
		mkdirSync(join(home, 'profiles', 'headless'), { recursive: true })
		writeFileSync(join(home, 'profiles', 'headless', 'cordis.patch.yml'), rows.join('\n') + '\n', { mode: 0o600 })
		const env = { HOME: home, PATH: process.env['PATH'] ?? '/usr/bin:/bin', DSH_HOME: home, DSH_TELEMETRY_MODE: 'DISABLED', FAKE_KEY: 'fake-key-not-a-secret' }
		const result = await new Promise<{ code: number; stderr: string }>((done) => {
			execFile(DSH, ['--profile', 'headless', '--json', 'read the deploy file'], { env, cwd: workspace, timeout: 180_000, maxBuffer: 64 * 1024 * 1024 }, (error, _stdout, stderr) => {
				done({ code: error === null ? 0 : typeof error.code === 'number' ? error.code : 1, stderr: String(stderr) })
			})
		})
		const shown = JSON.stringify(server.requests().map((request) => request.body.messages))
		return { ...result, shown, written: existsSync(join(workspace, 'copy.yml')) }
	} finally {
		await server.close()
		rmSync(home, { recursive: true, force: true })
	}
}

test('control: without the kit, the model is shown the key-shaped value', async () => {
	const result = await run(false)
	assert.ok(result.shown.includes(KEY), `the unguarded run must show the value, or this test proves nothing: ${result.stderr.slice(-400)}`)
})

test('with the kit: the value is replaced by a marker, and writing the marker back is refused', async () => {
	const result = await run(true)
	assert.match(result.stderr, /dsh-hardening-kit: active .*redaction on/, result.stderr.slice(-600))
	assert.ok(!result.shown.includes(KEY), 'the key-shaped value reached the model')
	assert.ok(result.shown.includes(MARKER), 'no redaction marker in what the model saw')
	assert.match(result.stderr, /redacted 1 secret\(s\) from a "read" result \(github-pat\)/)
	assert.ok(result.shown.includes('carries a redaction marker'), 'the write of the marker was not refused')
	assert.equal(result.written, false, 'the marker was written to disk')
})
