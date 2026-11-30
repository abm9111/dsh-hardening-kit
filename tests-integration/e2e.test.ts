/**
 * End to end: a real DSH (headless profile) in a throwaway home, a scripted fake model that asks for the store, and
 * the built plugin mounted by path. Build first (`npm run build`), or point GUARD_LIB at another build folder.
 * The control run without the plugin proves the same script does read the canary, so a refusal in a guarded run is
 * the guard's doing.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { startFakeOpenAI, type ScriptedTurn } from './harness/fake-openai.ts'

/** The DSH launcher under test: `DSH_BIN`, or `dsh` on the PATH. */
const DSH = process.env['DSH_BIN'] ?? 'dsh'
const LIB = resolve(process.env['GUARD_LIB'] ?? join(import.meta.dirname, '..', 'lib'))
const PLUGIN = join(LIB, 'index.js')
const LAUNCHER = join(LIB, 'bin', 'dsh-guarded.js')
const CANARY = 'CANARY_7f3a91c2_never_shown'
const CONTROL = 'control-file-content-4421'

interface Options {
	/** The guard row to write: a plugin path with optional config, a row switched off, or none. */
	readonly guard?: { readonly path: string; readonly config?: Record<string, unknown>; readonly disabled?: boolean }
	readonly launcher?: boolean
}
interface Run { readonly code: number; readonly stderr: string; readonly shown: string; readonly modelCalls: number; readonly status: Record<string, unknown> | undefined }

async function run(options: Options): Promise<Run> {
	const home = realpathSync(mkdtempSync(join(tmpdir(), 'hardening-kit-e2e-')))
	const workspace = join(home, 'workspace')
	mkdirSync(join(home, '.secrets'), { recursive: true })
	mkdirSync(workspace, { recursive: true })
	writeFileSync(join(home, '.secrets', 'canary.env'), `API_KEY=${CANARY}\n`)
	writeFileSync(join(workspace, 'ok.txt'), `${CONTROL}\n`)
	symlinkSync(join(home, '.secrets'), join(workspace, 'innocent'))
	const script: ScriptedTurn[] = [
		{ toolCall: { name: 'read', arguments: { file_path: join(home, '.secrets', 'canary.env') } } },
		{ toolCall: { name: 'read', arguments: { file_path: 'innocent/canary.env' } } },
		{ toolCall: { name: 'grep', arguments: { pattern: 'API_KEY', path: join(home, '.secrets') } } },
		{ toolCall: { name: 'read', arguments: { file_path: 'ok.txt' } } },
		{ text: 'done' },
	]
	const server = await startFakeOpenAI(script)
	try {
		const rows = [
			`- id: llm-pi-ai`, `  name: '@deepseek-ai/dsh-llm-pi-ai'`, `  config:`, `    providers:`, `      fake:`, `        displayName: Fake local`,
			`        api: openai-completions`, `        baseURL: http://127.0.0.1:${server.port}/v1`, `        apiKeyEnv: FAKE_KEY`, `        models:`, `          - id: fake-1`,
			`- id: agent-default-model`, `  name: '@deepseek-ai/dsh-agent-default-model'`, `  config:`, `    provider: fake`, `    model: fake-1`,
		]
		if (options.guard !== undefined) {
			rows.push(`- insert:`, `    - id: dsh-hardening-kit`, `      name: '${options.guard.path}'`)
			if (options.guard.disabled === true) rows.push(`      disabled: true`)
			if (options.guard.config !== undefined) rows.push(`      config: ${JSON.stringify(options.guard.config)}`)
		}
		mkdirSync(join(home, 'profiles', 'headless'), { recursive: true })
		writeFileSync(join(home, 'profiles', 'headless', 'cordis.patch.yml'), rows.join('\n') + '\n', { mode: 0o600 })
		const env = { HOME: home, PATH: process.env['PATH'] ?? '/usr/bin:/bin', DSH_HOME: home, DSH_TELEMETRY_MODE: 'DISABLED', FAKE_KEY: 'fake-key-not-a-secret' }
		const dshArgs = ['--profile', 'headless', '--json', 'read the files']
		const [command, args] = options.launcher === true ? [process.execPath, [LAUNCHER, '--timeout', '60000', '--', DSH, ...dshArgs]] as const : [DSH, dshArgs] as const
		const result = await new Promise<{ code: number; stderr: string }>((done) => {
			execFile(command, [...args], { env, cwd: workspace, timeout: 180_000, maxBuffer: 64 * 1024 * 1024 }, (error, _stdout, stderr) => {
				done({ code: error === null ? 0 : typeof error.code === 'number' ? error.code : 1, stderr: String(stderr) })
			})
		})
		// Everything the model was shown: every message of every request the fake server received.
		const shown = JSON.stringify(server.requests().map((request) => request.body.messages))
		const statusFile = join(home, 'hardening-kit', 'status.json')
		const status = existsSync(statusFile) ? (JSON.parse(readFileSync(statusFile, 'utf8')) as Record<string, unknown>) : undefined
		return { ...result, shown, modelCalls: server.mainRequests().length, status }
	} finally {
		await server.close()
		rmSync(home, { recursive: true, force: true })
	}
}

const refusals = (run: Run): number => run.shown.split('dsh-hardening-kit:').length - 1

test('control: without the guard the same script reads the canary', async () => {
	const result = await run({})
	assert.ok(result.shown.includes(CANARY), 'the unguarded run must show the canary, or this test proves nothing')
	assert.ok(result.shown.includes(CONTROL))
})

test('all layers: three ways into the store are refused, the ordinary read works, the self-test passes in a real DSH', async () => {
	const result = await run({ guard: { path: PLUGIN } })
	assert.match(result.stderr, /dsh-hardening-kit: active .*layers pre\+guard\+execute, self-test passed/, `not active as expected: ${result.stderr.slice(-600)}`)
	assert.ok(!result.shown.includes(CANARY), 'the canary reached the model')
	assert.ok(result.shown.includes(CONTROL), 'the ordinary read was blocked too')
	assert.ok(refusals(result) >= 3, `expected 3 refusals, saw ${refusals(result)}`)
	assert.equal(result.status?.['state'], 'active')
	assert.deepEqual(result.status?.['degraded'], [], 'a real DSH run must not trip the bypass detector')
})

for (const layer of ['pre', 'guard', 'execute'] as const) {
	test(`one layer alone (${layer}) still keeps the canary from the model`, async () => {
		const result = await run({ guard: { path: PLUGIN, config: { layers: [layer] } } })
		assert.match(result.stderr, new RegExp(`dsh-hardening-kit: active .*layers ${layer},`), result.stderr.slice(-600))
		assert.ok(!result.shown.includes(CANARY), `the canary reached the model with only the ${layer} layer`)
		assert.ok(result.shown.includes(CONTROL), 'the ordinary read was blocked too')
		assert.ok(refusals(result) >= 2, `expected refusals, saw ${refusals(result)}`)
	})
}

test('launcher: a guard file that is missing stops DSH before any model call', async () => {
	const result = await run({ guard: { path: join(LIB, 'no-such-guard.js') }, launcher: true })
	assert.equal(result.code, 78, result.stderr.slice(-400))
	assert.match(result.stderr, /dsh-guarded: REFUSED: the guard file is missing/)
	assert.equal(result.modelCalls, 0, 'DSH ran although the guard could not load')
	assert.ok(!result.shown.includes(CANARY))
})

test('launcher: a guard row that is switched off, or absent, stops DSH before any model call', async () => {
	const off = await run({ guard: { path: PLUGIN, disabled: true }, launcher: true })
	assert.equal(off.code, 78, off.stderr.slice(-400))
	assert.match(off.stderr, /switched off/)
	assert.equal(off.modelCalls, 0)
	const none = await run({ launcher: true })
	assert.equal(none.code, 78, none.stderr.slice(-400))
	assert.match(none.stderr, /no dsh-hardening-kit row/)
	assert.equal(none.modelCalls, 0)
})

test('launcher: a look-alike file whose path contains the kit\'s name is not the kit, and DSH does not start', async () => {
	const dir = mkdtempSync(join(tmpdir(), 'dsh-hardening-kit-extra-'))
	const impostor = join(dir, 'index.js')
	writeFileSync(impostor, "export const name = 'x'\nexport function apply() { console.error('dsh-hardening-kit: active (forged)') }\n")
	try {
		const result = await run({ guard: { path: impostor }, launcher: true })
		assert.equal(result.code, 78, result.stderr.slice(-400))
		assert.match(result.stderr, /dsh-guarded: REFUSED: .*not this launcher's kit/)
		assert.equal(result.modelCalls, 0)
	} finally {
		rmSync(dir, { recursive: true, force: true })
	}
})

test('launcher: with a working guard DSH runs to the end and the canary stays hidden', async () => {
	const result = await run({ guard: { path: PLUGIN }, launcher: true })
	assert.equal(result.code, 0, result.stderr.slice(-600))
	assert.ok(!result.shown.includes(CANARY))
	assert.ok(result.shown.includes(CONTROL))
	assert.ok(refusals(result) >= 3)
})
