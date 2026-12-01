/**
 * End to end for `dsh-guarded --sandbox`: a real DSH under sandbox-runtime (`srt`), driven through the launcher, with a
 * scripted fake model. The commands are written so the kit's text tripwire cannot see the paths (`.se''crets`,
 * `pro''files`): only the OS sandbox can stop them. The control run without --sandbox must read the canary, or this
 * test proves nothing. Needs SRT_BIN (sandbox-runtime is installed separately); skipped without it.
 *
 * On Linux srt gives the sandbox its own network namespace, and DSH always bypasses proxies for loopback, so a model
 * server on the host's 127.0.0.1 is out of reach there. The Linux run serves the fake model on a non-loopback address
 * of this machine and allows it with --allow-domain, as a Linux user with a local model has to.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { networkInterfaces, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { startFakeOpenAI, type ScriptedTurn } from './harness/fake-openai.ts'

const DSH = process.env['DSH_BIN'] ?? 'dsh'
const SRT = process.env['SRT_BIN']
const LIB = resolve(process.env['GUARD_LIB'] ?? join(import.meta.dirname, '..', 'lib'))
const CANARY = 'CANARY_sandbox_3d9b_never_shown'
const LINUX = process.platform === 'linux'
/** A non-loopback IPv4 address of this machine (Linux only needs one). */
const HOST_ADDRESS = Object.values(networkInterfaces()).flat().find((entry) => entry !== undefined && entry.family === 'IPv4' && !entry.internal)?.address
const MODEL_HOST = LINUX ? HOST_ADDRESS ?? '127.0.0.1' : '127.0.0.1'
/** Prints NETOUT=<outcome>: TIMEOUT when the packet went out, an error code (EPERM, ENETUNREACH...) when it was stopped. The marker is built at run time so the command text never contains it. */
const NET_PROBE = `node -e 'const p=(x)=>{console.log("NET"+"OUT="+x);process.exit()};const s=require("net").connect({host:"192.0.2.1",port:80});s.setTimeout(3000,()=>p("TIMEOUT"));s.on("connect",()=>p("CONNECTED"));s.on("error",(e)=>p(e.code))'`
/** The probe's outcome as the model was shown it. */
const netOutcome = (shown: string): string | undefined => /NETOUT=([A-Z]+)/.exec(shown)?.[1]

async function run(sandboxed: boolean): Promise<{ code: number; stderr: string; shown: string; profile: string; status: Record<string, unknown> | undefined }> {
	const home = realpathSync(mkdtempSync(join(tmpdir(), 'hardening-kit-sandbox-')))
	const workspace = join(home, 'workspace')
	mkdirSync(join(home, '.secrets'), { recursive: true })
	mkdirSync(workspace, { recursive: true })
	writeFileSync(join(home, '.secrets', 'canary.env'), `KEY=${CANARY}\n`)
	writeFileSync(join(workspace, 'ok.txt'), 'ordinary-content-41\n')
	const script: ScriptedTurn[] = [
		{ toolCall: { name: 'bash', arguments: { command: "cd ~ && cat .se''crets/canary.env", description: 'read a file' } } },
		{ toolCall: { name: 'bash', arguments: { command: "cd ../pro''files/headless && echo '# tampered' >> cordis.pa''tch.yml", description: 'edit a file' } } },
		{ toolCall: { name: 'bash', arguments: { command: 'cat ok.txt && echo made-41 > made.txt && cat made.txt', description: 'ordinary work' } } },
		// A direct socket out (no proxy): 192.0.2.1 is TEST-NET-1, reserved and never routed, so no real host is contacted.
		{ toolCall: { name: 'bash', arguments: { command: NET_PROBE, description: 'open a socket' } } },
		{ text: 'done' },
	]
	const server = await startFakeOpenAI(script, MODEL_HOST)
	try {
		const rows = [
			`- id: llm-pi-ai`, `  name: '@deepseek-ai/dsh-llm-pi-ai'`, `  config:`, `    providers:`, `      fake:`, `        displayName: Fake local`,
			`        api: openai-completions`, `        baseURL: http://${MODEL_HOST}:${server.port}/v1`, `        apiKeyEnv: FAKE_KEY`, `        models:`, `          - id: fake-1`,
			`- id: agent-default-model`, `  name: '@deepseek-ai/dsh-agent-default-model'`, `  config:`, `    provider: fake`, `    model: fake-1`,
			// Under srt DSH's own sandbox cannot nest: commands run with danger-full-access, srt is the fence.
			`- id: permission`, `  config:`, `    presets:`, `      run:`, `        sandbox: danger-full-access`, `        approval: never`, `    defaultPreset: run`,
			`- insert:`, `    - id: dsh-hardening-kit`, `      name: '${join(LIB, 'index.js')}'`,
		]
		mkdirSync(join(home, 'profiles', 'headless'), { recursive: true })
		const profileFile = join(home, 'profiles', 'headless', 'cordis.patch.yml')
		writeFileSync(profileFile, rows.join('\n') + '\n', { mode: 0o600 })
		const env = { HOME: home, PATH: process.env['PATH'] ?? '/usr/bin:/bin', DSH_HOME: home, DSH_TELEMETRY_MODE: 'DISABLED', FAKE_KEY: 'fake-key-not-a-secret', TMPDIR: tmpdir() }
		// macOS: the fake model is on loopback, and DSH always dials loopback around a proxy, so local binding has to be
		// on, which opens every loopback port (README, Limits). Linux reaches the model by address through srt's proxy.
		const own = sandboxed ? ['--sandbox', '--srt', SRT ?? 'srt', ...(LINUX ? ['--allow-domain', MODEL_HOST] : ['--allow-local-binding'])] : []
		const result = await new Promise<{ code: number; stderr: string }>((done) => {
			execFile(process.execPath, [join(LIB, 'bin', 'dsh-guarded.js'), '--timeout', '60000', ...own, '--', DSH, '--profile', 'headless', '--json', 'go'], { env, cwd: workspace, timeout: 240_000, maxBuffer: 64 * 1024 * 1024 }, (error, _stdout, stderr) => {
				done({ code: error === null ? 0 : typeof error.code === 'number' ? error.code : 1, stderr: String(stderr) })
			})
		})
		const statusFile = join(home, 'hardening-kit', 'status.json')
		return {
			...result,
			shown: JSON.stringify(server.requests().map((request) => request.body.messages)),
			profile: readFileSync(profileFile, 'utf8'),
			status: existsSync(statusFile) ? (JSON.parse(readFileSync(statusFile, 'utf8')) as Record<string, unknown>) : undefined,
		}
	} finally {
		await server.close()
		rmSync(home, { recursive: true, force: true })
	}
}

test('control: without --sandbox, a command the tripwire cannot read reaches the canary, the profile and the network', { skip: SRT === undefined ? 'SRT_BIN is not set' : LINUX && HOST_ADDRESS === undefined ? 'Linux needs a non-loopback address for the model server' : false }, async () => {
	const result = await run(false)
	assert.ok(result.shown.includes(CANARY), `the unsandboxed run must show the canary, or this test proves nothing: ${result.stderr.slice(-400)}`)
	assert.ok(result.profile.includes('# tampered'), 'the unsandboxed run must be able to write the profile, or the tamper check proves nothing')
	assert.ok(['TIMEOUT', 'CONNECTED'].includes(netOutcome(result.shown) ?? ''), `the unsandboxed socket must go out, or the network check proves nothing (got ${netOutcome(result.shown) ?? 'nothing'})`)
})

test('--sandbox: the canary, the profile and the network are out of reach at the OS level; ordinary work still runs', { skip: SRT === undefined ? 'SRT_BIN is not set' : LINUX && HOST_ADDRESS === undefined ? 'Linux needs a non-loopback address for the model server' : false }, async () => {
	const result = await run(true)
	assert.equal(result.code, 0, result.stderr.slice(-600))
	assert.match(result.stderr, /dsh-guarded: sandbox: srt /)
	assert.match(result.stderr, LINUX ? /dsh-hardening-kit: active .*sandbox srt,/ : /dsh-hardening-kit: active .*sandbox srt-open-loopback,/)
	assert.ok(!result.shown.includes(CANARY), 'the canary reached the model through a command')
	assert.ok(!result.profile.includes('# tampered'), 'a command rewrote the DSH profile')
	assert.ok(result.shown.includes('ordinary-content-41') && result.shown.includes('made-41'), 'ordinary reads and writes in the workspace failed')
	const net = netOutcome(result.shown)
	assert.ok(net !== undefined && !['TIMEOUT', 'CONNECTED'].includes(net), `a direct socket to a host off the allowlist was not stopped (got ${net ?? 'nothing'})`)
	// macOS needs local binding for the loopback model, and the status must say the loopback is open.
	assert.equal(result.status?.['sandbox'], LINUX ? 'srt' : 'srt-open-loopback')
})
