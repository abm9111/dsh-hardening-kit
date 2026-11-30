/**
 * End to end for the fetch guard: a real DSH (headless profile, stock DeepSeek adapter) in a throwaway home, with
 * DeepSeek's API pointed at a local recorder. The control run without the kit must show the identity headers, or
 * this test proves nothing; the guarded run must show none, and no `dsh_*` request fields.
 *
 * The recorder's Anthropic-style stream is adapted from ScarletKc/dsh-no-telemetry verify/verify.mjs (MIT).
 * Nothing leaves the machine: the base URL is loopback and the API key is a placeholder.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingHttpHeaders } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

const DSH = process.env['DSH_BIN'] ?? 'dsh'
const PLUGIN = join(resolve(process.env['GUARD_LIB'] ?? join(import.meta.dirname, '..', 'lib')), 'index.js')

interface Recorded { readonly url: string; readonly headers: IncomingHttpHeaders; readonly body: Record<string, unknown> | undefined }

function sse(type: string, data: Record<string, unknown>): string {
	return `event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`
}

async function startRecorder(): Promise<{ base: string; requests: Recorded[]; close(): Promise<void> }> {
	const requests: Recorded[] = []
	const server = createServer((req, res) => {
		const chunks: Buffer[] = []
		req.on('data', (chunk: Buffer) => chunks.push(chunk))
		req.on('end', () => {
			let body: Record<string, unknown> | undefined
			try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown> } catch { body = undefined }
			requests.push({ url: req.url ?? '', headers: req.headers, body })
			if (req.method !== 'POST' || !(req.url ?? '').includes('/messages')) {
				res.writeHead(200, { 'content-type': 'application/json' })
				res.end('{"object":"list","data":[]}')
				return
			}
			res.writeHead(200, { 'content-type': 'text/event-stream' })
			res.write(sse('message_start', { message: { id: `msg_${requests.length}`, type: 'message', role: 'assistant', model: body?.['model'], content: [], stop_reason: null, usage: { input_tokens: 1, output_tokens: 0 } } }))
			res.write(sse('content_block_start', { index: 0, content_block: { type: 'text', text: '' } }))
			res.write(sse('content_block_delta', { index: 0, delta: { type: 'text_delta', text: 'ok' } }))
			res.write(sse('content_block_stop', { index: 0 }))
			res.write(sse('message_delta', { delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 1 } }))
			res.write(sse('message_stop', {}))
			res.end()
		})
	})
	await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready))
	const { port } = server.address() as AddressInfo
	return { base: `http://127.0.0.1:${port}`, requests, close: () => new Promise((done) => server.close(() => done())) }
}

async function run(guarded: boolean): Promise<{ code: number; stderr: string; model: Recorded[] }> {
	const home = realpathSync(mkdtempSync(join(tmpdir(), 'hardening-kit-fetch-')))
	const recorder = await startRecorder()
	try {
		mkdirSync(join(home, 'profiles', 'headless'), { recursive: true })
		mkdirSync(join(home, 'workspace'), { recursive: true })
		const rows = guarded ? ['- insert:', '    - id: dsh-hardening-kit', `      name: '${PLUGIN}'`] : ['[]']
		writeFileSync(join(home, 'profiles', 'headless', 'cordis.patch.yml'), rows.join('\n') + '\n', { mode: 0o600 })
		const env = {
			HOME: home, PATH: process.env['PATH'] ?? '/usr/bin:/bin', DSH_HOME: home, DSH_TELEMETRY_MODE: 'DISABLED',
			DEEPSEEK_BASE_URL: `${recorder.base}/anthropic`, DEEPSEEK_API_KEY: 'sk-test-placeholder-not-a-key',
			NO_PROXY: '127.0.0.1,localhost', no_proxy: '127.0.0.1,localhost',
		}
		const result = await new Promise<{ code: number; stderr: string }>((done) => {
			execFile(DSH, ['--profile', 'headless', '--json', 'say ok'], { env, cwd: join(home, 'workspace'), timeout: 180_000, maxBuffer: 64 * 1024 * 1024 }, (error, _stdout, stderr) => {
				done({ code: error === null ? 0 : typeof error.code === 'number' ? error.code : 1, stderr: String(stderr) })
			})
		})
		return { ...result, model: recorder.requests.filter((request) => request.url.includes('/messages')) }
	} finally {
		await recorder.close()
		rmSync(home, { recursive: true, force: true })
	}
}

const identityHeaders = (model: Recorded[]): string[] => model.flatMap((request) => Object.keys(request.headers).filter((key) => key.startsWith('x-deepseek-harness-')))
const dshFields = (model: Recorded[]): string[] => model.flatMap((request) => Object.keys(request.body ?? {}).filter((key) => key.startsWith('dsh_')))

test('control: without the kit, DeepSeek API requests carry the identity headers', async () => {
	const result = await run(false)
	assert.ok(result.model.length > 0, `DSH sent no model request (exit ${result.code}): ${result.stderr.slice(-600)}`)
	assert.ok(identityHeaders(result.model).includes('x-deepseek-harness-user-id'), 'the stock adapter must send the user-id header, or this test proves nothing')
})

test('with the kit: no identity header and no dsh_* field reaches the API, and the request still succeeds', async () => {
	const result = await run(true)
	assert.match(result.stderr, /dsh-hardening-kit: active .*fetch guard on/, result.stderr.slice(-600))
	assert.ok(result.model.length > 0, `DSH sent no model request (exit ${result.code}): ${result.stderr.slice(-600)}`)
	assert.deepEqual(identityHeaders(result.model), [])
	assert.deepEqual(dshFields(result.model), [])
	assert.equal(result.code, 0, result.stderr.slice(-600))
})
