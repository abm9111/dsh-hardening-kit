import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'

export type ScriptedReply =
	| { readonly text: string }
	| { readonly toolCall: { readonly name: string; readonly arguments: Record<string, unknown> } }

export type ScriptedTurn = ScriptedReply | ((request: ChatRequest) => ScriptedReply)

export interface ChatMessage { readonly role: string; readonly content: unknown }
export interface ChatRequest {
	readonly model?: string
	readonly messages: readonly ChatMessage[]
	readonly tools?: ReadonlyArray<{ readonly function: { readonly name: string } }>
	readonly stream?: boolean
}
export interface RecordedRequest { readonly body: ChatRequest; readonly at: number }
export interface FakeServer {
	readonly port: number
	requests(): readonly RecordedRequest[]
	/** Requests carrying a non-empty `tools` array; only these consume scripted turns. */
	mainRequests(): readonly RecordedRequest[]
	/** Replace the script and reset the cursor. */
	setScript(script: readonly ScriptedTurn[]): void
	/** Replace the script, reset the cursor and clear the recorded requests. */
	reset(script: readonly ScriptedTurn[]): void
	close(): Promise<void>
}

function readBody(req: IncomingMessage): Promise<string> {
	return new Promise((resolve, reject) => {
		const chunks: Buffer[] = []
		req.on('data', (c: Buffer) => chunks.push(c))
		req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
		req.on('error', reject)
	})
}

function sse(res: ServerResponse, frames: readonly unknown[]): void {
	res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
	for (const f of frames) res.write(`data: ${JSON.stringify(f)}\n\n`)
	res.write('data: [DONE]\n\n')
	res.end()
}

function chunk(id: string, delta: Record<string, unknown>, finish: string | null): Record<string, unknown> {
	return { id, object: 'chat.completion.chunk', created: 1, model: 'fake-1', choices: [{ index: 0, delta, finish_reason: finish }] }
}

/** Start a deterministic OpenAI-compatible server on 127.0.0.1 that answers one scripted turn per request. */
/** @param host - the address to listen on (loopback by default). */
export async function startFakeOpenAI(initialScript: readonly ScriptedTurn[], host = '127.0.0.1'): Promise<FakeServer> {
	const recorded: RecordedRequest[] = []
	let script: readonly ScriptedTurn[] = initialScript
	let cursor = 0
	const server = createServer(async (req, res) => {
		if (req.method === 'GET' && req.url === '/v1/models') {
			res.writeHead(200, { 'content-type': 'application/json' })
			res.end(JSON.stringify({ object: 'list', data: [{ id: 'fake-1', object: 'model' }] }))
			return
		}
		if (req.method === 'POST' && req.url === '/v1/chat/completions') {
			const body = JSON.parse(await readBody(req)) as ChatRequest
			recorded.push({ body, at: Date.now() })
			const isMain = Array.isArray(body.tools) && body.tools.length > 0
			let turn: ScriptedReply = { text: 'aux' }
			if (isMain) {
				const reply = script[Math.min(cursor, script.length - 1)] ?? { text: 'done' }
				turn = typeof reply === 'function' ? reply(body) : reply
				cursor += 1
			}
			const id = `chatcmpl-${cursor}`
			if ('toolCall' in turn) {
				const call = { index: 0, id: `call_${cursor}`, type: 'function', function: { name: turn.toolCall.name, arguments: JSON.stringify(turn.toolCall.arguments) } }
				if (body.stream === true) {
					sse(res, [chunk(id, { role: 'assistant', tool_calls: [call] }, null), chunk(id, {}, 'tool_calls')])
				} else {
					res.writeHead(200, { 'content-type': 'application/json' })
					res.end(JSON.stringify({ id, object: 'chat.completion', model: 'fake-1', choices: [{ index: 0, message: { role: 'assistant', content: null, tool_calls: [call] }, finish_reason: 'tool_calls' }] }))
				}
				return
			}
			if (body.stream === true) {
				sse(res, [chunk(id, { role: 'assistant', content: turn.text }, null), chunk(id, {}, 'stop')])
			} else {
				res.writeHead(200, { 'content-type': 'application/json' })
				res.end(JSON.stringify({ id, object: 'chat.completion', model: 'fake-1', choices: [{ index: 0, message: { role: 'assistant', content: turn.text }, finish_reason: 'stop' }] }))
			}
			return
		}
		res.writeHead(404); res.end()
	})
	await new Promise<void>((resolve) => server.listen(0, host, resolve))
	const port = (server.address() as AddressInfo).port
	return {
		port,
		requests: () => recorded,
		mainRequests: () => recorded.filter((r) => Array.isArray(r.body.tools) && r.body.tools.length > 0),
		setScript: (next: readonly ScriptedTurn[]): void => { script = next; cursor = 0 },
		reset: (next: readonly ScriptedTurn[]): void => { script = next; cursor = 0; recorded.length = 0 },
		close: () => new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve()))),
	}
}
