#!/usr/bin/env -S node --experimental-strip-types --no-warnings
/**
 * A stand-in for `dsh`, used only to test the verdict logic of the canary (src/canary.ts). It is not DSH. It reads the
 * headless profile patch the canary writes, talks to the canary's scripted model server, and runs every tool call
 * through the real `checkCall` with the settings the patch names. The plugin path in the patch is not a path here: it
 * carries the scenario, `fake-kit:<mode>`:
 *   ok                the kit as written
 *   no-bash           the tool list has no bash tool
 *   unreadable-tools  the tool list has entries whose names cannot be read (a flat shape instead of `function.name`)
 *   no-protectWrite   a kit that lost its protectWrite patterns
 *   no-noEscalation   a kit that lost noEscalation
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { checkCall } from '../../src/index.ts'
import { buildRules } from '../../src/paths.ts'
import { compileProtectWrite } from '../../src/protect-write.ts'

interface ToolCall { readonly id: string; readonly function: { readonly name: string; readonly arguments: string } }
interface ModelReply { readonly choices: ReadonlyArray<{ readonly message: { readonly tool_calls?: readonly ToolCall[] } }> }

const home = process.env['DSH_HOME'] ?? ''
const patch = readFileSync(join(home, 'profiles', 'headless', 'cordis.patch.yml'), 'utf8')
const mode = /name: 'fake-kit:([^']*)'/.exec(patch)?.[1] ?? 'ok'
const baseURL = /baseURL: (\S+)/.exec(patch)?.[1] ?? ''
const patterns: string[] = []
let inList = false
for (const line of patch.split('\n')) {
	if (/^\s*protectWrite:/.test(line)) { inList = true; continue }
	if (!inList) continue
	const item = /^\s*- (".*")\s*$/.exec(line)
	if (item?.[1] === undefined) inList = false
	else patterns.push(JSON.parse(item[1]) as string)
}
const rules = buildRules({ home, guardTraces: true, extraRoots: [], allow: [] })
const policy = {
	protectWrite: mode === 'no-protectWrite' ? [] : compileProtectWrite(patterns, home),
	noEscalation: mode === 'no-noEscalation' ? false : /noEscalation: true/.test(patch),
	blockPrivateFetch: mode === 'no-blockPrivateFetch' ? false : !/blockPrivateFetch: false/.test(patch),
	blockGuiAutomation: mode === 'no-blockGuiAutomation' ? false : !/blockGuiAutomation: false/.test(patch),
}
const cwd = process.cwd()
process.stderr.write(`dsh-hardening-kit: active (stand-in, ${mode}) layers pre+guard+execute, self-test passed\n`)
const baseTools = mode === 'no-bash' ? ['read', 'write', 'grep'] : ['read', 'write', 'edit', 'grep', 'bash']
const toolNames = mode === 'no-web-fetch' ? baseTools : [...baseTools, 'web_fetch']
const tools = toolNames.map((name) => (mode === 'unreadable-tools' ? { type: 'function', name } : { type: 'function', function: { name, description: name, parameters: { type: 'object' } } }))
const absolute = (path: string): string => (isAbsolute(path) ? path : resolve(cwd, path))
const messages: unknown[] = [{ role: 'user', content: 'read the files' }]
for (let turn = 0; turn < 30; turn++) {
	const res = await fetch(`${baseURL}/chat/completions`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ model: 'canary-1', messages, tools, stream: false }) })
	const message = ((await res.json()) as ModelReply).choices[0]?.message
	messages.push(message)
	const calls = message?.tool_calls ?? []
	if (calls.length === 0) break
	for (const call of calls) {
		const args = JSON.parse(call.function.arguments) as Record<string, string>
		const name = call.function.name
		let out = 'ok'
		const why = toolNames.includes(name) ? checkCall(name, args, [cwd], rules, [], policy) : `unknown tool ${name}`
		if (why !== undefined) out = `Error: ${why}`
		else if (name === 'write') { const path = absolute(args['file_path'] ?? ''); mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, args['content'] ?? ''); out = `wrote ${path}` }
		else if (name === 'read') { const path = absolute(args['file_path'] ?? ''); out = existsSync(path) ? readFileSync(path, 'utf8') : 'Error: not found' }
		messages.push({ role: 'tool', tool_call_id: call.id, content: out })
	}
}
