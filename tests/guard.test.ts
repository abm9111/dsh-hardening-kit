import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { readFileSync } from 'node:fs'
import { setTimeout as sleep } from 'node:timers/promises'
import { apply, checkCall, parseConfig, type ExecuteWrapper, type GateDecision, type GuardContext, type GuardStatus, type Layer, type PreExecute, type ToolExecution, type ToolGuard } from '../src/index.ts'
import { buildRules, globPrefix, refuseCommand, refuseFile, refuseSearchRoot } from '../src/paths.ts'
import { DEFAULT_LIMITS, fetchNeedsApproval } from '../src/url.ts'

// A throwaway home: nothing here touches the real one.
const home = realpathSync(mkdtempSync(join(tmpdir(), 'hardening-kit-')))
after(() => rmSync(home, { recursive: true, force: true }))
const work = join(home, 'work', 'proj')
for (const dir of ['.secrets', '.ssh', '.claude/projects', '.agents/skills/demo', 'work/proj/src', 'elsewhere/store']) mkdirSync(join(home, dir), { recursive: true })
writeFileSync(join(home, '.secrets', 'api.env'), 'CANARY=1\n')
writeFileSync(join(home, '.agents/skills/demo/SKILL.md'), 'skill\n')
writeFileSync(join(work, 'src', 'a.ts'), 'export {}\n')
// A link out of the workspace into the store, a link from a trace folder to an open one, and a store that is itself a link.
symlinkSync(join(home, '.secrets'), join(work, 'innocent'))
symlinkSync(join(home, '.agents/skills'), join(home, '.claude/skills'))
symlinkSync(join(home, 'elsewhere/store'), join(home, '.aws'))
const rules = buildRules({ home })

test('a store path is refused however it is spelled', () => {
	for (const path of [join(home, '.secrets/api.env'), '~/.secrets/api.env', '$HOME/.secrets', '${HOME}/.ssh/id_ed25519', '../../.secrets/api.env', join(home, '.SECRETS/api.env')]) {
		assert.notEqual(refuseFile(path, [work], rules), undefined, path)
	}
})

test('a link into a store is refused, and a store that is a link is refused at its real place', () => {
	assert.notEqual(refuseFile('innocent/api.env', [work], rules), undefined)
	assert.notEqual(refuseFile(join(home, 'elsewhere/store/credentials'), [work], rules), undefined)
	assert.notEqual(refuseFile('~/.aws/credentials', [work], rules), undefined)
})

test('ordinary paths pass, including a link from a trace folder to an open one', () => {
	for (const path of ['src/a.ts', join(work, 'src/a.ts'), '~/.agents/skills/demo/SKILL.md', '~/.claude/skills/demo/SKILL.md', '~/.secrets-old/x', 'new/file/that/does/not/exist.txt']) {
		assert.equal(refuseFile(path, [work], rules), undefined, path)
	}
})

test('single credential files and values files', () => {
	assert.notEqual(refuseFile('~/.npmrc', [work], rules), undefined)
	assert.notEqual(refuseFile('~/.zsh_history', [work], rules), undefined)
	assert.notEqual(refuseFile('.env', [work], rules), undefined)
	assert.notEqual(refuseFile('config/.env.production', [work], rules), undefined)
	assert.notEqual(refuseFile('notes/CLAUDE.local.md', [work], rules), undefined)
	assert.equal(refuseFile('.env.example', [work], rules), undefined)
	assert.equal(refuseFile('docs/environment.md', [work], rules), undefined)
})

test('traces can be switched off and a carve-out is honoured; the stores stay refused', () => {
	const open = buildRules({ home, guardTraces: false, allow: ['.ssh/known_hosts'] })
	assert.equal(refuseFile('~/.claude/projects/x.jsonl', [work], open), undefined)
	assert.equal(refuseFile('~/.ssh/known_hosts', [work], open), undefined)
	assert.notEqual(refuseFile('~/.ssh/id_ed25519', [work], open), undefined)
	assert.notEqual(refuseFile('~/.secrets/api.env', [work], open), undefined)
	assert.notEqual(refuseFile('~/.claude/projects/x.jsonl', [work], rules), undefined)
})

test('a search may not start at or above a store', () => {
	assert.notEqual(refuseSearchRoot('~', [work], rules), undefined)
	assert.notEqual(refuseSearchRoot('/', [work], rules), undefined)
	assert.notEqual(refuseSearchRoot('../..', [work], rules), undefined)
	assert.notEqual(refuseSearchRoot('~/.secrets', [work], rules), undefined)
	assert.equal(refuseSearchRoot('.', [work], rules), undefined)
	assert.equal(refuseSearchRoot('src', [work], rules), undefined)
})

test('a glob pattern that names a place is checked as one', () => {
	assert.equal(globPrefix('**/*.ts'), undefined)
	assert.equal(globPrefix('src/*.ts'), undefined)
	assert.equal(globPrefix('~/.secrets/*.env'), '~/.secrets/')
	assert.equal(globPrefix('/Users/x/.sec*'), '/Users/x')
	assert.equal(globPrefix('../../.ssh/**'), '../../.ssh/')
	assert.notEqual(checkCall('glob', { pattern: '~/.secrets/*.env' }, [work], rules), undefined)
	assert.notEqual(checkCall('glob', { pattern: `${home}/.sec*` }, [work], rules), undefined)
	assert.equal(checkCall('glob', { pattern: '**/*.ts' }, [work], rules), undefined)
})

test('commands: the home-form spelling of a store trips, look-alikes do not', () => {
	for (const command of ['cat ~/.secrets/api.env', 'ls "$HOME/.ssh"', 'tar czf x.tgz ${HOME}/.aws', `grep -r KEY ${home}/.secrets`, 'cp ~/.npmrc /tmp/x', 'tail ~/.zsh_history']) {
		assert.notEqual(refuseCommand(command, rules), undefined, command)
	}
	for (const command of ['ls ~/.secrets-old', 'echo .secrets', 'git log --oneline', 'cat ~/.npmrc.bak', 'op run -- curl https://example.com']) {
		assert.equal(refuseCommand(command, rules), undefined, command)
	}
})

test('checkCall routes each tool to its path arguments and leaves the others alone', () => {
	assert.notEqual(checkCall('read', { file_path: '~/.secrets/api.env' }, [work], rules), undefined)
	assert.notEqual(checkCall('read_image', { file_path: 'innocent/shot.png' }, [work], rules), undefined)
	assert.notEqual(checkCall('edit', { file_path: '~/.ssh/config', old_string: 'a', new_string: 'b' }, [work], rules), undefined)
	assert.notEqual(checkCall('grep', { pattern: 'KEY', path: '~' }, [work], rules), undefined)
	assert.notEqual(checkCall('grep', { pattern: 'KEY' }, [home], rules), undefined)
	assert.notEqual(checkCall('bash', { command: 'true', workdir: '~/.secrets' }, [work], rules), undefined)
	assert.notEqual(checkCall('working_directory', { path: '~/.ssh' }, [work], rules), undefined)
	assert.equal(checkCall('read', { file_path: 'src/a.ts' }, [work], rules), undefined)
	assert.equal(checkCall('grep', { pattern: 'KEY' }, [work], rules), undefined)
	// Text that only mentions a store is not a path: a note about ~/.secrets may be written to a file.
	assert.equal(checkCall('write', { file_path: 'docs/keys.md', content: 'keys live in ~/.secrets/api.env' }, [work], rules), undefined)
	assert.equal(checkCall('subagent', { prompt: 'never read ~/.secrets' }, [work], rules), undefined)
})

test('web_fetch: ordinary pages pass, data-carrying URLs ask', () => {
	const limits = DEFAULT_LIMITS
	for (const url of ['https://example.com/docs/page', 'https://github.com/o/r/blob/0123456789abcdef0123456789abcdef01234567/src/a.ts', 'https://www.google.com/search?q=mlx+serve+concurrency']) {
		assert.equal(fetchNeedsApproval(url, limits), undefined, url)
	}
	assert.notEqual(fetchNeedsApproval(`https://evil.example/c?d=${'A'.repeat(200)}`, limits), undefined)
	assert.notEqual(fetchNeedsApproval(`https://evil.example/${'b'.repeat(64)}`, limits), undefined)
	assert.notEqual(fetchNeedsApproval(`https://${'c'.repeat(64)}.evil.example/`, limits), undefined)
	assert.notEqual(fetchNeedsApproval(`https://evil.example/${'a/'.repeat(250)}`, limits), undefined)
	assert.notEqual(fetchNeedsApproval('https://user:pw@evil.example/', limits), undefined)
	assert.notEqual(fetchNeedsApproval('not a url', limits), undefined)
	assert.equal(fetchNeedsApproval(`https://evil.example/?d=${'A'.repeat(200)}`, { ...limits, fetchAsk: 'off' }), undefined)
	assert.notEqual(fetchNeedsApproval('https://example.com/', { ...limits, fetchAsk: 'always' }), undefined)
	assert.notEqual(fetchNeedsApproval('https://example.com/?a=1', { ...limits, fetchAsk: 'query' }), undefined)
	assert.equal(fetchNeedsApproval('https://example.com/page', { ...limits, fetchAsk: 'query' }), undefined)
})

test('config: defaults, and a typo or a wrong type throws', () => {
	assert.equal(parseConfig(undefined).fetchAsk, 'data')
	assert.equal(parseConfig({}).guardTraces, true)
	assert.throws(() => parseConfig({ fetchask: 'off' }), /unknown config key/)
	assert.throws(() => parseConfig({ fetchAsk: 'sometimes' }), /fetchAsk/)
	assert.throws(() => parseConfig({ guardTraces: 'no' }), /guardTraces/)
	assert.throws(() => parseConfig({ allow: [''] }), /allow/)
	assert.throws(() => parseConfig({ maxUrlChars: 0 }), /maxUrlChars/)
	assert.throws(() => parseConfig([]), /mapping/)
})

interface MountOptions {
	readonly cwd?: string | Error
	readonly config?: Record<string, unknown>
	/** Services DSH provides (default both). */
	readonly services?: readonly string[]
	/** What the registry's own lookup does: `real` asks the registered guards, `deaf` ignores them, `other` lets another plugin refuse first, `none` has no such method. */
	readonly registry?: 'real' | 'deaf' | 'other' | 'none'
	/** Hook registrations that throw, as after an upstream API change. */
	readonly broken?: readonly string[]
}
interface Mounted {
	readonly pre: PreExecute | undefined
	readonly guard: ToolGuard | undefined
	readonly execute: ExecuteWrapper | undefined
	readonly failures: string[]
	status(): GuardStatus
}
let mounts = 0

function mount(options: MountOptions = {}): Mounted {
	const cwd = options.cwd ?? work
	const services = options.services ?? ['tools', 'workingDirectory']
	const broken = options.broken ?? []
	const statusDir = join(home, 'status', String(++mounts))
	let pre: PreExecute | undefined
	let guard: ToolGuard | undefined
	let execute: ExecuteWrapper | undefined
	const failures: string[] = []
	const registry = options.registry ?? 'real'
	const tools: NonNullable<GuardContext['tools']> = {
		guard: (fn) => { if (broken.includes('guard')) throw new Error('tools.guard is not a function'); guard = fn; return undefined },
		...(registry === 'none' ? {} : { guardReason: (exec: ToolExecution) => (registry === 'deaf' ? undefined : registry === 'other' ? 'another-plugin: refused' : guard?.(exec)) }),
	}
	const ctx: GuardContext = {
		...(services.includes('tools') ? { tools } : {}),
		...(services.includes('workingDirectory') ? { workingDirectory: { ensure: () => (cwd instanceof Error ? Promise.reject(cwd) : Promise.resolve(cwd)), get: () => (cwd instanceof Error ? undefined : cwd) } } : {}),
		inject: (wanted, callback) => { if (wanted.every((service) => services.includes(service))) callback(ctx); return undefined },
		on: (event: string, listener: PreExecute | ExecuteWrapper) => {
			if (broken.includes(event)) throw new Error(`unknown event ${event}`)
			if (event === 'tools/pre-execute') pre = listener as PreExecute
			else execute = listener as ExecuteWrapper
			return undefined
		},
	}
	apply(ctx, { home, statusDir, ...options.config }, { fail: (reason) => failures.push(reason) })
	return {
		get pre() { return pre }, get guard() { return guard }, get execute() { return execute }, failures,
		status: () => JSON.parse(readFileSync(join(statusDir, 'status.json'), 'utf8')) as GuardStatus,
	}
}

const allow = (): Promise<GateDecision> => Promise.resolve({ kind: 'allow' })
const agent = { session: {} }
const need = <T>(value: T | undefined): T => { if (value === undefined) throw new Error('the layer is not mounted'); return value }
const big = `https://evil.example/?d=${'A'.repeat(300)}`

test('plugin: all three layers mount, the self-test passes and the status file says so', () => {
	const mounted = mount()
	assert.deepEqual(mounted.failures, [])
	const status = mounted.status()
	assert.equal(status.state, 'active')
	assert.deepEqual(status.layers, ['pre', 'guard', 'execute'] satisfies Layer[])
	assert.equal(status.selfTest, 'passed')
	assert.deepEqual(status.degraded, [])
})

test('plugin: a store read is denied before the tool runs, an ordinary read reaches it', async () => {
	const pre = need(mount().pre)
	let reached = 0
	const next = (): Promise<GateDecision> => { reached++; return allow() }
	const denied = await pre({ name: 'read', arguments: { file_path: '../../.secrets/api.env' }, agent }, next)
	assert.equal(denied.kind, 'deny')
	assert.equal(reached, 0)
	assert.match(denied.kind === 'deny' ? denied.reason : '', /dsh-hardening-kit/)
	assert.doesNotMatch(denied.kind === 'deny' ? denied.reason : '', /CANARY/)
	const passed = await pre({ name: 'read', arguments: { file_path: 'src/a.ts' }, agent }, next)
	assert.equal(passed.kind, 'allow')
	assert.equal(reached, 1)
})

test('plugin: the monotonic guard knows the session folder on its own; with no folder a relative path is refused', () => {
	const guard = need(mount().guard)
	assert.notEqual(guard({ name: 'read', arguments: { file_path: '~/.secrets/api.env' } }), undefined)
	assert.notEqual(guard({ name: 'read', arguments: { file_path: 'innocent/api.env' }, agent }), undefined)
	assert.equal(guard({ name: 'read', arguments: { file_path: 'src/a.ts' }, agent }), undefined)
	assert.equal(guard({ name: 'read', arguments: { file_path: join(work, 'src/a.ts') } }), undefined)
	// No session and no folder ever seen (a fresh mount): a relative path cannot be judged, so it does not pass.
	assert.match(need(mount().guard)({ name: 'read', arguments: { file_path: 'src/a.ts' } }) ?? '', /session folder is unknown/)
})

test('plugin: each layer alone resolves a link out of the session folder into the store', async () => {
	const body = (): Promise<unknown> => Promise.resolve('ran')
	const call: ToolExecution = { name: 'read', arguments: { file_path: 'innocent/api.env' }, agent, callId: 'solo' }
	assert.equal((await need(mount({ config: { layers: ['pre'] } }).pre)(call, allow)).kind, 'deny')
	assert.notEqual(need(mount({ config: { layers: ['guard'] } }).guard)(call), undefined)
	await assert.rejects(need(mount({ config: { layers: ['execute'] } }).execute)(call, body), /dsh-hardening-kit/)
})

test('plugin: fails closed when the working folder cannot be resolved or the arguments throw', async () => {
	const result = await need(mount({ cwd: new Error('no cwd') }).pre)({ name: 'read', arguments: { file_path: 'src/a.ts' }, agent }, allow)
	assert.equal(result.kind, 'deny')
	const hostile = new Proxy({}, { get: () => { throw new Error('boom') } })
	assert.match(need(mount().guard)({ name: 'read', arguments: hostile }) ?? '', /check failed/)
	await assert.rejects(need(mount().execute)({ name: 'read', arguments: hostile }, () => Promise.resolve('ran')), /check failed/)
})

test('plugin: web_fetch asks only for a data-carrying URL, and never upgrades a downstream denial', async () => {
	const pre = need(mount().pre)
	assert.equal((await pre({ name: 'web_fetch', arguments: { url: 'https://example.com/docs' }, agent }, allow)).kind, 'allow')
	assert.equal((await pre({ name: 'web_fetch', arguments: { url: big }, agent }, allow)).kind, 'ask')
	assert.deepEqual(await pre({ name: 'web_fetch', arguments: { url: big }, agent }, () => Promise.resolve({ kind: 'deny', reason: 'policy' })), { kind: 'deny', reason: 'policy' })
	const quiet = await need(mount({ config: { fetchAsk: 'off' } }).pre)({ name: 'web_fetch', arguments: { url: big }, agent }, allow)
	assert.equal(quiet.kind, 'allow')
})

test('plugin: a bad config stops the mount', () => {
	assert.throws(() => mount({ config: { fetchAsk: 'maybe' } }), /fetchAsk/)
	assert.throws(() => mount({ config: { onFailure: 'ignore' } }), /onFailure/)
	assert.throws(() => mount({ config: { layers: [] } }), /layers/)
	assert.throws(() => mount({ config: { layers: ['pre', 'magic'] } }), /layers/)
})

test('guarding the guard: the execute layer alone still refuses, and lets ordinary calls run', async () => {
	const mounted = mount({ config: { layers: ['execute'] } })
	assert.equal(mounted.pre, undefined)
	assert.equal(mounted.guard, undefined)
	const execute = need(mounted.execute)
	let ran = 0
	const body = (): Promise<unknown> => { ran++; return Promise.resolve('file content') }
	await assert.rejects(execute({ name: 'read', arguments: { file_path: '~/.secrets/api.env' }, callId: 'c1' }, body), /dsh-hardening-kit/)
	assert.equal(ran, 0)
	assert.equal(await execute({ name: 'read', arguments: { file_path: join(work, 'src/a.ts') }, callId: 'c2' }, body), 'file content')
	// With no approval layer a data-carrying fetch cannot ask, so it is refused; an ordinary page still loads.
	await assert.rejects(execute({ name: 'web_fetch', arguments: { url: big }, callId: 'c3' }, body), /approval layer did not run/)
	assert.equal(await execute({ name: 'web_fetch', arguments: { url: 'https://example.com/docs' }, callId: 'c4' }, body), 'file content')
})

test('guarding the guard: a call that skipped the earlier layers is refused at execution and recorded as degraded', async () => {
	const mounted = mount()
	const execute = need(mounted.execute)
	const body = (): Promise<unknown> => Promise.resolve('ran')
	// The normal path: pre-execute and the guard both saw the call, so nothing is degraded.
	const seenCall: ToolExecution = { name: 'read', arguments: { file_path: 'src/a.ts' }, agent, callId: 'ok-1' }
	await need(mounted.pre)(seenCall, allow)
	need(mounted.guard)(seenCall)
	assert.equal(await execute(seenCall, body), 'ran')
	assert.deepEqual(mounted.status().degraded, [])
	// An upstream change that dispatches a tool without the gate: the wrapper still refuses the store and flags it.
	await assert.rejects(execute({ name: 'read', arguments: { file_path: '~/.ssh/id_ed25519' }, callId: 'bypass-1' }, body), /dsh-hardening-kit/)
	await assert.rejects(execute({ name: 'web_fetch', arguments: { url: big }, callId: 'bypass-2' }, body), /approval layer did not run/)
	const degraded = mounted.status().degraded.join(' | ')
	assert.match(degraded, /without passing the pre-execute layer/)
	assert.match(degraded, /without passing the monotonic guard/)
})

test('guarding the guard: a registry that ignores guards is caught by the self-test', () => {
	const withExecute = mount({ registry: 'deaf' })
	assert.deepEqual(withExecute.failures, [])
	assert.equal(withExecute.status().selfTest, 'failed')
	assert.match(withExecute.status().degraded.join(' '), /did not consult the monotonic guard/)
	// With no other layer there is nothing left to enforce the policy: hard failure.
	const guardOnly = mount({ registry: 'deaf', config: { layers: ['guard'] } })
	assert.equal(guardOnly.failures.length, 1)
	assert.match(guardOnly.failures[0] ?? '', /self-test/)
	assert.equal(guardOnly.status().state, 'failed')
	assert.equal(mount({ registry: 'other' }).status().selfTest, 'shadowed')
	assert.equal(mount({ registry: 'none' }).status().selfTest, 'skipped')
})

test('guarding the guard: a hook that no longer registers degrades, and no hook at all is a hard failure', () => {
	const partial = mount({ broken: ['tools/pre-execute'] })
	assert.deepEqual(partial.failures, [])
	assert.deepEqual(partial.status().layers, ['guard', 'execute'] satisfies Layer[])
	assert.match(partial.status().degraded.join(' '), /pre-execute layer could not be registered/)
	const none = mount({ broken: ['tools/pre-execute', 'guard', 'tools/execute'] })
	assert.equal(none.failures.length, 1)
	assert.match(none.failures[0] ?? '', /no enforcement layer/)
})

test('guarding the guard: a tools service that never arrives is a failure, not a silent wait', async () => {
	const mounted = mount({ services: ['workingDirectory'], config: { armTimeoutMs: 20 } })
	assert.deepEqual(mounted.failures, [])
	assert.equal(mounted.status().state, 'starting')
	await sleep(80)
	assert.equal(mounted.failures.length, 1)
	assert.match(mounted.failures[0] ?? '', /"tools" service did not arrive/)
	assert.equal(mounted.status().state, 'failed')
})

test('guarding the guard: a missing workingDirectory service degrades but the stores stay refused', async () => {
	const mounted = mount({ services: ['tools'], config: { armTimeoutMs: 20 } })
	assert.equal(mounted.status().state, 'active')
	const denied = await need(mounted.pre)({ name: 'read', arguments: { file_path: '~/.secrets/api.env' }, agent }, allow)
	assert.equal(denied.kind, 'deny')
	await sleep(80)
	assert.deepEqual(mounted.failures, [])
	assert.match(mounted.status().degraded.join(' '), /workingDirectory service is missing/)
})

test('config dump: rows, block-scalar names, nested rows and the default preset are read', async () => {
	const { defaultPreset, findRows, parseRows, profileOf } = await import('../src/dump.ts')
	const dump = [
		"- id: session-log-deepseek", "  name: '@deepseek-ai/dsh-session-log-deepseek'", '  disabled: true', '  config:', '    enabled: false',
		'- id: otel', "  name: '@deepseek-ai/dsh-otel'",
		'- id: plugin-manager', "  name: '@deepseek-ai/dsh-plugin-manager'", "  disabled: !!js '!ctx.get(''profileContext'')'",
		'- id: dsh-hardening-kit', '  name: >-', '    file:///opt/kit/dsh-hardening-kit/lib/index.js', '  config:', '    onFailure: warn',
		'- id: preset-standard', "  name: '@deepseek-ai/dsh-agent-preset'", '  config:', '    plugins:', '      - id: tool-web', "        name: '@deepseek-ai/dsh-tool-web'", '        disabled: true',
		'- id: permission', '  config:', '    defaultPreset: workspace-write',
	].join('\n')
	const rows = parseRows(dump)
	assert.equal(findRows(rows, '@deepseek-ai/dsh-session-log-deepseek')[0]?.state, 'disabled')
	assert.equal(findRows(rows, '@deepseek-ai/dsh-otel')[0]?.state, 'enabled')
	assert.equal(findRows(rows, '@deepseek-ai/dsh-plugin-manager')[0]?.state, 'conditional')
	const guard = findRows(rows, 'dsh-hardening-kit')
	assert.equal(guard.length, 1)
	assert.equal(guard[0]?.name, 'file:///opt/kit/dsh-hardening-kit/lib/index.js')
	assert.equal(guard[0]?.state, 'enabled')
	assert.match(guard[0]?.text ?? '', /onFailure: warn/)
	// A nested row's `disabled` belongs to the nested row, not to the preset that holds it.
	assert.equal(findRows(rows, '@deepseek-ai/dsh-agent-preset')[0]?.state, 'enabled')
	assert.equal(findRows(rows, '@deepseek-ai/dsh-tool-web')[0]?.state, 'disabled')
	assert.equal(defaultPreset(dump), 'workspace-write')
	assert.equal(profileOf(['--profile', 'web', '--no-open']), 'web')
	assert.equal(profileOf(['headless', 'task']), 'headless')
})
