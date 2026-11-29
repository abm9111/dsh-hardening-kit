/**
 * dsh-hardening-kit: a fail-closed policy for DeepSeek Harness (DSH) tool calls.
 *
 *   1. Credential stores, agent transcripts and values files are refused to the FILE tools (read, read_image, write,
 *      edit, grep, glob, working_directory) in every permission mode. DSH's file tools run inside the Host and are
 *      not confined for reads; DSH's process sandbox covers commands only.
 *   2. A command that spells a refused path in its home form is refused (a text tripwire, not a sandbox).
 *   3. `web_fetch` asks the user before a URL that can carry data leaves (DSH ships it without approval).
 *
 * Three enforcement layers, each fail closed, on three different DSH hooks, so one hook changing upstream does not
 * open the policy: `tools/pre-execute` (knows the working folder, can ask), the monotonic `tools.guard()`, and a
 * `tools/execute` wrapper that re-checks at the last step before the tool body.
 *
 * Guarding the guard (a plugin that silently fails to load protects nothing):
 *   - the services are awaited INSIDE apply, with a deadline: a renamed or missing service is a failure, not a wait;
 *   - a self-test asks DSH's own registry about a credential path and requires this guard's refusal;
 *   - a call that reaches execution without having passed the earlier layers is recorded as degraded;
 *   - a heartbeat status file says what is active, for `harden-check` and the `dsh-guarded` launcher;
 *   - on a hard failure the process exits (config `onFailure: exit`, the default), so DSH never runs unguarded.
 *
 * No `@deepseek-ai/*` imports: DSH loads a local plugin from its source folder, where those packages do not resolve.
 */
import { mkdirSync, renameSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { isAbsolute } from 'node:path'
import { buildRules, canonical, expandHome, globPrefix, refuseCommand, refuseFile, refuseSearchRoot, type GuardRules } from './paths.ts'
import { DEFAULT_LIMITS, fetchNeedsApproval, type FetchAsk, type UrlLimits } from './url.ts'

export const name = 'dsh-hardening-kit'
export const VERSION = '0.2.0'
/** Empty on purpose: see "Guarding the guard" above. */
export const inject: readonly string[] = []

/** The part of a DSH tool execution this plugin reads. */
export interface ToolExecution {
	readonly name: string
	readonly arguments: unknown
	readonly agent?: object | undefined
	readonly signal?: AbortSignal | undefined
	readonly callId?: unknown
}
export type GateDecision =
	| { readonly kind: 'allow' }
	| { readonly kind: 'cancel' }
	| { readonly kind: 'deny'; readonly reason: string }
	| { readonly kind: 'ask'; readonly reason: string; readonly displayReason?: { readonly en: string; readonly zh: string } }
export type PreExecute = (exec: ToolExecution, next: () => Promise<GateDecision>) => Promise<GateDecision>
export type ExecuteWrapper = (exec: ToolExecution, next: () => Promise<unknown>) => Promise<unknown>
export type ToolGuard = (exec: ToolExecution) => string | undefined
/** The part of the DSH plugin context this plugin uses. */
export interface GuardContext {
	readonly tools?: { guard(guard: ToolGuard): unknown; guardReason?(exec: ToolExecution): string | undefined }
	readonly workingDirectory?: { ensure(agent: object, signal?: AbortSignal): Promise<string>; get?(session: unknown): string | undefined }
	inject(services: readonly string[], callback: (ctx: GuardContext) => void): unknown
	on(event: 'tools/pre-execute', listener: PreExecute, options: { readonly prepend: boolean }): unknown
	on(event: 'tools/execute', listener: ExecuteWrapper, options: { readonly prepend: boolean }): unknown
}

export type Layer = 'pre' | 'guard' | 'execute'
export interface GuardConfig extends UrlLimits {
	readonly guardTraces: boolean
	readonly extraRoots: readonly string[]
	readonly allow: readonly string[]
	/** Home folder override, for tests. */
	readonly home: string
	/** `exit` (default): a hard failure stops the process. `warn`: it is only logged; use for a first rollout. */
	readonly onFailure: 'exit' | 'warn'
	/** Enforcement layers to mount (default all three). Fewer layers is a weaker guard: for tests. */
	readonly layers: readonly Layer[]
	/** How long the `tools` service may take to arrive before that counts as a failure. */
	readonly armTimeoutMs: number
	readonly heartbeatMs: number
	/** Folder of `status.json`. */
	readonly statusDir: string
}
/** What `status.json` holds. */
export interface GuardStatus {
	readonly name: string
	readonly version: string
	readonly pid: number
	readonly startedAt: string
	updatedAt: string
	state: 'starting' | 'active' | 'failed'
	layers: Layer[]
	selfTest: 'pending' | 'passed' | 'shadowed' | 'skipped' | 'failed'
	degraded: string[]
	failure?: string
	readonly counts: { pre: number; guard: number; execute: number; refused: number; asked: number }
}
/** Test seams. DSH calls `apply(ctx, config)` only. */
export interface GuardHooks {
	/** Replaces the default hard-failure action (log, then exit when `onFailure` is `exit`). */
	readonly fail?: (reason: string) => void
}

const FETCH_MODES: readonly FetchAsk[] = ['off', 'data', 'query', 'always']
const LAYERS: readonly Layer[] = ['pre', 'guard', 'execute']
const KEYS = new Set(['guardTraces', 'extraRoots', 'allow', 'home', 'fetchAsk', 'maxUrlChars', 'maxQueryChars', 'maxOpaqueRun', 'onFailure', 'layers', 'armTimeoutMs', 'heartbeatMs', 'statusDir'])

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function stringList(value: unknown, field: string): readonly string[] {
	if (value === undefined) return []
	if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string' || entry === '')) throw new Error(`dsh-hardening-kit: ${field} must be a list of non-empty strings`)
	return value as readonly string[]
}

function positiveInt(value: unknown, field: string, fallback: number): number {
	if (value === undefined) return fallback
	if (typeof value !== 'number' || !Number.isInteger(value) || value < 1) throw new Error(`dsh-hardening-kit: ${field} must be a positive integer`)
	return value
}

/** Validate the plugin row's config. An unknown key or a wrong type throws: a typo must not silently weaken the guard. */
export function parseConfig(raw: unknown): GuardConfig {
	const record = raw === undefined || raw === null ? {} : raw
	if (!isRecord(record)) throw new Error('dsh-hardening-kit: config must be a mapping')
	for (const field of Object.keys(record)) if (!KEYS.has(field)) throw new Error(`dsh-hardening-kit: unknown config key "${field}"`)
	const fetchAsk = record['fetchAsk'] ?? DEFAULT_LIMITS.fetchAsk
	if (typeof fetchAsk !== 'string' || !(FETCH_MODES as readonly string[]).includes(fetchAsk)) throw new Error(`dsh-hardening-kit: fetchAsk must be one of ${FETCH_MODES.join(', ')}`)
	const guardTraces = record['guardTraces'] ?? true
	if (typeof guardTraces !== 'boolean') throw new Error('dsh-hardening-kit: guardTraces must be true or false')
	const home = record['home'] ?? homedir()
	if (typeof home !== 'string' || !home.startsWith('/')) throw new Error('dsh-hardening-kit: home must be an absolute path')
	const onFailure = record['onFailure'] ?? 'exit'
	if (onFailure !== 'exit' && onFailure !== 'warn') throw new Error('dsh-hardening-kit: onFailure must be exit or warn')
	const layers = record['layers'] === undefined ? LAYERS : stringList(record['layers'], 'layers')
	if (layers.length === 0 || layers.some((layer) => !(LAYERS as readonly string[]).includes(layer))) throw new Error(`dsh-hardening-kit: layers must name at least one of ${LAYERS.join(', ')}`)
	const statusDir = record['statusDir'] ?? join(process.env['DSH_HOME'] ?? join(home, '.dsh'), 'hardening-kit')
	if (typeof statusDir !== 'string' || !statusDir.startsWith('/')) throw new Error('dsh-hardening-kit: statusDir must be an absolute path')
	return {
		fetchAsk: fetchAsk as FetchAsk,
		maxUrlChars: positiveInt(record['maxUrlChars'], 'maxUrlChars', DEFAULT_LIMITS.maxUrlChars),
		maxQueryChars: positiveInt(record['maxQueryChars'], 'maxQueryChars', DEFAULT_LIMITS.maxQueryChars),
		maxOpaqueRun: positiveInt(record['maxOpaqueRun'], 'maxOpaqueRun', DEFAULT_LIMITS.maxOpaqueRun),
		guardTraces,
		extraRoots: stringList(record['extraRoots'], 'extraRoots'),
		allow: stringList(record['allow'], 'allow'),
		home,
		onFailure,
		layers: layers as readonly Layer[],
		armTimeoutMs: positiveInt(record['armTimeoutMs'], 'armTimeoutMs', 15_000),
		heartbeatMs: positiveInt(record['heartbeatMs'], 'heartbeatMs', 30_000),
		statusDir,
	}
}

function text(args: Record<string, unknown>, field: string): string | undefined {
	const value = args[field]
	return typeof value === 'string' && value !== '' ? value : undefined
}

const FILE_TOOLS = new Set(['read', 'read_image', 'write', 'edit'])
const COMMAND_FIELDS: Readonly<Record<string, readonly string[]>> = { bash: ['command'], pwsh: ['command'], terminal_open: ['command'], terminal_send: ['text', 'input', 'command'] }

function refusal(tool: string, what: string, why: string): string {
	return `dsh-hardening-kit: "${tool}" refused: ${what} is ${why}. The model and its tools do not read credential stores, agent transcripts or values files; if the task needs a key, ask the user to supply it to the command's environment.`
}

/**
 * Why a tool call is refused, or `undefined` when this guard has no objection.
 * @param cwds - working folders a relative path may resolve against (the session's own when known).
 */
export function checkCall(tool: string, rawArgs: unknown, cwds: readonly string[], rules: GuardRules): string | undefined {
	const args = isRecord(rawArgs) ? rawArgs : {}
	// A relative path means nothing without the folder it starts from: with none known, it is refused, not waved through.
	const adrift = (path: string): string | undefined => (cwds.length === 0 && !isAbsolute(expandHome(path.trim(), rules.home)) ? 'a relative path while the session folder is unknown' : undefined)
	if (FILE_TOOLS.has(tool)) {
		for (const field of ['file_path', 'path']) {
			const path = text(args, field)
			const why = path === undefined ? undefined : (adrift(path) ?? refuseFile(path, cwds, rules))
			if (path !== undefined && why !== undefined) return refusal(tool, path, why)
		}
		return undefined
	}
	if (tool === 'grep' || tool === 'glob') {
		// With no `path` the search starts in the working folder.
		const roots = [text(args, 'path') ?? '.']
		const prefix = tool === 'glob' ? globPrefix(text(args, 'pattern') ?? '') : undefined
		if (prefix !== undefined) roots.push(prefix)
		for (const root of roots) {
			const why = adrift(root) ?? refuseSearchRoot(root, cwds, rules)
			if (why !== undefined) return refusal(tool, root, why)
		}
		return undefined
	}
	if (tool === 'working_directory') {
		const path = text(args, 'path') ?? text(args, 'directory')
		const why = path === undefined ? undefined : (adrift(path) ?? refuseFile(path, cwds, rules))
		return path !== undefined && why !== undefined ? refusal(tool, path, why) : undefined
	}
	const fields = COMMAND_FIELDS[tool]
	if (fields !== undefined) {
		for (const field of fields) {
			const command = text(args, field)
			const hit = command === undefined ? undefined : refuseCommand(command, rules)
			if (hit !== undefined) return refusal(tool, hit, 'a credential store or agent transcript')
		}
		const workdir = text(args, 'workdir')
		const why = workdir === undefined ? undefined : refuseFile(workdir, cwds, rules)
		if (workdir !== undefined && why !== undefined) return refusal(tool, workdir, why)
	}
	return undefined
}

function message(error: unknown): string {
	return error instanceof Error ? error.message : String(error)
}

function callId(exec: ToolExecution): string | undefined {
	return typeof exec.callId === 'string' && exec.callId !== '' ? exec.callId : undefined
}

/** A bounded set of recent call ids (a session never has thousands of calls in flight). */
function remember(set: Set<string>, id: string | undefined): void {
	if (id === undefined) return
	set.add(id)
	if (set.size > 4096) for (const oldest of set) { set.delete(oldest); break }
}

/** Mount the guard. Throws on bad config, so DSH reports the row as not activated instead of running it weakened. */
export function apply(ctx: GuardContext, raw?: unknown, hooks: GuardHooks = {}): void {
	const config = parseConfig(raw)
	const rules = buildRules({ home: config.home, guardTraces: config.guardTraces, extraRoots: config.extraRoots, allow: config.allow })
	const status: GuardStatus = {
		name, version: VERSION, pid: process.pid, startedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), state: 'starting',
		layers: [], selfTest: 'pending', degraded: [], counts: { pre: 0, guard: 0, execute: 0, refused: 0, asked: 0 },
	}
	let statusBroken = false
	const writeStatus = (): void => {
		if (statusBroken) return
		try {
			status.updatedAt = new Date().toISOString()
			mkdirSync(config.statusDir, { recursive: true, mode: 0o700 })
			const target = join(config.statusDir, 'status.json')
			writeFileSync(`${target}.${process.pid}.tmp`, JSON.stringify(status, null, 2) + '\n', { mode: 0o600 })
			renameSync(`${target}.${process.pid}.tmp`, target)
		} catch (error) {
			statusBroken = true
			console.error(`dsh-hardening-kit: DEGRADED: the status file cannot be written (${message(error)})`)
		}
	}
	const degrade = (what: string): void => {
		if (status.degraded.includes(what)) return
		status.degraded.push(what)
		console.error(`dsh-hardening-kit: DEGRADED: ${what}`)
		writeStatus()
	}
	const fail = (reason: string): void => {
		status.state = 'failed'
		status.failure = reason
		writeStatus()
		if (hooks.fail !== undefined) { hooks.fail(reason); return }
		console.error(`dsh-hardening-kit: FAILED CLOSED: ${reason}`)
		if (config.onFailure === 'exit') process.exit(78)
	}
	writeStatus()

	let armed = false
	let workingDirectory: GuardContext['workingDirectory']
	const deadline = setTimeout(() => {
		if (!armed) fail(`the "tools" service did not arrive within ${config.armTimeoutMs} ms, so no tool call is being checked`)
		else if (workingDirectory === undefined) degrade('the workingDirectory service is missing: relative paths are checked only against folders seen so far')
	}, config.armTimeoutMs)
	deadline.unref()

	ctx.inject(['workingDirectory'], (inner) => { workingDirectory = inner.workingDirectory })
	ctx.inject(['tools'], (inner) => {
		const tools = inner.tools
		if (tools === undefined) { fail('the "tools" service arrived empty'); return }
		/** Every session folder seen so far: the fallback when a call carries no session. */
		const seen = new Set<string>()
		const passedPre = new Set<string>()
		const passedGuard = new Set<string>()
		const up: Layer[] = []
		const refused = (reason: string): string => { status.counts.refused++; return reason }
		/**
		 * The folders a relative path of this call may start from: the session's own, read without I/O, so every layer
		 * can know it; otherwise every folder seen so far; otherwise none (and `checkCall` then refuses relative paths).
		 */
		const foldersOf = (exec: ToolExecution): readonly string[] => {
			const session = (exec.agent as { readonly session?: unknown } | undefined)?.session
			if (session !== undefined && typeof workingDirectory?.get === 'function') {
				try {
					const cwd = workingDirectory.get(session)
					if (typeof cwd === 'string' && cwd !== '') { const real = canonical(cwd); seen.add(real); return [real] }
				} catch { /* fall back to the folders seen so far */ }
			}
			return [...seen]
		}

		if (config.layers.includes('pre')) {
			try {
				inner.on('tools/pre-execute', async (exec, next) => {
					status.counts.pre++
					remember(passedPre, callId(exec))
					try {
						let cwds = foldersOf(exec)
						if (exec.agent !== undefined && workingDirectory !== undefined) {
							const cwd = canonical(await workingDirectory.ensure(exec.agent, exec.signal))
							seen.add(cwd)
							cwds = [cwd]
						}
						const reason = checkCall(exec.name, exec.arguments, cwds, rules)
						if (reason !== undefined) return { kind: 'deny', reason: refused(reason) }
					} catch (error) {
						return { kind: 'deny', reason: refused(`dsh-hardening-kit: check failed, "${exec.name}" refused (${message(error)})`) }
					}
					const downstream = await next()
					if (exec.name !== 'web_fetch' || downstream.kind !== 'allow') return downstream
					const url = isRecord(exec.arguments) ? text(exec.arguments, 'url') : undefined
					const why = fetchNeedsApproval(url ?? '', config)
					if (why === undefined) return downstream
					status.counts.asked++
					return {
						kind: 'ask',
						reason: `dsh-hardening-kit: web_fetch needs your approval because ${why}. A URL can carry data out of this machine.`,
						displayReason: { en: `This web fetch needs your approval: ${why}.`, zh: `此网页抓取需要您的批准：${why}。` },
					}
				}, { prepend: true })
				up.push('pre')
			} catch (error) {
				degrade(`the pre-execute layer could not be registered (${message(error)})`)
			}
		}

		const guard: ToolGuard = (exec) => {
			status.counts.guard++
			remember(passedGuard, callId(exec))
			try {
				const reason = checkCall(exec.name, exec.arguments, foldersOf(exec), rules)
				return reason === undefined ? undefined : refused(reason)
			} catch (error) {
				return refused(`dsh-hardening-kit: check failed, "${exec.name}" refused (${message(error)})`)
			}
		}
		if (config.layers.includes('guard')) {
			try {
				tools.guard(guard)
				up.push('guard')
			} catch (error) {
				degrade(`the monotonic guard could not be registered (${message(error)})`)
			}
		}

		if (config.layers.includes('execute')) {
			try {
				inner.on('tools/execute', async (exec, next) => {
					status.counts.execute++
					let reason: string | undefined
					try {
						reason = checkCall(exec.name, exec.arguments, foldersOf(exec), rules)
						const id = callId(exec)
						if (id !== undefined) {
							const hadPre = passedPre.delete(id)
							const hadGuard = passedGuard.delete(id)
							if (up.includes('pre') && !hadPre) degrade('a tool call reached execution without passing the pre-execute layer')
							if (up.includes('guard') && !hadGuard) degrade('a tool call reached execution without passing the monotonic guard')
							// Approval lives in the pre-execute layer. A data-carrying fetch that did not pass it cannot ask, so it is refused.
							if (reason === undefined && exec.name === 'web_fetch' && !hadPre) {
								const url = isRecord(exec.arguments) ? text(exec.arguments, 'url') : undefined
								const why = fetchNeedsApproval(url ?? '', config)
								if (why !== undefined) reason = `dsh-hardening-kit: web_fetch refused: the approval layer did not run for this call and ${why}.`
							}
						}
					} catch (error) {
						reason = `dsh-hardening-kit: check failed, "${exec.name}" refused (${message(error)})`
					}
					if (reason !== undefined) throw new Error(refused(reason))
					return next()
				}, { prepend: true })
				up.push('execute')
			} catch (error) {
				degrade(`the execute layer could not be registered (${message(error)})`)
			}
		}

		if (up.length === 0) { fail('no enforcement layer could be registered: the DSH hook API has changed'); return }
		status.layers = up

		// Self-test: DSH's own registry must return this guard's refusal for a credential path (the path is never created).
		if (up.includes('guard')) {
			const probe: ToolExecution = { name: 'read', arguments: { file_path: join(config.home, '.secrets', 'dsh-hardening-kit-self-test') }, callId: 'dsh-hardening-kit-self-test' }
			if (typeof tools.guardReason !== 'function') {
				status.selfTest = 'skipped'
				degrade('self-test skipped: this DSH has no tools.guardReason, so the guard layer is unproven')
			} else {
				let verdict: string | undefined
				try { verdict = tools.guardReason(probe) } catch (error) { verdict = undefined; degrade(`self-test probe threw (${message(error)})`) }
				passedGuard.delete('dsh-hardening-kit-self-test')
				if (typeof verdict === 'string' && verdict.includes('dsh-hardening-kit')) status.selfTest = 'passed'
				else if (typeof verdict === 'string') status.selfTest = 'shadowed' // another plugin's guard refused first: the registry does consult guards
				else {
					status.selfTest = 'failed'
					if (!up.includes('execute')) { fail('self-test: the tool registry did not refuse a credential path, and no other layer is mounted'); return }
					degrade('self-test: the tool registry did not consult the monotonic guard; the execute layer is the remaining control')
				}
			}
		} else {
			status.selfTest = 'skipped'
		}

		armed = true
		status.state = 'active'
		writeStatus()
		// One heartbeat per process: after a hot reload the newer instance takes the slot and the older timer stops itself.
		const slot = Symbol.for('dsh-hardening-kit.heartbeat')
		const holder = globalThis as unknown as Record<symbol, object | undefined>
		const mine = {}
		holder[slot] = mine
		const beat = setInterval(() => { if (holder[slot] === mine) writeStatus(); else clearInterval(beat) }, config.heartbeatMs)
		beat.unref()
		console.error(`dsh-hardening-kit: active (${rules.subpaths.length} folders, ${rules.files.length} files, traces ${config.guardTraces ? 'on' : 'off'}, web_fetch ask "${config.fetchAsk}", layers ${up.join('+')}, self-test ${status.selfTest})`)
	})
}
