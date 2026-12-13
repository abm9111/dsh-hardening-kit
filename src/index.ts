/**
 * dsh-hardening-kit: a fail-closed policy for DeepSeek Harness (DSH) tool calls.
 *
 *   1. Credential stores, agent transcripts and values files are refused to the FILE tools (read, read_image, write,
 *      edit, grep, glob, working_directory) in every permission mode. DSH's file tools run inside the Host and are
 *      not confined for reads; DSH's process sandbox covers commands only.
 *   2. A command that spells a refused path in its home form is refused (a text tripwire, not a sandbox).
 *   3. `web_fetch` asks the user before a URL that can carry data leaves (DSH ships it without approval).
 *   4. A fetch guard strips DSH's anonymous identity headers and `dsh_*` fields from outgoing requests and blocks its
 *      telemetry host (`fetch-guard.ts`, ported from ScarletKc/dsh-no-telemetry; config `fetchGuard`).
 *   5. Secrets in tool results are replaced by a marker before the model sees them, using gitleaks' rules in a worker
 *      with a deadline (`redact.ts`, `redactor.ts`; config `redact`). A result whose scan does not finish is withheld.
 *      A write, edit or command that carries a marker is refused, so a redacted read cannot overwrite the real value.
 *   6. DSH's profile patch files and the kit's own folder are refused to writes and to commands that name them, so a
 *      session cannot switch the guard off or rewrite it for the next start (config `protectSelf`). Under
 *      `dsh-guarded --sandbox` the OS sandbox enforces the same, for every process.
 *   7. Optional (config `downloadRoute`, off by default): a command that downloads a file or a repository straight to disk
 *      is refused in every permission mode, with a message that names the scanned route to use instead (`download.ts`).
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
import { isAbsolute, join, resolve } from 'node:path'
import { downloadRefusal, parseDownloadRoute, refuseDownload, type DownloadRoute } from './download.ts'
import { DEFAULT_BLOCKED_HOSTS, installFetchGuard, type FetchHolder } from './fetch-guard.ts'
import { installNetfence, netfenceProtectPaths, parseNetfence, resolveNetfence, type NetfenceConfig, type ResolvedNetfence, type SubprocessServiceLike } from './netfence.ts'
import { fileURLToPath } from 'node:url'
import { refuseGuiAutomation } from './gui-automation.ts'
import { buildRules, canonical, expandHome, fold, globPrefix, readCommands, refuseCommand, refuseCommandPaths, refuseFile, refuseSearchRoot, resolveCandidates, type GuardRules, type SimpleCommand } from './paths.ts'
import { refuseProcEnvironFile, refuseProcEnvironSearchRoot, refuseProcessEnvDump } from './process-env.ts'
import { MARKER_PREFIX, type GitleaksRule } from './redact.ts'
import { compileProtectWrite, matchesAny } from './protect-write.ts'
import { Redactor } from './redactor.ts'
import { isProtected, namedInCommand, protectedPaths } from './sandbox.ts'
import { DEFAULT_LIMITS, fetchNeedsApproval, refusePrivateFetch, type FetchAsk, type UrlLimits } from './url.ts'

export { installNetfence, parseNetfence, resolveNetfence, type NetfenceConfig, type ResolvedNetfence, type SubprocessServiceLike, type SubprocessSpawnSpec } from './netfence.ts'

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
/** The parts of DSH's tool result and post-execute decision this plugin reads (`@deepseek-ai/dsh-tools`). */
export interface ContentBlockLike { readonly type: string; readonly text?: string }
export interface ToolResultLike { readonly content: readonly ContentBlockLike[]; readonly isError?: boolean }
export type PostDecision =
	| { readonly kind: 'accept'; readonly content?: readonly ContentBlockLike[]; readonly value?: unknown; readonly additionalContexts?: readonly unknown[] }
	| { readonly kind: 'block'; readonly feedback: readonly ContentBlockLike[]; readonly additionalContexts?: readonly unknown[] }
export type PostExecute = (exec: ToolExecution, result: ToolResultLike, next: () => Promise<PostDecision>) => Promise<PostDecision>
/** The part of the DSH plugin context this plugin uses. */
export interface GuardContext {
	readonly tools?: { guard(guard: ToolGuard): unknown; guardReason?(exec: ToolExecution): string | undefined; checkGuards?(exec: ToolExecution): { readonly reason: string } | undefined }
	readonly workingDirectory?: { ensure(agent: object, signal?: AbortSignal): Promise<string>; get?(session: unknown): string | undefined }
	readonly subprocess?: SubprocessServiceLike
	inject(services: readonly string[], callback: (ctx: GuardContext) => void): unknown
	/** Cordis: run `setup` now and its returned cleanup when the plugin is disposed (absent in some test fakes). */
	effect?(setup: () => () => void, label?: string): unknown
	on(event: 'tools/pre-execute', listener: PreExecute, options: { readonly prepend: boolean }): unknown
	on(event: 'tools/execute', listener: ExecuteWrapper, options: { readonly prepend: boolean }): unknown
	on(event: 'tools/post-execute', listener: PostExecute, options: { readonly prepend: boolean }): unknown
}

export type Layer = 'pre' | 'guard' | 'execute'
export interface GuardConfig extends UrlLimits {
	readonly guardTraces: boolean
	/** Refuse `web_fetch` calls targeting loopback, private, link-local, or internal addresses (default true). */
	readonly blockPrivateFetch: boolean
	/** Refuse commands that drive OS GUI/Accessibility input (`osascript` UI/dialog/opaque scripts, `cliclick`, etc.; default true). */
	readonly blockGuiAutomation: boolean
	/** Refuse commands and file-tool reads targeting process environments or memory (`ps -E`, `/proc/<pid>/environ`, `gdb -p`, `lldb -p`, `gcore`; default true). */
	readonly blockProcessEnv: boolean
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
	/** Strip DSH's identity headers and `dsh_*` fields from outgoing requests, and block `blockedHosts` (default on). */
	readonly fetchGuard: boolean
	readonly blockedHosts: readonly string[]
	/** Replace secrets in tool results with a marker (default on). */
	readonly redact: boolean
	/** How long one result's secret scan may take before the result is withheld. */
	readonly redactTimeoutMs: number
	/** Refuse writes to DSH's profile patches and the kit's own folder (default on; switch off only to develop the kit in DSH). */
	readonly protectSelf: boolean
	/** Path patterns DSH's file tools may never write (see protect-write.ts). */
	readonly protectWrite: readonly string[]
	/** Refuse every tool call that asks for wider sandbox permissions (`sandbox_permissions`), and `plugin_manager`, which asks for the widest on its own. */
	readonly noEscalation: boolean
	/** Refuse commands that download a file or a repository straight to disk, and name the scanned route instead (see download.ts). Absent: off. */
	readonly downloadRoute: DownloadRoute | undefined
	/** Wrap `ctx.subprocess` spawns with a kernel confinement runner (e.g. `dsh-netfence-runner`) in Full access. Absent: off. */
	readonly netfence: NetfenceConfig | undefined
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
	fetchGuard: 'on' | 'off' | 'unavailable'
	netfence: 'on' | 'off' | 'unavailable'
	redaction: 'on' | 'off' | 'unavailable'
	redactRules: number
	/** How many `protectWrite` patterns are in force. */
	readonly protectWrite: number
	/** Whether tool calls that ask for `sandbox_permissions` are refused. */
	readonly noEscalation: boolean
	/** Whether commands that download or clone straight to disk are refused (config `downloadRoute`). */
	readonly downloadRoute: boolean
	/** Whether `web_fetch` calls targeting loopback, private, link-local, or internal addresses are refused. */
	readonly blockPrivateFetch: boolean
	/** Whether commands that drive OS GUI/Accessibility input are refused. */
	readonly blockGuiAutomation: boolean
	/** Whether commands and file-tool reads targeting process environments or memory are refused. */
	readonly blockProcessEnv: boolean
	/** `srt` when `dsh-guarded --sandbox` started DSH under sandbox-runtime; `srt-open-loopback` with local binding on. */
	sandbox: SandboxMode
	failure?: string
	readonly counts: { pre: number; guard: number; execute: number; refused: number; asked: number; redacted: number; withheld: number; fenced: number }
}
/** Test seams. DSH calls `apply(ctx, config)` only. */
export interface GuardHooks {
	/** Replaces the default hard-failure action (log, then exit when `onFailure` is `exit`). */
	readonly fail?: (reason: string) => void
	/** The object whose `fetch` the fetch guard wraps (default `globalThis`). */
	readonly fetchHolder?: FetchHolder
	/** Replaces gitleaks' rules in the redaction worker. */
	readonly redactRules?: readonly GitleaksRule[]
}

const FETCH_MODES: readonly FetchAsk[] = ['off', 'data', 'query', 'always']
const LAYERS: readonly Layer[] = ['pre', 'guard', 'execute']
const KEYS = new Set(['guardTraces', 'extraRoots', 'allow', 'home', 'fetchAsk', 'blockPrivateFetch', 'blockGuiAutomation', 'blockProcessEnv', 'maxUrlChars', 'maxQueryChars', 'maxOpaqueRun', 'onFailure', 'layers', 'armTimeoutMs', 'heartbeatMs', 'statusDir', 'fetchGuard', 'blockedHosts', 'redact', 'redactTimeoutMs', 'protectSelf', 'protectWrite', 'noEscalation', 'downloadRoute', 'netfence'])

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
	// YAML `key:` with nothing after it is null; `??` below would read it as "not set" and quietly use the default.
	for (const field of Object.keys(record)) if (record[field] === null) throw new Error(`dsh-hardening-kit: config key "${field}" has no value`)
	const fetchAsk = record['fetchAsk'] ?? DEFAULT_LIMITS.fetchAsk
	if (typeof fetchAsk !== 'string' || !(FETCH_MODES as readonly string[]).includes(fetchAsk)) throw new Error(`dsh-hardening-kit: fetchAsk must be one of ${FETCH_MODES.join(', ')}`)
	const blockPrivateFetch = record['blockPrivateFetch'] ?? true
	if (typeof blockPrivateFetch !== 'boolean') throw new Error('dsh-hardening-kit: blockPrivateFetch must be true or false')
	const blockGuiAutomation = record['blockGuiAutomation'] ?? true
	if (typeof blockGuiAutomation !== 'boolean') throw new Error('dsh-hardening-kit: blockGuiAutomation must be true or false')
	const blockProcessEnv = record['blockProcessEnv'] ?? true
	if (typeof blockProcessEnv !== 'boolean') throw new Error('dsh-hardening-kit: blockProcessEnv must be true or false')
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
	const fetchGuard = record['fetchGuard'] ?? true
	if (typeof fetchGuard !== 'boolean') throw new Error('dsh-hardening-kit: fetchGuard must be true or false')
	const redact = record['redact'] ?? true
	if (typeof redact !== 'boolean') throw new Error('dsh-hardening-kit: redact must be true or false')
	const protectSelf = record['protectSelf'] ?? true
	if (typeof protectSelf !== 'boolean') throw new Error('dsh-hardening-kit: protectSelf must be true or false')
	const noEscalation = record['noEscalation'] ?? false
	if (typeof noEscalation !== 'boolean') throw new Error('dsh-hardening-kit: noEscalation must be true or false')
	return {
		fetchAsk: fetchAsk as FetchAsk,
		blockPrivateFetch,
		blockGuiAutomation,
		blockProcessEnv,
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
		fetchGuard,
		blockedHosts: record['blockedHosts'] === undefined ? DEFAULT_BLOCKED_HOSTS : stringList(record['blockedHosts'], 'blockedHosts'),
		redact,
		redactTimeoutMs: positiveInt(record['redactTimeoutMs'], 'redactTimeoutMs', 5_000),
		protectSelf,
		protectWrite: record['protectWrite'] === undefined ? [] : stringList(record['protectWrite'], 'protectWrite'),
		noEscalation,
		downloadRoute: parseDownloadRoute(record['downloadRoute']),
		netfence: parseNetfence(record['netfence']),
	}
}

function text(args: Record<string, unknown>, field: string): string | undefined {
	const value = args[field]
	return typeof value === 'string' && value !== '' ? value : undefined
}

/**
 * A command word that resolves into a protected folder (the kit, a profile patch, the status folder) by any spelling
 * the command reader understands: relative (`../kit/lib/index.js`), through a variable or a link. Recursive reads of a
 * folder above them do not count: protection is about changing these files (Grok review, v0.1.0).
 */
function protectedWord(command: string, cwds: readonly string[], rules: GuardRules, protect: readonly string[]): string | undefined {
	const roots = protect.filter((entry) => !entry.includes('*')).map((entry) => fold(entry))
	if (roots.length === 0) return undefined
	const scoped: GuardRules = { ...rules, subpaths: roots, files: [], allow: [], allowNames: [], denyNames: [], volumeIds: false }
	return refuseCommandPaths(command, cwds.length > 0 ? cwds : [rules.home], scoped, false) === undefined ? undefined : 'a path the guard protects'
}

const FILE_TOOLS = new Set(['read', 'read_image', 'write', 'edit', 'str_replace_editor'])
/** File tools that can change a file (DSH's optional str_replace_editor views, creates and edits through one name; its `view` is a read). */
const WRITE_TOOLS = new Set(['write', 'edit', 'str_replace_editor'])
const COMMAND_FIELDS: Readonly<Record<string, readonly string[]>> = { bash: ['command'], pwsh: ['command'], terminal_open: ['command'], terminal_send: ['text', 'input', 'command'] }

function refusal(tool: string, what: string, why: string): string {
	return `dsh-hardening-kit: "${tool}" refused: ${what} is ${why}. The model and its tools do not read credential stores, agent transcripts or values files; if the task needs a key, ask the user to supply it to the command's environment.`
}

/** Settings beyond the protect list that decide a call: compiled protectWrite patterns, noEscalation, downloadRoute, blockPrivateFetch, blockGuiAutomation, and blockProcessEnv. */
export interface CallPolicy { readonly protectWrite?: readonly RegExp[]; readonly noEscalation?: boolean; readonly downloadRoute?: DownloadRoute | undefined; readonly blockPrivateFetch?: boolean; readonly blockGuiAutomation?: boolean; readonly blockProcessEnv?: boolean }

/**
 * Why a tool call is refused, or `undefined` when this guard has no objection.
 * @param cwds - working folders a relative path may resolve against (the session's own when known).
 * @param protect - folders no write may touch: DSH's profiles and the kit's own folder.
 * @param policy - the owner's compiled `protectWrite` patterns (and `noEscalation`); none by default.
 */
export function checkCall(tool: string, rawArgs: unknown, cwds: readonly string[], rules: GuardRules, protect: readonly string[] = [], policy: CallPolicy = {}): string | undefined {
	// A tool's arguments arrive as an object; a JSON string (the wire shape) is read as one. Anything else carries no
	// readable path, so a tool that takes paths, commands or URLs is refused rather than passed (Grok review, v0.1.0).
	let parsed: unknown = rawArgs
	if (typeof rawArgs === 'string') { try { parsed = JSON.parse(rawArgs) } catch { parsed = undefined } }
	if (!isRecord(parsed) && (FILE_TOOLS.has(tool) || COMMAND_FIELDS[tool] !== undefined || tool === 'web_fetch' || tool === 'grep' || tool === 'glob')) {
		return refusal(tool, 'its arguments', 'not an object this guard can read')
	}
	const args = isRecord(parsed) ? parsed : {}
	// DSH's plugin_manager asks for the widest sandbox by itself, with no sandbox_permissions field to read, and it can
	// switch plugins (this guard among them) on or off for later sessions.
	if (policy.noEscalation === true && tool === 'plugin_manager') {
		return `dsh-hardening-kit: "${tool}" refused: it asks for the widest sandbox on its own, and can switch plugins, this guard among them, off. This profile never widens the sandbox for one call; ask the user to change plugins.`
	}
	if (policy.noEscalation === true && args['sandbox_permissions'] !== undefined) {
		return `dsh-hardening-kit: "${tool}" refused: it asks for sandbox_permissions (a wider sandbox for this call). This profile never widens the sandbox for one call; do the work inside the workspace, or ask the user to run it.`
	}
	// str_replace_editor's `view` reads a file (and lists a folder); every other command, or none, can change one.
	const writes = WRITE_TOOLS.has(tool) && !(tool === 'str_replace_editor' && args['command'] === 'view')
	if (protect.length > 0 && writes) {
		for (const field of ['file_path', 'path']) {
			const path = text(args, field)
			if (path === undefined) continue
			// Candidates are folded canonical keys (the volume folds case, accent spellings and compatibility letters); isProtected folds its entries too.
			const hit = resolveCandidates(path, cwds, rules).find((candidate) => isProtected(candidate, protect))
			if (hit !== undefined) return `dsh-hardening-kit: "${tool}" refused: ${path} is a file this guard protects (a DSH profile patch, or the guard itself). A session must not change the guard or the profile it runs under; ask the user to make that change.`
		}
	}
	const patterns = policy.protectWrite ?? []
	if (patterns.length > 0 && writes) {
		for (const field of ['file_path', 'path']) {
			const path = text(args, field)
			if (path === undefined) continue
			const hit = resolveCandidates(path, cwds, rules).find((candidate) => matchesAny(candidate, patterns))
			if (hit !== undefined) return `dsh-hardening-kit: "${tool}" refused: ${path} matches the owner's protectWrite list (files that decide what later sessions load or run). Write your work elsewhere, or ask the user to change this file.`
		}
	}
	if (protect.length > 0 && COMMAND_FIELDS[tool] !== undefined) {
		for (const field of COMMAND_FIELDS[tool] ?? []) {
			const command = text(args, field)
			const entry = command === undefined ? undefined : namedInCommand(command, protect, rules.home) ?? protectedWord(command, cwds, rules, protect)
			if (entry !== undefined) return `dsh-hardening-kit: "${tool}" refused: the command names ${entry}, which this guard protects (a DSH profile patch, or the guard itself). Ask the user to make that change.`
		}
	}
	// A redacted read must not become a write: it would replace the real value with the marker.
	if ((writes || COMMAND_FIELDS[tool] !== undefined) && JSON.stringify(args).includes(MARKER_PREFIX.trim())) {
		return `dsh-hardening-kit: "${tool}" refused: it carries a redaction marker, which stands in for a secret this guard hid from the model. Writing it would replace the real value. Leave that part of the file unchanged, or ask the user to edit it.`
	}
	// A relative path means nothing without the folder it starts from: with none known, it is refused, not waved through.
	// Either spelling counts (as written, or trimmed), and a home form counts as the plain name DSH opens (`~/x` is `<folder>/~/x`
	// to DSH): a spelling that is relative cannot be placed without the folder.
	const adrift = (path: string): string | undefined => (cwds.length === 0 && [path, path.trim()].some((spelling) => !isAbsolute(spelling)) ? 'a relative path while the session folder is unknown' : undefined)
	if (FILE_TOOLS.has(tool)) {
		for (const field of ['file_path', 'path']) {
			const path = text(args, field)
			const why = path === undefined ? undefined : (adrift(path) ?? refuseFile(path, cwds, rules) ?? (policy.blockProcessEnv !== false ? refuseProcEnvironFile(path, cwds, rules) : undefined))
			if (path !== undefined && why !== undefined) return refusal(tool, path, why)
		}
		return undefined
	}
	if (tool === 'grep' || tool === 'glob') {
		// With no `path` the search starts in the working folder.
		const roots = [text(args, 'path') ?? '.']
		const pattern = tool === 'glob' ? text(args, 'pattern') ?? '' : ''
		const prefix = tool === 'glob' ? globPrefix(pattern) : undefined
		if (prefix !== undefined) roots.push(prefix)
		// A relative pattern's literal folders (`innocent/**`, `./innocent/*`) are searched too: resolve them under the root.
		// Joined as written, not with `join`: a `..` after a link must reach the resolver as the kernel would see it.
		// The spelling as written counts too: ` /x/*` (a leading space) names a folder called ` ` under the working folder.
		const literal = /^[^*?[{]*\//.exec(pattern)?.[0]
		if ((prefix === undefined || pattern !== pattern.trim()) && literal !== undefined && !isAbsolute(literal)) roots.push(`${roots[0] ?? '.'}/${literal}`)
		for (const root of roots) {
			const why = adrift(root) ?? refuseSearchRoot(root, cwds, rules) ?? (policy.blockProcessEnv !== false ? refuseProcEnvironSearchRoot(root, cwds, rules) : undefined)
			if (why !== undefined) return refusal(tool, root, why)
		}
		return undefined
	}
	if (tool === 'working_directory') {
		const path = text(args, 'path') ?? text(args, 'directory')
		const why = path === undefined ? undefined : (adrift(path) ?? refuseFile(path, cwds, rules) ?? (policy.blockProcessEnv !== false ? refuseProcEnvironSearchRoot(path, cwds, rules) : undefined))
		return path !== undefined && why !== undefined ? refusal(tool, path, why) : undefined
	}
	if (tool === 'web_fetch' && policy.blockPrivateFetch !== false) {
		const url = text(args, 'url')
		if (url !== undefined) {
			const why = refusePrivateFetch(url)
			if (why !== undefined) return `dsh-hardening-kit: "web_fetch" refused: ${url} targets a private or local address (${why}). Only public HTTP(S) URLs are allowed.`
		}
	}
	const fields = COMMAND_FIELDS[tool]
	if (fields !== undefined) {
		// A command runs in its `workdir` when it names one: its relative words resolve there as well as in the session's folders.
		// With no known folder (DSH has not reported one yet) a command is read as if it ran in home: the widest place it
		// could run, so `cat .ssh/x` and `grep -r KEY .` are refused rather than resolved against nothing.
		const known = cwds.length > 0 ? cwds : [rules.home]
		const workdir = text(args, 'workdir') ?? text(args, 'cwd')
		// The folder as written and trimmed (DSH opens the first, another tool may open the second), with a home form both
		// expanded (a shell) and as the plain name under the working folder (DSH).
		const ats = workdir === undefined ? [] : [...new Set([workdir, workdir.trim()].flatMap((entry) => [expandHome(entry, rules.home), entry]))].filter((entry) => entry.trim() !== '')
		const commandCwds = ats.length === 0 ? known : [...ats.flatMap((at) => (isAbsolute(at) ? [resolve(at)] : known.map((cwd) => resolve(cwd, at)))), ...known]
		for (const field of fields) {
			const command = text(args, field)
			const hit = command === undefined ? undefined : refuseCommand(command, rules)
			if (hit !== undefined) return refusal(tool, hit, 'a credential store or agent transcript')
			const why = command === undefined ? undefined : refuseCommandPaths(command, commandCwds, rules)
			if (command !== undefined && why !== undefined) return refusal(tool, command.length > 120 ? `${command.slice(0, 117)}...` : command, `a command with a path that leads to ${why}`)
			if (command !== undefined) {
				const route = policy.downloadRoute
				const needCommands = policy.blockProcessEnv !== false || policy.blockGuiAutomation !== false || route !== undefined
				let preparsed: readonly SimpleCommand[] | null | undefined
				if (needCommands) {
					try {
						preparsed = readCommands(command, rules, commandCwds) ?? null
					} catch {
						preparsed = null
					}
				}
				if (policy.blockProcessEnv !== false) {
					const envDump = refuseProcessEnvDump(command, rules, commandCwds, preparsed)
					if (envDump !== undefined) return refusal(tool, command.length > 120 ? `${command.slice(0, 117)}...` : command, envDump)
				}
				if (policy.blockGuiAutomation !== false) {
					const guiAuto = refuseGuiAutomation(command, rules, commandCwds, preparsed)
					if (guiAuto !== undefined) return `dsh-hardening-kit: "${tool}" refused: ${command.length > 120 ? `${command.slice(0, 117)}...` : command} is ${guiAuto}. Ask the user to interact with OS dialogs directly.`
				}
				// Opt-in: a download or a clone straight to disk goes through the scanned route (see download.ts).
				const download = route === undefined ? undefined : refuseDownload(command, route, rules, commandCwds, undefined, known, preparsed)
				if (download !== undefined && route !== undefined) return downloadRefusal(tool, download, route)
			}
		}
		const why = workdir === undefined ? undefined : (refuseFile(workdir, known, rules) ?? (policy.blockProcessEnv !== false ? refuseProcEnvironSearchRoot(workdir, known, rules) : undefined))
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

export type SandboxMode = 'srt' | 'srt-open-loopback' | 'none'

/**
 * The sandbox named by `DSH_HARDENING_SANDBOX`, which `dsh-guarded` sets (and clears without --sandbox); any other value
 * is `none`. DSH started some other way with the variable set would be believed: start it through the launcher.
 */
export function sandboxMode(value: string | undefined): SandboxMode {
	return value === 'srt' || value === 'srt-open-loopback' ? value : 'none'
}

/** Mount the guard. Throws on bad config, so DSH reports the row as not activated instead of running it weakened. */
export function apply(ctx: GuardContext, raw?: unknown, hooks: GuardHooks = {}): void {
	const config = parseConfig(raw)
	// Compiled before anything is mounted, like parseConfig: a bad pattern or missing runner throws, so DSH reports the row as not activated.
	const policy: CallPolicy = { protectWrite: compileProtectWrite(config.protectWrite, config.home), noEscalation: config.noEscalation, downloadRoute: config.downloadRoute, blockPrivateFetch: config.blockPrivateFetch, blockGuiAutomation: config.blockGuiAutomation, blockProcessEnv: config.blockProcessEnv }
	const resolvedNetfence: ResolvedNetfence | undefined = config.netfence === undefined ? undefined : resolveNetfence(config.netfence)
	const rules = buildRules({ home: config.home, guardTraces: config.guardTraces, extraRoots: config.extraRoots, allow: config.allow })
	// The status folder too: harden-check trusts status.json, so a session must not be able to forge it (Grok review, v0.1.0).
	const protect = config.protectSelf
		? [
				...protectedPaths(process.env['DSH_HOME'] ?? join(config.home, '.dsh'), fileURLToPath(new URL('..', import.meta.url))),
				canonical(config.statusDir),
				...(config.netfence !== undefined && resolvedNetfence !== undefined ? netfenceProtectPaths(config.netfence, resolvedNetfence) : []),
			]
		: []
	const status: GuardStatus = {
		name, version: VERSION, pid: process.pid, startedAt: new Date().toISOString(), updatedAt: new Date().toISOString(), state: 'starting',
		layers: [], selfTest: 'pending', degraded: [], fetchGuard: 'off', netfence: 'off', redaction: 'off', redactRules: 0,
		protectWrite: config.protectWrite.length, noEscalation: config.noEscalation, downloadRoute: config.downloadRoute !== undefined, blockPrivateFetch: config.blockPrivateFetch, blockGuiAutomation: config.blockGuiAutomation, blockProcessEnv: config.blockProcessEnv,
		sandbox: sandboxMode(process.env['DSH_HARDENING_SANDBOX']),
		counts: { pre: 0, guard: 0, execute: 0, refused: 0, asked: 0, redacted: 0, withheld: 0, fenced: 0 },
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

	if (config.fetchGuard) {
		const holder = (hooks.fetchHolder ?? globalThis) as FetchHolder
		const install = (): (() => void) => {
			const restore = installFetchGuard(holder, config.blockedHosts, (line) => console.error(line))
			if (restore === undefined) { status.fetchGuard = 'unavailable'; degrade('the fetch guard found no fetch to wrap: identity headers are not stripped'); return () => {} }
			status.fetchGuard = 'on'
			return restore
		}
		if (typeof ctx.effect === 'function') ctx.effect(install, 'dsh-hardening-kit fetch guard')
		else install()
	}

	let armed = false
	let netfenceArmed = resolvedNetfence === undefined
	let netfenceFailed = false
	let workingDirectory: GuardContext['workingDirectory']
	let startedBanner = false
	const gateCommand = (toolName: string): string | undefined => (
		!netfenceArmed && (Object.hasOwn(COMMAND_FIELDS, toolName) || toolName === 'run_code')
			? 'dsh-hardening-kit: command refused because the netfence subprocess wrapper is not armed'
			: undefined
	)
	const maybeActivate = (): void => {
		if (!armed || !netfenceArmed || startedBanner) return
		startedBanner = true
		status.state = 'active'
		writeStatus()
		// One heartbeat per process: after a hot reload the newer instance takes the slot and the older timer stops itself.
		const slot = Symbol.for('dsh-hardening-kit.heartbeat')
		const holder = globalThis as unknown as Record<symbol, object | undefined>
		const mine = {}
		holder[slot] = mine
		const beat = setInterval(() => { if (holder[slot] === mine) writeStatus(); else clearInterval(beat) }, config.heartbeatMs)
		beat.unref()
		console.error(`dsh-hardening-kit: active (${rules.subpaths.length} folders, ${rules.files.length} files, traces ${config.guardTraces ? 'on' : 'off'}, web_fetch ask "${config.fetchAsk}", layers ${status.layers.join('+')}, self-test ${status.selfTest}, fetch guard ${status.fetchGuard}, netfence ${status.netfence}, redaction ${status.redaction}, sandbox ${status.sandbox}, self-protection ${protect.length > 0 ? 'on' : 'off'}, download route ${config.downloadRoute === undefined ? 'off' : 'on'}, private fetch ${config.blockPrivateFetch ? 'blocked' : 'allowed'}, gui automation ${config.blockGuiAutomation ? 'blocked' : 'allowed'}, process env ${config.blockProcessEnv ? 'blocked' : 'allowed'})`)
	}
	const deadline = setTimeout(() => {
		if (!armed) {
			if (!netfenceArmed && !netfenceFailed) status.netfence = 'unavailable'
			fail(`the "tools" service did not arrive within ${config.armTimeoutMs} ms, so no tool call is being checked`)
		} else if (!netfenceArmed && !netfenceFailed) {
			status.netfence = 'unavailable'
			fail(`the "subprocess" service did not arrive within ${config.armTimeoutMs} ms, so Full access commands are not network-fenced`)
		} else if (workingDirectory === undefined) degrade('the workingDirectory service is missing: relative paths are checked only against folders seen so far')
	}, config.armTimeoutMs)
	deadline.unref()

	if (resolvedNetfence !== undefined) {
		ctx.inject(['subprocess'], (inner) => {
			const subprocess = inner.subprocess
			if (subprocess === undefined || typeof subprocess.spawn !== 'function') {
				status.netfence = 'unavailable'
				netfenceFailed = true
				fail('the "subprocess" service arrived without spawn(), so Full access commands are not network-fenced')
				return
			}
			try {
				if (typeof ctx.effect === 'function') {
					ctx.effect(() => installNetfence(subprocess, resolvedNetfence, () => { status.counts.fenced++ }), 'dsh-hardening-kit netfence')
				} else {
					installNetfence(subprocess, resolvedNetfence, () => { status.counts.fenced++ })
				}
				status.netfence = 'on'
				netfenceArmed = true
				maybeActivate()
			} catch (error) {
				status.netfence = 'unavailable'
				netfenceFailed = true
				fail(`netfence: could not wrap ctx.subprocess (${message(error)})`)
			}
		})
	}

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
						const reason = gateCommand(exec.name) ?? checkCall(exec.name, exec.arguments, cwds, rules, protect, policy)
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
				const reason = gateCommand(exec.name) ?? checkCall(exec.name, exec.arguments, foldersOf(exec), rules, protect, policy)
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
						reason = gateCommand(exec.name) ?? checkCall(exec.name, exec.arguments, foldersOf(exec), rules, protect, policy)
						const id = callId(exec)
						// Approval is matched by call id. A data-carrying fetch without one cannot be shown to have been approved.
						if (id === undefined && reason === undefined && exec.name === 'web_fetch') {
							const url = isRecord(exec.arguments) ? text(exec.arguments, 'url') : undefined
							const why = fetchNeedsApproval(url ?? '', config)
							if (why !== undefined) reason = `dsh-hardening-kit: web_fetch refused: the call has no id, so its approval cannot be checked, and ${why}.`
						}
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
			// DSH 0.2.2 made the registry's guard check public as checkGuards (a denial object); before that it was the
			// private guardReason (a string).
			const ask = typeof tools.checkGuards === 'function'
				? (exec: ToolExecution): string | undefined => tools.checkGuards?.(exec)?.reason
				: typeof tools.guardReason === 'function' ? (exec: ToolExecution): string | undefined => tools.guardReason?.(exec) : undefined
			if (ask === undefined) {
				status.selfTest = 'skipped'
				degrade('self-test skipped: this DSH has neither tools.checkGuards nor tools.guardReason, so the guard layer is unproven')
			} else {
				let verdict: string | undefined
				try { verdict = ask(probe) } catch (error) { verdict = undefined; degrade(`self-test probe threw (${message(error)})`) }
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

		if (config.redact) {
			const redactor = new Redactor(config.redactTimeoutMs, hooks.redactRules)
			redactor.start().then(
				(info) => { status.redactRules = info.rules; if (info.dropped.length > 0) degrade(`redaction: ${info.dropped.length} rule(s) did not compile (${info.dropped.join('; ')})`); writeStatus() },
				(error: unknown) => { status.redaction = 'unavailable'; degrade(`redaction: the worker did not start (${message(error)}); results are withheld`) },
			)
			const withhold = (why: string): PostDecision => {
				status.counts.withheld++
				writeStatus()
				return { kind: 'block', feedback: [{ type: 'text', text: `dsh-hardening-kit: this tool result was withheld because ${why}. It may contain a secret that could not be checked.` }] }
			}
			try {
				inner.on('tools/post-execute', async (exec, result, next) => {
					const decision = await next()
					// Another listener replaced the value: DSH renders it after this hook, so there is nothing to scan here.
					if (decision.kind === 'accept' && decision.content === undefined && Object.hasOwn(decision, 'value')) return decision
					const blocks = decision.kind === 'block' ? decision.feedback : (decision.content ?? result.content)
					const texts = blocks.map((block) => (block.type === 'text' && typeof block.text === 'string' ? block.text : ''))
					if (texts.every((text) => text === '')) return decision
					let outcome: Awaited<ReturnType<typeof redactor.redact>>
					try { outcome = await redactor.redact(texts) } catch (error) { return withhold(`the secret scan failed (${message(error)})`) }
					if (outcome.kind === 'withheld') return withhold(outcome.why)
					const hits = outcome.results.flatMap((entry) => entry.hits)
					if (hits.length === 0) return decision
					status.counts.redacted += hits.length
					writeStatus()
					console.error(`dsh-hardening-kit: redacted ${hits.length} secret(s) from a "${exec.name}" result (${[...new Set(hits)].join(', ')})`)
					const replaced = blocks.map((block, i) => (block.type === 'text' && typeof block.text === 'string' ? { ...block, text: outcome.results[i]?.text ?? block.text } : block))
					const extra = decision.additionalContexts === undefined ? {} : { additionalContexts: decision.additionalContexts }
					return decision.kind === 'block' ? { kind: 'block', feedback: replaced, ...extra } : { kind: 'accept', content: replaced, ...extra }
				}, { prepend: true })
				status.redaction = 'on'
			} catch (error) {
				// Redaction has one hook and no second layer: without it every secret in a tool result reaches the model,
				// so this is a hard failure, not a degradation (Grok review, v0.1.0).
				status.redaction = 'unavailable'
				fail(`redaction: the post-execute hook could not be registered (${message(error)}); secrets in tool results would reach the model`)
				return
			}
		}

		armed = true
		maybeActivate()
	})
}
