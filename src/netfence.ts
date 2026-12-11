/**
 * Kernel network fence wrapper for `ctx.subprocess` in DSH Full access.
 *
 * Wraps `ctx.subprocess.spawn` and `ctx.subprocess.spawnTerminal` so every command and runtime
 * (bash, pwsh, PTY terminal, PTC/run_code, etc.) passes through an external confinement runner
 * such as `dsh-netfence-runner` unless its `argv[0]` is already one of the configured confinement
 * runners (`skipRunners`, checked by canonical folded path — never by caller env vars).
 */
import { accessSync, constants, statSync } from 'node:fs'
import { dirname } from 'node:path'
import { canonical, fold } from './paths.ts'

export interface NetfenceConfig {
	readonly runner: string
	readonly args: readonly string[]
	readonly skipRunners: readonly string[]
}

export interface SubprocessSpawnSpec {
	readonly argv: readonly string[]
	readonly cwd?: string | undefined
	readonly env?: Readonly<Record<string, string | undefined>> | undefined
	readonly [key: string]: unknown
}

export interface SubprocessServiceLike {
	spawn(spec: SubprocessSpawnSpec, ...rest: unknown[]): unknown
	spawnTerminal?: ((spec: SubprocessSpawnSpec, ...rest: unknown[]) => Promise<unknown>) | undefined
}

export interface ResolvedNetfence {
	readonly runner: string
	readonly args: readonly string[]
	readonly skipSet: ReadonlySet<string>
}

const NETFENCE_KEYS = new Set(['runner', 'args', 'skipRunners'])
const DEFAULT_SKIP_RUNNERS: readonly string[] = ['/usr/bin/sandbox-exec']
const WRAPPED_SUBPROCESSES = new WeakMap<SubprocessServiceLike, WrappedState>()

interface WrappedState {
	readonly restore: () => void
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function absoluteStringList(value: unknown, field: string, fallback: readonly string[]): readonly string[] {
	if (value === undefined) return fallback
	if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string' || !entry.startsWith('/'))) {
		throw new Error(`dsh-hardening-kit: netfence.${field} must be a list of absolute paths`)
	}
	return value as readonly string[]
}

function argStringList(value: unknown): readonly string[] {
	if (value === undefined) return []
	if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string' || entry === '')) {
		throw new Error('dsh-hardening-kit: netfence.args must be a list of non-empty strings')
	}
	const list = value as readonly string[]
	if (list.includes('--')) {
		throw new Error('dsh-hardening-kit: netfence.args must not include "--" (the wrapper appends "--" itself)')
	}
	return list
}

/** Validate the optional `netfence` config block on DSH startup. */
export function parseNetfence(raw: unknown): NetfenceConfig | undefined {
	if (raw === undefined) return undefined
	if (!isPlainObject(raw)) throw new Error('dsh-hardening-kit: netfence must be a mapping')
	for (const key of Object.keys(raw)) {
		if (!NETFENCE_KEYS.has(key)) throw new Error(`dsh-hardening-kit: unknown netfence key "${key}"`)
		if (raw[key] === null) throw new Error(`dsh-hardening-kit: netfence.${key} has no value`)
	}
	const runner = raw['runner']
	if (typeof runner !== 'string' || !runner.startsWith('/')) {
		throw new Error('dsh-hardening-kit: netfence.runner must be an absolute path')
	}
	return {
		runner,
		args: argStringList(raw['args']),
		skipRunners: absoluteStringList(raw['skipRunners'], 'skipRunners', DEFAULT_SKIP_RUNNERS),
	}
}

/** Verify the configured runner binary is an executable file and precompute canonical skip paths. */
export function resolveNetfence(config: NetfenceConfig): ResolvedNetfence {
	const realRunner = canonical(config.runner)
	let st: ReturnType<typeof statSync>
	try {
		st = statSync(realRunner)
	} catch (error) {
		const msg = error instanceof Error ? error.message : String(error)
		throw new Error(`dsh-hardening-kit: netfence.runner "${config.runner}" is unreadable (${msg})`)
	}
	if (!st.isFile()) {
		throw new Error(`dsh-hardening-kit: netfence.runner "${config.runner}" is not a regular file`)
	}
	try {
		accessSync(realRunner, constants.X_OK)
	} catch (error) {
		const msg = error instanceof Error ? error.message : String(error)
		throw new Error(`dsh-hardening-kit: netfence.runner "${config.runner}" is not executable (${msg})`)
	}
	const skipSet = new Set<string>([fold(realRunner), fold(config.runner)])
	for (const entry of config.skipRunners) {
		skipSet.add(fold(entry))
		try {
			skipSet.add(fold(canonical(entry)))
		} catch {
			// Skip runner may not exist yet; keep the literal folded path.
		}
	}
	return { runner: realRunner, args: config.args, skipSet }
}

/** Paths to protect from agent writes/commands so the configured runner, its symlink, and skipRunners stay intact. */
export function netfenceProtectPaths(config: NetfenceConfig, resolved: ResolvedNetfence): readonly string[] {
	const out = new Set<string>([
		resolved.runner,
		canonical(dirname(resolved.runner)),
		config.runner,
		canonical(dirname(config.runner)),
	])
	for (const entry of config.skipRunners) {
		out.add(entry)
		try {
			out.add(canonical(entry))
		} catch {
			// Skip runner may not exist yet; keep the literal path.
		}
	}
	return [...out]
}

/** Whether `program` is already an absolute path to one of the known confinement runners. */
export function isAlreadyConfined(program: string, skipSet: ReadonlySet<string>): boolean {
	if (!program.startsWith('/')) return false
	if (skipSet.has(fold(program))) return true
	try {
		return skipSet.has(fold(canonical(program)))
	} catch {
		return false
	}
}

/** Prepend `[runner, ...args, '--']` to `spec.argv` unless already confined by a skipRunner. */
export function wrapSubprocessSpec<T extends SubprocessSpawnSpec>(
	spec: T,
	resolved: ResolvedNetfence,
): { readonly spec: T; readonly wrapped: boolean } {
	const first = spec.argv[0]
	if (typeof first === 'string' && isAlreadyConfined(first, resolved.skipSet)) {
		return { spec, wrapped: false }
	}
	return {
		spec: {
			...spec,
			argv: [resolved.runner, ...resolved.args, '--', ...spec.argv],
		},
		wrapped: true,
	}
}

/**
 * Wrap `subprocess.spawn` and optional `subprocess.spawnTerminal` in place so unconfined spawns
 * route through `resolved.runner`. Returns an idempotent restore callback for Cordis `effect`.
 */
export function installNetfence(
	subprocess: SubprocessServiceLike,
	resolved: ResolvedNetfence,
	onWrapped: () => void,
): () => void {
	if (typeof subprocess.spawn !== 'function') {
		throw new Error('dsh-hardening-kit: ctx.subprocess has no spawn() method')
	}
	const previous = WRAPPED_SUBPROCESSES.get(subprocess)
	if (previous !== undefined) previous.restore()

	const origSpawnDesc = Object.getOwnPropertyDescriptor(subprocess, 'spawn')
	const origTerminalDesc = Object.getOwnPropertyDescriptor(subprocess, 'spawnTerminal')
	const origSpawn = subprocess.spawn
	const hasTerminal = typeof subprocess.spawnTerminal === 'function'
	const origSpawnTerminal = hasTerminal ? subprocess.spawnTerminal : undefined

	const restoreMethod = (key: 'spawn' | 'spawnTerminal', desc: PropertyDescriptor | undefined): void => {
		if (desc !== undefined) {
			Object.defineProperty(subprocess, key, desc)
		} else {
			Reflect.deleteProperty(subprocess, key)
		}
	}

	const wrappedSpawn = (spec: SubprocessSpawnSpec, ...rest: unknown[]): unknown => {
		const next = wrapSubprocessSpec(spec, resolved)
		if (next.wrapped) onWrapped()
		return origSpawn.call(subprocess, next.spec, ...rest)
	}
	subprocess.spawn = wrappedSpawn

	let wrappedTerminal: ((spec: SubprocessSpawnSpec, ...rest: unknown[]) => Promise<unknown>) | undefined
	if (origSpawnTerminal !== undefined) {
		wrappedTerminal = (spec: SubprocessSpawnSpec, ...rest: unknown[]): Promise<unknown> => {
			const next = wrapSubprocessSpec(spec, resolved)
			if (next.wrapped) onWrapped()
			return origSpawnTerminal.call(subprocess, next.spec, ...rest)
		}
		try {
			subprocess.spawnTerminal = wrappedTerminal
		} catch (error) {
			if (subprocess.spawn === wrappedSpawn) restoreMethod('spawn', origSpawnDesc)
			throw error
		}
	}

	let restored = false
	const restore = (): void => {
		if (restored) return
		restored = true
		if (subprocess.spawn === wrappedSpawn) restoreMethod('spawn', origSpawnDesc)
		if (origSpawnTerminal !== undefined && wrappedTerminal !== undefined && subprocess.spawnTerminal === wrappedTerminal) {
			restoreMethod('spawnTerminal', origTerminalDesc)
		}
		if (WRAPPED_SUBPROCESSES.get(subprocess)?.restore === restore) WRAPPED_SUBPROCESSES.delete(subprocess)
	}
	WRAPPED_SUBPROCESSES.set(subprocess, { restore })
	return restore
}
