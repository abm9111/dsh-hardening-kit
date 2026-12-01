/**
 * OS sandbox settings for running DSH under Anthropic's sandbox-runtime (`srt`, Apache-2.0, installed separately:
 * https://github.com/anthropics/sandbox-runtime). srt wraps a process tree in macOS Seatbelt or Linux bubblewrap and
 * filters its network through an allowlist proxy, so the kit's deny lists then hold for commands too, not only for the
 * file tools, and the guard's own files cannot be rewritten by anything DSH starts.
 *
 * Reads: everything except the kit's credential stores and agent transcripts (DSH's own home stays readable, DSH needs
 * it). Writes: nothing except DSH's home, temp folders and the folders the user names; DSH's profile patch files (which
 * decide what plugins load) and the kit's own folder are denied even there. Network: the domains the user names,
 * through srt's proxy. Local binding (listening, and on macOS connecting to any loopback port) is off unless asked for:
 * with it on, every service on loopback is reachable, including a local forward proxy that carries traffic off the
 * machine, which the domain list does not cover (srt's README says the same). DSH always sends loopback traffic
 * around a proxy, so a model server on loopback, and the web profile's own listener, need it on.
 *
 * Under srt, DSH's own command sandbox cannot start (macOS refuses a nested sandbox-exec), so commands need a preset
 * with `sandbox: danger-full-access`: srt is then the fence. Keep `approval: ask` on that preset.
 */
import { readdirSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, isAbsolute, join, resolve } from 'node:path'
import { canonical, fold, isWithin, SECRET_FILES, SECRET_SUBPATHS, TRACE_FILES, TRACE_SUBPATHS } from './paths.ts'

export interface SandboxOptions {
	readonly home: string
	/** DSH's home (`DSH_HOME`, default `~/.dsh`): readable and writable, except its profile patch files. */
	readonly dshHome: string
	/** The kit's own folder: never writable. */
	readonly kitRoot: string
	/** The folder DSH starts in; relative `allowWrite` entries resolve against it. */
	readonly cwd: string
	readonly guardTraces: boolean
	readonly extraRoots: readonly string[]
	/** Carve-outs inside a refused folder (re-allowed for reads). */
	readonly allow: readonly string[]
	/** More folders DSH may write (project folders). */
	readonly allowWrite: readonly string[]
	/** Domains DSH may reach through srt's proxy, e.g. a model provider's API host. */
	readonly allowDomains: readonly string[]
	/**
	 * Let DSH and its commands bind local ports and connect to any loopback port directly (a web server needs it).
	 * This opens every loopback service, including forward proxies, so the network fence no longer holds.
	 */
	readonly allowLocalBinding?: boolean
}


export interface SrtSettings {
	readonly filesystem: { readonly denyRead: string[]; readonly allowRead: string[]; readonly allowWrite: string[]; readonly denyWrite: string[] }
	readonly network: { readonly allowedDomains: string[]; readonly deniedDomains: string[]; readonly allowLocalBinding: boolean }
}

const unique = (paths: readonly string[]): string[] => [...new Set(paths)]

export const PATCH_FILE = 'cordis.patch.yml'

/**
 * What the guard's integrity depends on, so no tool, command or child process may write it: the kit's own folder, the
 * home-level patch (`$DSH_HOME/cordis.patch.yml`, applied to every profile) and each profile's patch, which decide what
 * plugins load. The last entry is a pattern for profiles made later (the OS sandbox honours it on macOS; on Linux only
 * the literal paths hold). DSH rewrites each profile's `cordis.yml` at boot, so the profile folders stay writable.
 */
export function protectedPaths(dshHome: string, kitRoot: string): string[] {
	const home = canonical(dshHome)
	const profiles = join(home, 'profiles')
	let existing: string[] = []
	try {
		// statSync follows links: a profile folder that is a link counts, and its patch is listed where it really is too.
		existing = readdirSync(profiles)
			.filter((name) => { try { return statSync(join(profiles, name)).isDirectory() } catch { return false } })
			.flatMap((name) => [join(profiles, name, PATCH_FILE), canonical(join(profiles, name, PATCH_FILE))])
	} catch {
		existing = []
	}
	return unique([canonical(kitRoot), join(home, PATCH_FILE), ...existing, join(profiles, '*', PATCH_FILE)])
}

/** Whether a path (folded canonical, as the guard compares) is one of the protected entries or lies below one. */
export function isProtected(path: string, protect: readonly string[]): boolean {
	return protect.some((entry) => {
		const root = fold(entry)
		if (!root.includes('*')) return isWithin(path, root)
		const [before = '', after = ''] = root.split('*')
		return path.startsWith(before) && path.endsWith(after) && !path.slice(before.length, path.length - after.length).includes('/')
	})
}

/** The protected entry a command names, if any: an absolute or home-form path, or a pattern's file name. */
export function namedInCommand(command: string, protect: readonly string[], home: string): string | undefined {
	const lower = fold(command)
	for (const entry of protect) {
		const forms = entry.includes('*') ? [basename(entry)] : [entry]
		if (!entry.includes('*') && isWithin(entry, home) && entry !== home) {
			const rel = entry.slice(home.length + 1)
			forms.push(`~/${rel}`, `$HOME/${rel}`, `\${HOME}/${rel}`)
		}
		// The default volume folds case, accent spellings and compatibility letters, so `~/.DSH/...` is the same file.
		if (forms.some((form) => lower.includes(fold(form)))) return entry
	}
	return undefined
}

export function buildSrtSettings(options: SandboxOptions): SrtSettings {
	const underHome = (path: string): string => canonical(isAbsolute(path) ? path : join(options.home, path))
	const dshHome = canonical(options.dshHome)
	const entries = [...SECRET_SUBPATHS, ...SECRET_FILES, ...(options.guardTraces ? [...TRACE_SUBPATHS, ...TRACE_FILES] : []), ...options.extraRoots]
	const denied = entries
		// DSH reads and writes its own sessions and storages; the plugin still keeps them from the model's file tools.
		.filter((entry) => entry !== '.dsh' && !entry.startsWith('.dsh/'))
		// Both the path as written and its real location: a store can be a symlink, and the sandbox may match either.
		.flatMap((entry) => { const written = isAbsolute(entry) ? entry : join(options.home, entry); return [written, underHome(entry)] })
		// A deny that covers DSH's home would stop DSH itself (DSH_HOME can sit anywhere, even at the home folder).
		.filter((path) => !isWithin(fold(dshHome), fold(path)))
	return {
		filesystem: {
			denyRead: unique(denied),
			allowRead: unique(options.allow.map(underHome)),
			allowWrite: unique([dshHome, ...options.allowWrite.map((path) => canonical(resolve(options.cwd, path))), canonical(tmpdir()), '/tmp', '/private/tmp']),
			denyWrite: protectedPaths(dshHome, options.kitRoot),
		},
		network: {
			allowedDomains: unique(options.allowDomains),
			deniedDomains: [],
			allowLocalBinding: options.allowLocalBinding === true,
		},
	}
}
