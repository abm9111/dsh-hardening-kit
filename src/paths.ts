/**
 * Path rules for the guard. No DSH imports: this file is plain Node, so it is unit-tested on its own.
 *
 * DSH's file tools (read, read_image, write, edit, grep, glob) run inside the Host process. `dsh-fs-sandbox` confines
 * their writes and leaves reads as the local filesystem allows, and DSH's process sandbox confines commands, not these
 * tools. So the paths below are refused to the file tools here. If you also confine commands with an OS sandbox
 * profile (seatbelt, bubblewrap, Landlock), deny the same paths there and keep the two lists in step.
 */
import { realpathSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, resolve, sep } from 'node:path'

/** Credential stores, relative to the home folder: the whole subtree is refused. */
export const SECRET_SUBPATHS: readonly string[] = [
	// Keys and cloud credentials
	'.secrets', '.ssh', '.gnupg', '.aws', '.azure', '.kube', '.config/gcloud', '.config/gh', '.config/op', '.password-store',
	'.cloudflared', '.wrangler', '.gemini', '.hermes',
	// Browser profiles and system stores (macOS)
	'Library/Keychains', 'Library/Cookies', 'Library/Application Support/Google/Chrome', 'Library/Application Support/BraveSoftware',
	'Library/Application Support/Firefox', 'Library/Application Support/Microsoft Edge', 'Library/Application Support/Bitwarden',
	'Library/Application Support/1Password', 'Library/Application Support/Proton Pass', 'Library/Application Support/protonmail',
	// Browser profiles and system stores (Linux)
	'.config/google-chrome', '.config/chromium', '.config/BraveSoftware', '.mozilla', '.local/share/keyrings',
]

/** Single credential files, relative to the home folder. */
export const SECRET_FILES: readonly string[] = [
	'.netrc', '.npmrc', '.pypirc', '.git-credentials', '.docker/config.json', '.cargo/credentials.toml', '.gem/credentials',
	'.terraform.d/credentials.tfrc.json', '.claude.json', '.claude/.credentials.json', '.codex/auth.json', '.pi/agent/auth.json',
]

/** What other agents and shells keep about past work (transcripts, session stores, histories), relative to the home folder. */
export const TRACE_SUBPATHS: readonly string[] = [
	'.claude', '.codex', '.grok', '.pi', '.cursor', '.kimi', '.aider', '.local/share/atuin', '.local/share/opencode',
	'.zsh_sessions', '.config/atuin', '.config/opencode', '.config/cursor',
	'Library/Application Support/Claude', 'Library/Application Support/Code', 'Library/Application Support/Codex',
	'Library/Application Support/Cursor', 'Library/Application Support/iTerm2', 'Library/Logs/Claude',
	'Library/Caches/claude-cli-nodejs', '.dsh/sessions', '.dsh/storages', '.dsh/logs', '.dsh/attachments',
]

/** Single history files, relative to the home folder. */
export const TRACE_FILES: readonly string[] = [
	'.zsh_history', '.bash_history', '.python_history', '.node_repl_history', '.psql_history', '.sqlite_history', '.mysql_history',
	'.viminfo', '.lesshst',
]

/** File names refused wherever they are: values files (`.env`) and private local notes (`CLAUDE.local.md` and the like). */
export const DENY_NAMES: readonly string[] = ['.env', '.env.*', '*.local.md']
/** Names that match {@link DENY_NAMES} but hold no values. */
export const ALLOW_NAMES: readonly string[] = ['.env.example', '.env.sample', '.env.template', '.env.dist']

export interface GuardRules {
	/** The real home folder. */
	readonly home: string
	/** Every spelling of the home folder a path may start with (configured and real), lower-cased. */
	readonly homes: readonly string[]
	/** Refused subtrees: absolute, canonical, lower-cased. */
	readonly subpaths: readonly string[]
	/** Refused single files: absolute, canonical, lower-cased. */
	readonly files: readonly string[]
	/** Home-relative names of every refused subtree and file, lower-cased, for the command scan. */
	readonly relNames: readonly string[]
	/** Subtrees and files allowed although a rule above covers them: absolute, canonical, lower-cased. */
	readonly allow: readonly string[]
	readonly denyNames: readonly string[]
	readonly allowNames: readonly string[]
}

export interface RuleOptions {
	readonly home: string
	/** Include the agent-trace lists (default true). */
	readonly guardTraces?: boolean
	/** Extra refused subtrees: absolute, or relative to the home folder. */
	readonly extraRoots?: readonly string[]
	/** Carve-outs: absolute, or relative to the home folder. */
	readonly allow?: readonly string[]
	readonly denyNames?: readonly string[]
	readonly allowNames?: readonly string[]
}

/**
 * The real location of a path: the deepest existing ancestor resolved through its symlinks, with the missing tail
 * appended. A write target that does not exist yet therefore still resolves through a linked parent folder.
 */
export function canonical(path: string): string {
	const start = resolve(path)
	let current = start
	const tail: string[] = []
	for (;;) {
		try {
			return join(realpathSync(current), ...tail.reverse())
		} catch {
			const parent = dirname(current)
			if (parent === current) return start
			tail.push(basename(current))
			current = parent
		}
	}
}

/** Case-insensitive key of a canonical path (the default APFS volume folds case). */
function key(path: string): string {
	return canonical(path).toLowerCase()
}

/** Whether `path` is `root` or lies below it. Both are lower-cased canonical paths. */
export function isWithin(path: string, root: string): boolean {
	return path === root || path.startsWith(root.endsWith(sep) ? root : root + sep)
}

function absoluteFrom(home: string, entry: string): string {
	return isAbsolute(entry) ? entry : join(home, entry)
}

/** Build the rule set for one home folder. */
export function buildRules(options: RuleOptions): GuardRules {
	const configuredHome = resolve(options.home)
	const home = canonical(configuredHome)
	const traces = options.guardTraces !== false
	const subRel = [...SECRET_SUBPATHS, ...(traces ? TRACE_SUBPATHS : [])]
	const fileRel = [...SECRET_FILES, ...(traces ? TRACE_FILES : [])]
	const subpaths = new Set<string>()
	// A folder is refused where it is configured AND where it really lives (a store reached through a link).
	for (const rel of subRel) for (const base of [configuredHome, home]) { subpaths.add(join(base, rel).toLowerCase()); subpaths.add(key(join(base, rel))) }
	for (const extra of options.extraRoots ?? []) { subpaths.add(absoluteFrom(home, extra).toLowerCase()); subpaths.add(key(absoluteFrom(home, extra))) }
	const files = new Set<string>()
	for (const rel of fileRel) for (const base of [configuredHome, home]) { files.add(join(base, rel).toLowerCase()); files.add(key(join(base, rel))) }
	const relNames = [...subRel, ...fileRel].map((rel) => rel.toLowerCase())
	return {
		home,
		homes: [...new Set([configuredHome.toLowerCase(), home.toLowerCase()])],
		subpaths: [...subpaths],
		files: [...files],
		relNames,
		allow: (options.allow ?? []).map((entry) => key(absoluteFrom(home, entry))),
		denyNames: (options.denyNames ?? DENY_NAMES).map((name) => name.toLowerCase()),
		allowNames: (options.allowNames ?? ALLOW_NAMES).map((name) => name.toLowerCase()),
	}
}

/** `*` is the only wildcard; everything else is literal. */
function nameMatches(name: string, pattern: string): boolean {
	if (!pattern.includes('*')) return name === pattern
	const parts = pattern.split('*')
	const first = parts[0] ?? ''
	const last = parts[parts.length - 1] ?? ''
	if (!name.startsWith(first) || !name.endsWith(last) || name.length < first.length + last.length) return false
	let at = first.length
	for (const part of parts.slice(1, -1)) {
		const found = name.indexOf(part, at)
		if (found < 0 || found + part.length > name.length - last.length) return false
		at = found + part.length
	}
	return true
}

/** Expand `~`, `$HOME` and `${HOME}` at the start of a path argument. */
export function expandHome(path: string, home: string): string {
	const match = /^(?:~|\$HOME|\$\{HOME\})(?=\/|$)/.exec(path)
	return match === null ? path : join(home, path.slice(match[0].length))
}

/** Every real location a path argument can mean: one for an absolute path, one per known working folder otherwise. */
export function resolveCandidates(path: string, cwds: readonly string[], rules: GuardRules): string[] {
	const expanded = expandHome(path.trim(), rules.home)
	if (expanded === '') return []
	const absolute = isAbsolute(expanded) ? [resolve(expanded)] : cwds.map((cwd) => resolve(cwd, expanded))
	return absolute.map((entry) => key(entry))
}

/**
 * Why a file path is refused, or `undefined` when it is not.
 * @param path - the path argument as the model wrote it.
 * @param cwds - working folders a relative path may resolve against.
 */
export function refuseFile(path: string, cwds: readonly string[], rules: GuardRules): string | undefined {
	for (const resolved of resolveCandidates(path, cwds, rules)) {
		if (rules.allow.some((entry) => isWithin(resolved, entry))) continue
		if (rules.subpaths.some((root) => isWithin(resolved, root))) return 'a credential store or agent transcript folder'
		if (rules.files.includes(resolved)) return 'a credential or history file'
		const name = basename(resolved)
		if (!rules.allowNames.some((pattern) => nameMatches(name, pattern)) && rules.denyNames.some((pattern) => nameMatches(name, pattern))) {
			return 'a values file (.env or *.local.md)'
		}
	}
	return undefined
}

/**
 * Why a search root is refused: it is refused as a file path, or a refused store lies inside it, so a recursive
 * search from there would return the store's lines.
 */
export function refuseSearchRoot(path: string, cwds: readonly string[], rules: GuardRules): string | undefined {
	const direct = refuseFile(path, cwds, rules)
	if (direct !== undefined) return direct
	for (const resolved of resolveCandidates(path, cwds, rules)) {
		const inside = [...rules.subpaths, ...rules.files].some((root) => isWithin(root, resolved) && !rules.allow.some((entry) => isWithin(root, entry)))
		if (inside) return 'a folder that contains a credential store or agent transcripts (search a narrower folder)'
	}
	return undefined
}

/**
 * Why a shell command is refused because one of its words is a path that resolves into a store, or `undefined`.
 * This catches a store reached through a link or a relative path (`cat config/shared/api.env` where `config/shared`
 * links to `~/.secrets`), which the literal tripwire cannot see. Assignments made in the same command are expanded, an
 * unknown leading variable is read as home, and a recursive command (`grep -r`, `rg`, `find`, `du`, `tar`, ...) is
 * refused when a folder it names holds a store. A path built any other way at run time (`cd` then a relative path,
 * quoting tricks, a script) is not seen. Only an OS sandbox (`dsh-guarded --sandbox`) confines commands.
 * @param command - the command text.
 * @param cwds - working folders a relative word may resolve against.
 */
export function refuseCommandPaths(command: string, cwds: readonly string[], rules: GuardRules): string | undefined {
	const text = command.length > 65_536 ? command.slice(0, 65_536) : command
	// Assignments made in the command itself (`D=/home/me; cat "$D/.secrets/x"`) are expanded before the words are read.
	const vars = new Map<string, string>()
	for (const m of text.matchAll(/(?:^|[\s;&|(])(?:export\s+|local\s+|declare\s+)?([A-Za-z_][A-Za-z0-9_]*)=(?:"([^"$`]*)"|'([^']*)'|([^\s;&|()<>"'`$]*))/g)) {
		const name = m[1]
		if (name !== undefined) vars.set(name, m[2] ?? m[3] ?? m[4] ?? '')
	}
	const expanded = text.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (all: string, a?: string, b?: string) => {
		const value = vars.get(a ?? b ?? '')
		return value === undefined ? all : value
	})
	// A recursive command reads everything under a folder: a folder that holds a store is refused, not only the store.
	const recursive = RECURSIVE.test(expanded)
	const check = (path: string): string | undefined => recursive ? refuseSearchRoot(path, cwds, rules) : refuseFile(path, cwds, rules)
	const words = expanded.split(/[\s;|&<>()`'"=,]+/).slice(0, 400)
	for (const raw of words) {
		if (raw === '' || raw.length > 4096 || raw.startsWith('-')) continue
		// A glob or variable stops the literal part of the word; what comes before it is still a location.
		const prefix = /^(?:\$HOME|\$\{HOME\})(?=\/|$)/.exec(raw)?.[0] ?? ''
		const rest = raw.slice(prefix.length).search(/[*?[{$]/)
		const cut = rest < 0 ? -1 : prefix.length + rest
		let path = cut < 0 ? raw : raw.slice(0, cut)
		// Anything after a variable or glob is unknown (`"$HOME/$d"` in a loop): the word may name anything under the
		// literal folder before it, so that folder is checked as a search root.
		const open = cut > 0
		if (cut === 0) {
			// An unknown variable at the start (`$D/.secrets/x`): read the rest as if the variable named home.
			const tail = /^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)(\/[^*?[{$]+)/.exec(raw)?.[1]
			if (tail === undefined) continue
			path = `~${tail}`
		}
		if (path === '' || (!recursive && (path === '.' || path === '/'))) continue
		const why = open ? refuseSearchRoot(path.endsWith('/') ? path : dirname(path), cwds, rules) ?? check(path) : check(path)
		if (why !== undefined) return why
	}
	return undefined
}

/** Commands that read a whole folder tree: a recursive flag on a file tool, or a tool that walks folders by default. */
const RECURSIVE = /(?:^|[\s;&|(`])(?:(?:[ef]?grep|cp|scp|ls|chmod|chown|zip|diff)\b[^;&|\n]*\s-(?:[A-Za-z]*[rR][A-Za-z]*|-recursive|-dereference-recursive)\b|(?:rg|ag|ack|find|fd|tree|du|tar|rsync|locate|mdfind)(?:\s|$))/

/** The literal part of a glob pattern before its first wildcard, when the pattern names a location itself. */
export function globPrefix(pattern: string): string | undefined {
	const trimmed = pattern.trim()
	if (!(isAbsolute(trimmed) || /^(?:~|\$HOME|\$\{HOME\}|\.\.)(?:\/|$)/.test(trimmed))) return undefined
	const cut = trimmed.search(/[*?[{]/)
	const literal = cut < 0 ? trimmed : trimmed.slice(0, cut)
	// A cut inside a segment ("/a/.sec*") leaves a partial name: use the folder above it.
	return cut >= 0 && !literal.endsWith('/') ? dirname(literal) : literal
}

const BOUNDARY = /[\s'"`;|&()<>/*?[\]{},:=]/

/**
 * A tripwire for shell text: the home-form spelling of a refused path (`~/.secrets`, `$HOME/.ssh/…`, or the absolute
 * path). It is not a parser and not a sandbox: it stops the plain spelling only. Confine commands with an OS sandbox
 * profile that denies the same paths.
 */
export function refuseCommand(command: string, rules: GuardRules): string | undefined {
	const text = command.toLowerCase()
	const prefixes = ['~', '$home', '${home}', ...rules.homes]
	for (const rel of rules.relNames) {
		for (const prefix of prefixes) {
			const needle = `${prefix}/${rel}`
			let from = 0
			for (;;) {
				const at = text.indexOf(needle, from)
				if (at < 0) break
				const next = text[at + needle.length]
				if (next === undefined || BOUNDARY.test(next)) {
					const allowed = rules.allow.some((entry) => isWithin(join(rules.home, rel).toLowerCase(), entry))
					if (!allowed) return `~/${rel}`
				}
				from = at + 1
			}
		}
	}
	return undefined
}
