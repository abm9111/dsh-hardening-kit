/**
 * Path rules for the guard. No DSH imports: this file is plain Node, so it is unit-tested on its own.
 *
 * DSH's file tools (read, read_image, write, edit, grep, glob) run inside the Host process. `dsh-fs-sandbox` confines
 * their writes and leaves reads as the local filesystem allows, and DSH's process sandbox confines commands, not these
 * tools. So the paths below are refused to the file tools here. If you also confine commands with an OS sandbox
 * profile (seatbelt, bubblewrap, Landlock), deny the same paths there and keep the two lists in step.
 */
import { lstatSync, readlinkSync, realpathSync } from 'node:fs'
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
	/** Every spelling of the home folder a path may start with (configured and real), folded. */
	readonly homes: readonly string[]
	/** Refused subtrees: absolute, canonical, folded. */
	readonly subpaths: readonly string[]
	/** Refused single files: absolute, canonical, folded. */
	readonly files: readonly string[]
	/** Home-relative names of every refused subtree and file, folded, for the command scan. */
	readonly relNames: readonly string[]
	/** Subtrees and files allowed although a rule above covers them: absolute, canonical, folded. */
	readonly allow: readonly string[]
	readonly denyNames: readonly string[]
	readonly allowNames: readonly string[]
	/** Refuse `/.vol/<device>/<inode>` paths. On unless a rule set says `false`, so one built by hand without it keeps the refusal. */
	readonly volumeIds?: boolean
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
 * macOS also shows the Data volume at `/System/Volumes/Data/<path>`, a firmlink and not a symlink, so `realpath` keeps
 * it: `/System/Volumes/Data/Users/x/f` and `/Users/x/f` are one file. Drop a leading `/System/Volumes/Data` (any letter
 * case, as the volume folds it), so both spellings compare equal.
 */
export function stripFirmlink(path: string): string {
	let parts = path.split('/')
	if (parts[0] !== '') return path
	while (parts.length >= 4 && fold(parts.slice(1, 4).join('/')) === 'system/volumes/data') parts = ['', ...parts.slice(4)]
	return parts.length === 1 ? '/' : parts.join('/')
}

/**
 * A path without the macOS open prefixes in front of it. The kernel opens `/.nofollow/<path>` and `/.resolve/<n>/<path>`
 * as `<path>` (the prefix only changes how links are followed), so a rule written for `<path>` must see `<path>`. It
 * strips any letter case and any number of them, more than the kernel accepts: a stricter check, never a looser one.
 */
export function stripOpenPrefixes(absolute: string): string {
	let path = absolute
	for (;;) {
		const next = path.replace(/^\/+\.(?:nofollow|resolve\/+[0-9]+)(?=\/|$)/i, '')
		if (next === path) return path
		path = next.startsWith('/') ? next : `/${next}`
	}
}

/**
 * Where a symbolic link at `path` points, made absolute; `undefined` when `path` is not a link or cannot be read. Link
 * text is relative to the folder the link really sits in (its own folder resolved through links), as the kernel reads
 * it: `ws/linked/dl -> ../x` lands beside the real folder, not beside `ws/linked`.
 */
function danglingLinkTarget(path: string): string | undefined {
	try {
		if (!lstatSync(path).isSymbolicLink()) return undefined
		return resolve(canonical(dirname(path)), readlinkSync(path))
	} catch {
		return undefined
	}
}

/**
 * The real location of a path: the deepest existing ancestor resolved through its symlinks, with the missing tail
 * appended. A write target that does not exist yet therefore still resolves through a linked parent folder. The
 * Data volume prefix (see `stripFirmlink`) is dropped.
 */
export function canonical(path: string): string {
	const start = stripOpenPrefixes(resolve(path))
	let current = start
	const tail: string[] = []
	let hops = 0
	for (;;) {
		try {
			return stripFirmlink(join(realpathSync(current), ...[...tail].reverse()))
		} catch {
			// A link whose target is missing: realpath fails on it, but a write through it lands at the target. Follow
			// the link's own text (32 hops at most, macOS's MAXSYMLINKS; a longer chain fails in the kernel) and resolve
			// from there.
			const link = danglingLinkTarget(current)
			if (link !== undefined && hops < 32) {
				hops += 1
				current = stripOpenPrefixes(link)
				continue
			}
			const parent = dirname(current)
			if (parent === current) return stripFirmlink(start)
			tail.push(basename(current))
			current = parent
		}
	}
}

/**
 * The one comparison form of a path or a name. The default macOS volume treats names that differ in letter case, in
 * normalisation (NFC and NFD spellings) or in compatibility letters (`\u017f` is `s`, `\u00df` is `ss`) as one name, and
 * `toLowerCase()` alone sees none of the last two. Every path compared in this kit, on the rule side and on the call
 * side, goes through here, so each spelling meets the rule its plain spelling meets. Folding twice gives what folding
 * once gives: the capital sharp s (`\u1e9e`) is lower-cased to `\u00df` first, so the upper-casing step turns it into
 * `SS` and not into itself.
 */
export function fold(text: string): string {
	return text.normalize('NFD').toLowerCase().toUpperCase().toLowerCase()
}

/** Comparison key of a canonical path: the real location, folded. */
function key(path: string): string {
	return fold(canonical(path))
}

/** Whether `path` is `root` or lies below it. Both are folded canonical paths. */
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
	for (const rel of subRel) for (const base of [configuredHome, home]) { subpaths.add(fold(join(base, rel))); subpaths.add(key(join(base, rel))) }
	for (const extra of options.extraRoots ?? []) { subpaths.add(fold(absoluteFrom(home, extra))); subpaths.add(key(absoluteFrom(home, extra))) }
	const files = new Set<string>()
	for (const rel of fileRel) for (const base of [configuredHome, home]) { files.add(fold(join(base, rel))); files.add(key(join(base, rel))) }
	const relNames = [...subRel, ...fileRel].map((rel) => fold(rel))
	return {
		home,
		homes: [...new Set([fold(configuredHome), fold(home)])],
		subpaths: [...subpaths],
		files: [...files],
		relNames,
		allow: (options.allow ?? []).map((entry) => key(absoluteFrom(home, entry))),
		denyNames: (options.denyNames ?? DENY_NAMES).map((name) => fold(name)),
		allowNames: (options.allowNames ?? ALLOW_NAMES).map((name) => fold(name)),
		volumeIds: true,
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

/** `expandHome` that keeps the rest of the spelling as written (`join` would collapse a `..`). */
function expandHomeRaw(path: string, home: string): string {
	const match = /^(?:~|\$HOME|\$\{HOME\})(?=\/|$)/.exec(path)
	return match === null ? path : home + path.slice(match[0].length)
}

/** A path with a `..` segment: DSH leaves such a spelling as written and lets the kernel resolve it. */
const HAS_PARENT_SEGMENT = /(?:^|\/)\.\.(?:\/|$)/

/**
 * Where the kernel opens a spelling that holds `..`: it follows each link first, so `link/..` is the folder above the
 * link's target, not the folder that holds the link. This is how DSH's file tools find the file (`realpath` of the
 * spelling, or of its nearest existing folder with the missing rest appended); `undefined` when the spelling cannot be
 * placed (DSH refuses a `..` that crosses a folder that does not exist).
 */
function physicalKey(raw: string): string | undefined {
	const missing: string[] = []
	let head = raw
	for (;;) {
		try {
			const real = realpathSync.native(head)
			return missing.includes('..') ? undefined : fold(stripFirmlink(join(real, ...missing)))
		} catch {
			const parent = dirname(head)
			if (parent === head) return undefined
			missing.unshift(basename(head))
			head = parent
		}
	}
}

/**
 * Every real location a path argument can mean: one for an absolute path, one per known working folder otherwise. A
 * spelling with a `..` has two: the one with the `..` collapsed on paper (a shell that has not seen the links) and the
 * one the kernel opens (links followed first). Both are checked, for reads as well as for writes.
 *
 * DSH opens a path exactly as it was written, leading and trailing spaces included, so a link named ` h` is not the one
 * named `h`; another tool may trim the spelling first. Both the spelling as written and the trimmed one are resolved,
 * and a caller refuses the call when either leads somewhere it refuses.
 *
 * DSH also does not expand `~`, `$HOME` or `${HOME}`: it reads `~/x` as the file `x` in a folder named `~` under the
 * working folder, and follows a link of that name. Each spelling is therefore resolved twice, once with the home form
 * expanded (what a shell opens) and once as the plain name against the working folders (what DSH opens).
 */
export function resolveCandidates(path: string, cwds: readonly string[], rules: GuardRules): string[] {
	const trimmed = path.trim()
	if (trimmed === '') return []
	const out = new Set<string>()
	for (const written of new Set([path, trimmed])) {
		const forms = [{ expanded: expandHome(written, rules.home), spelled: expandHomeRaw(written, rules.home) }, { expanded: written, spelled: written }]
		for (const { expanded, spelled } of forms) {
			for (const cwd of isAbsolute(expanded) ? [''] : cwds) {
				out.add(key(isAbsolute(expanded) ? expanded : resolve(cwd, expanded)))
				const raw = stripOpenPrefixes(isAbsolute(spelled) ? spelled : `${cwd}/${spelled}`)
				if (HAS_PARENT_SEGMENT.test(raw)) {
					const physical = physicalKey(raw)
					if (physical !== undefined) out.add(physical)
				}
			}
		}
	}
	return [...out]
}

/** What `/.vol` is, folded. macOS opens a file by volume and inode through `/.vol/<device>/<inode>`, with no folder name on the way. */
const VOLUME_ID_ROOT = '/.vol'
const VOLUME_ID = 'a volume-id path (/.vol/<device>/<inode>); this guard does not follow volume-id paths'

/** Whether a folded canonical path is `/.vol` or lies below it. */
function inVolumeIds(resolved: string): boolean {
	return resolved === VOLUME_ID_ROOT || resolved.startsWith(`${VOLUME_ID_ROOT}/`)
}

/** Whether a path is spelled with `/.vol` first (any letter case, any run of slashes), as written or trimmed, whatever follows it. */
function startsWithVolumeId(path: string): boolean {
	return [path, path.trim()].some((spelling) => /^\/+\.vol(?:\/|$)/i.test(spelling))
}

/**
 * Why a file path is refused, or `undefined` when it is not.
 * @param path - the path argument as the model wrote it.
 * @param cwds - working folders a relative path may resolve against.
 */
export function refuseFile(path: string, cwds: readonly string[], rules: GuardRules, names = true): string | undefined {
	// Before the carve-outs: no rule about where a file lies can see what a volume-id path opens. The spelling counts as
	// written (`/.vol/../x` too) and so does every place it resolves to (a relative path from `/`, a link into it).
	if (rules.volumeIds !== false && startsWithVolumeId(path)) return VOLUME_ID
	for (const resolved of resolveCandidates(path, cwds, rules)) {
		if (rules.volumeIds !== false && inVolumeIds(resolved)) return VOLUME_ID
		if (rules.allow.some((entry) => isWithin(resolved, entry))) continue
		if (rules.subpaths.some((root) => isWithin(resolved, root))) return 'a credential store or agent transcript folder'
		if (rules.files.includes(resolved)) return 'a credential or history file'
		const name = basename(resolved)
		if (names && !rules.allowNames.some((pattern) => nameMatches(name, pattern)) && rules.denyNames.some((pattern) => nameMatches(name, pattern))) {
			return 'a values file (.env or *.local.md)'
		}
	}
	return undefined
}

/**
 * Why a search root is refused: it is refused as a file path, or a refused store lies inside it, so a recursive
 * search from there would return the store's lines.
 */
export function refuseSearchRoot(path: string, cwds: readonly string[], rules: GuardRules, names = true): string | undefined {
	const direct = refuseFile(path, cwds, rules, names)
	if (direct !== undefined) return direct
	for (const resolved of resolveCandidates(path, cwds, rules)) {
		const inside = [...rules.subpaths, ...rules.files].some((root) => isWithin(root, resolved) && !rules.allow.some((entry) => isWithin(root, entry)))
		if (inside) return 'a folder that contains a credential store or agent transcripts (search a narrower folder)'
	}
	return undefined
}

/**
 * Why a shell command is refused because one of its words is a path into a credential store, or `undefined`.
 * The command is split into words the way a shell splits them: quotes and backslash escapes keep a word together
 * (`~/Library/Application\ Support/...` is one word, `echo "sudo find ~"` is one argument), variables are expanded
 * in order (`D=$HOME; cat "$D/.secrets/x"`), and a variable not set by then is read as home. `$PWD` is the working
 * folder. The string after `bash -c` (and `-lc`, `eval`, `$(...)`) is read as a command too. A recursive command
 * (`grep -r`, `rg`, `find`, `du`, `tar`, `cp -r`/`-a`, `ls -R`, ...; also behind `sudo -u x`, `nice -n 5`, `xargs`,
 * `env`, `timeout`) is refused when a folder it names holds a store; the pattern argument of grep-like tools is not
 * read as a folder. A glob is matched against the stores the way the shell matches it (`*` does not match `.ssh`).
 * Values-file names are left to the file tools. A path built any other way at run time (`cd` then a relative name, an
 * encoded name, a script) is not seen; only the first 64 KiB is read, and a command that cannot be read within
 * 750 ms is refused. Only an OS sandbox (`dsh-guarded --sandbox`) confines commands.
 * @param command - the command text.
 * @param cwds - working folders a relative word may resolve against (the call's `workdir` first, when it has one).
 */
export function refuseCommandPaths(command: string, cwds: readonly string[], rules: GuardRules, searchRoots = true): string | undefined {
	const state: ReadState = { until: Date.now() + DEADLINE_MS, seen: new Set(), vars: new Map(), cwds, rules, searchRoots }
	try {
		return readCommand(command.length > LIMIT ? command.slice(0, LIMIT) : command, state, 0)
	} catch (error) {
		if (error instanceof TooLarge) return TOO_LARGE
		if (error instanceof Refused) return error.why
		throw error
	}
}

const LIMIT = 65_536
const DEADLINE_MS = 750
const MAX_DEPTH = 4
const TOO_SLOW = 'a part that could not be checked in time (split the command)'
const TOO_LARGE = 'a part too large or too deeply nested to read (split the command)'
const STORE = 'a credential store or agent transcript folder'
/** Stands for a value nobody knows: an unset variable, `$1`, `$(...)`. At the start of a word it is read as home. */
export const UNKNOWN = ''
/** Tools that walk a folder tree on their own. */
const WALKERS = new Set(['rg', 'ag', 'ack', 'find', 'fd', 'tree', 'du', 'tar', 'rsync', 'locate', 'mdfind', 'zip', '7z', '7za', '7zz', 'rclone', 'restic', 'borg', 'duplicity', 'rar', 'ditto', 'pax', 'cpio', 'azcopy'])
/** Tools that walk a folder for some subcommands (`aws s3 sync ~ ...`, `docker build ~`). */
const WALKING_SUBCOMMANDS: Readonly<Record<string, readonly string[]>> = { aws: ['s3'], gsutil: ['cp', 'rsync'], gcloud: ['storage'], docker: ['build', 'buildx', 'cp'], podman: ['build', 'cp'], buildah: ['bud', 'build'], az: ['storage'], git: ['add'] }
/** Tools that walk a tree with a flag, and the flags that make them do it. */
const RECURSIVE_FLAGS: Readonly<Record<string, RegExp>> = {
	grep: /^-(?:[A-Za-z]*[rR][A-Za-z]*|-recursive|-dereference-recursive)$/, egrep: /^-(?:[A-Za-z]*[rR][A-Za-z]*|-recursive)$/, fgrep: /^-(?:[A-Za-z]*[rR][A-Za-z]*|-recursive)$/,
	cp: /^-(?:[A-Za-z]*[rRa][A-Za-z]*|-recursive|-archive)$/, scp: /^-[A-Za-z]*r[A-Za-z]*$/, diff: /^-(?:[A-Za-z]*r[A-Za-z]*|-recursive)$/,
	ls: /^-(?:[A-Za-z]*R[A-Za-z]*|-recursive)$/, chmod: /^-[A-Za-z]*R[A-Za-z]*$/, chown: /^-[A-Za-z]*R[A-Za-z]*$/,
}
/** Commands that run another command, and which of their one-letter options take an argument. */
const WRAPPERS: Readonly<Record<string, string>> = { sudo: 'ugCDhprtU', doas: 'uC', env: 'uSC', command: '', exec: 'a', xargs: 'IEnLPdsa', time: 'fo', nice: 'n', nohup: '', timeout: 'sk', stdbuf: 'ioe', caffeinate: 'tw' }
/** Shell words that come before a command (`do grep -r ...`, `if find ...`). */
const KEYWORDS = new Set(['do', 'then', 'else', 'elif', 'if', 'while', 'until', '!', '{', '}', 'done', 'fi'])
const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'su', 'script', 'runuser'])
/** Tools whose first plain argument is a pattern, not a path. */
const PATTERN_FIRST = new Set(['grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack'])

interface ReadState { readonly until: number; readonly seen: Set<string>; readonly vars: Map<string, string>; readonly cwds: readonly string[]; readonly rules: GuardRules; readonly searchRoots: boolean; readonly sink?: Sink }
class TooLarge extends Error {}

/** A command being collected for `readCommands`; the same shape as `SimpleCommand`, still being filled in. */
interface MutableCommand { argv: string[]; via: string[]; prefix: string[]; redirects: Redirect[]; piped: boolean; grouped: boolean; depth: number; inside: MutableCommand[]; stdin: string[]; readsScript: boolean }
/** Where `readCommands` collects. Set only for that reader: the path rules read with no sink and behave as they always did. */
interface Sink { readonly out: MutableCommand[] }
/** A here-document whose body starts on the line after the one that opened it. */
interface HereDoc { readonly delim: string; readonly strip: boolean; readonly quoted: boolean; cmd?: MutableCommand }
/** What the reader knows about one segment besides its words, while a sink is collecting. */
interface Shape { readonly redirects: Redirect[]; readonly piped: boolean; readonly grouped: boolean; readonly inside: MutableCommand[]; readonly docs: HereDoc[] }
/** Long options of xargs (GNU spelling) and taskset whose value is the next word; read only with a sink. */
const WRAPPER_LONG_VALUE = new Set(['--arg-file', '--delimiter', '--max-args', '--max-chars', '--max-lines', '--max-procs', '--process-slot-var', '--cpu-list'])
/** More prefixes that run the command after them, looked through only with a sink (the path rules read as they always did); the letters are the one-letter options that take a value. */
const SINK_WRAPPERS: Readonly<Record<string, string>> = { builtin: '', setsid: '', ionice: 'cnp', torsocks: '', torify: '', proxychains: '', proxychains4: '', unbuffer: '', arch: '', chronic: '', taskset: 'c' }
const shellQuote = (word: string): string => `'${word.replace(/'/g, "'\\''")}'`
/** Shells that run a program read from their standard input. */
const STDIN_SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish'])

/** Splits a command into segments of words and checks each segment as soon as it ends, so assignments apply in order. */
function readCommand(text: string, state: ReadState, depth: number): string | undefined {
	if (depth > MAX_DEPTH) throw new TooLarge()
	const sink = state.sink
	let words: string[] = []
	let current = ''
	let started = false
	let quote: '' | "'" | '"' = ''
	// Only while a sink collects: redirections (kept apart from the words), how the segment before this one ended, the commands
	// found inside substitutions, and here-documents (opened by a segment, their bodies read after the line that holds them).
	let redirects: Redirect[] = []
	let waiting: { readonly fd: string; readonly op: string } | undefined
	let escaped = false
	let lastEnd = ''
	const frame: MutableCommand[] = []
	let opened: HereDoc[] = []
	let groupOpen = false
	const owed: HereDoc[] = []
	const pushWord = (): void => {
		if (started) {
			if (waiting === undefined) words.push(current)
			else {
				redirects.push({ fd: waiting.fd, op: waiting.op, target: current })
				if (waiting.op === '<<' || waiting.op === '<<-') opened.push({ delim: current, strip: waiting.op === '<<-', quoted: escaped })
				waiting = undefined
			}
		}
		current = ''
		started = false
		escaped = false
	}
	const endSegment = (): string | undefined => {
		pushWord()
		const segment = words
		const shape: Shape | undefined = sink === undefined ? undefined : { redirects, piped: lastEnd === '|', grouped: groupOpen, inside: frame.splice(0), docs: opened }
		if (words.length > 0) groupOpen = false
		owed.push(...opened)
		words = []
		redirects = []
		opened = []
		waiting = undefined
		return segment.length === 0 ? undefined : readSegment(segment, state, depth, shape)
	}
	const add = (value: string): void => {
		current += value
		started = true
		if (current.length > LIMIT * 2) throw new TooLarge()
	}
	for (let i = 0; i < text.length; i++) {
		const c = text[i] ?? ''
		if (quote === "'") { if (c === "'") quote = ''; else add(c); continue }
		if (c === '\\') {
			const next = text[i + 1]
			if (next === undefined) continue
			if (next === '\n') { i++; continue }
			escaped = true
			add(quote === '"' && !'$`"\\'.includes(next) ? `\\${next}` : next)
			i++
			continue
		}
		if (c === '$' || c === '`') {
			const [value, end] = expand(text, i, state, depth, frame)
			add(value)
			i = end
			continue
		}
		if (quote === '"') { if (c === '"') quote = ''; else add(c); continue }
		if (c === "'" || c === '"') { quote = c; started = true; escaped = true; continue }
		if (sink !== undefined && (c === '<' || c === '>' || (c === '&' && text[i + 1] === '>'))) {
			// `<(cmd)` and `>(cmd)` run the command and stand for a path.
			if (c !== '&' && text[i + 1] === '(') {
				const [value, end] = parenSubstitution(text, i + 1, state, depth, frame)
				add(value)
				i = end
				continue
			}
			// The digits right before the operator are the descriptor (`2>f`), not a word.
			let fd = ''
			if (started && !escaped && /^[0-9]+$/.test(current)) { fd = current; current = ''; started = false }
			else pushWord()
			const op = redirectOp(text, i)
			waiting = { fd, op }
			i += op.length - 1
			continue
		}
		if (c === '\n' || c === ';' || c === '&' || c === '|' || c === '(' || c === ')') {
			let end = c
			if (sink !== undefined && (c === '|' || c === '&') && text[i + 1] === c) { end = c + c; i++ }
			else if (sink !== undefined && c === '|' && text[i + 1] === '&') i++
			const empty = !started && words.length === 0
			const why = endSegment()
			if (why !== undefined) return why
			if (sink !== undefined) {
				if (c === '\n' && owed.length > 0) i = readHereDocs(text, i + 1, owed, state, depth)
				// A newline or an opening bracket right after a pipe or `&&` goes on with the list; anything else ends the pipeline.
				// A bracket that opens right after a pipe opens a group the pipe feeds.
				if (empty && c === '(' && lastEnd === '|') groupOpen = true
				if (!(empty && (c === '\n' || c === '(') && (lastEnd === '|' || lastEnd === '||' || lastEnd === '&&'))) lastEnd = end
			}
			continue
		}
		if (c === '#' && !started) {
			const end = text.indexOf('\n', i)
			i = end < 0 ? text.length : end - 1
			continue
		}
		if (/\s/.test(c) || c === '<' || c === '>') { pushWord(); continue }
		add(c)
	}
	return endSegment()
}

/** The value a `$...` or backquote at `at` stands for, and the index of its last character. */
function expand(text: string, at: number, state: ReadState, depth: number, frame: MutableCommand[]): [string, number] {
	const lookup = (name: string): string => name === 'HOME' ? state.rules.home : name === 'PWD' ? state.cwds[0] ?? UNKNOWN : state.vars.get(name) ?? UNKNOWN
	if (text[at] === '`') {
		const end = text.indexOf('`', at + 1)
		return substitute(text.slice(at + 1, end < 0 ? text.length : end), end < 0 ? text.length : end, state, depth, frame)
	}
	const next = text[at + 1] ?? ''
	if (next === '(') return parenSubstitution(text, at + 1, state, depth, frame)
	if (next === '{') {
		const end = text.indexOf('}', at + 2)
		const inner = text.slice(at + 2, end < 0 ? text.length : end)
		const last = end < 0 ? text.length : end
		if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(inner)) return [lookup(inner), last]
		// `${X:-default}` and friends: X when it is known, else the default when it is plain text.
		const fallback = /^([A-Za-z_][A-Za-z0-9_]*):?[-=]([^$`]*)$/.exec(inner)
		if (fallback?.[1] !== undefined) return [state.vars.get(fallback[1]) ?? (fallback[1] === 'HOME' ? state.rules.home : fallback[2] ?? UNKNOWN), last]
		return [UNKNOWN, last]
	}
	const name = /^[A-Za-z_][A-Za-z0-9_]*/.exec(text.slice(at + 1, at + 257))?.[0]
	if (name !== undefined) return [lookup(name), at + name.length]
	if (/[0-9@*#?$!-]/.test(next)) return [UNKNOWN, at + 1]
	return ['$', at]
}

/** Read the command inside a substitution; its value is unknown, and (with a sink) the commands it held are the segment's `inside`. */
function substitute(inner: string, end: number, state: ReadState, depth: number, frame: MutableCommand[]): [string, number] {
	const before = state.sink?.out.length ?? 0
	const why = readCommand(inner, state, depth + 1)
	if (why !== undefined) throw new Refused(why)
	if (state.sink !== undefined) for (const found of state.sink.out.slice(before)) frame.push(found)
	return [UNKNOWN, end]
}

/** `(...)` opened at `open`, up to its closing bracket, read as a command: `$(...)`, `<(...)` and `>(...)`. */
function parenSubstitution(text: string, open: number, state: ReadState, depth: number, frame: MutableCommand[]): [string, number] {
	let level = 0
	let end = open
	for (; end < text.length; end++) {
		if (text[end] === '(') level++
		else if (text[end] === ')' && --level === 0) break
	}
	return substitute(text.slice(open + 1, end), end, state, depth, frame)
}

/** The redirection operator that starts at `at` (`>`, `>>`, `>|`, `>&`, `&>`, `&>>`, `<`, `<<`, `<<-`, `<<<`, `<&`, `<>`). */
function redirectOp(text: string, at: number): string {
	const rest = text.slice(at, at + 3)
	for (const op of ['&>>', '<<<', '<<-']) if (rest.startsWith(op)) return op
	for (const op of ['&>', '>>', '>|', '>&', '<<', '<&', '<>']) if (rest.startsWith(op)) return op
	return rest[0] ?? '>'
}

/**
 * Read the bodies of the here-documents opened on the line that just ended, starting at `from`; returns the index of the last
 * character they take (the caller's loop moves on from there). A body is data for the command that reads it: it is read as
 * commands only when that command is a shell reading its program from standard input, and an unquoted body still runs its
 * `$(...)` and backquotes.
 */
function readHereDocs(text: string, from: number, owed: HereDoc[], state: ReadState, depth: number): number {
	let at = from
	for (const doc of owed.splice(0)) {
		const lines: string[] = []
		while (at < text.length) {
			let end = text.indexOf('\n', at)
			if (end < 0) end = text.length
			const line = text.slice(at, end)
			at = end + 1
			if ((doc.strip ? line.replace(/^\t+/, '') : line) === doc.delim) break
			lines.push(line)
		}
		const body = lines.join('\n')
		doc.cmd?.stdin.push(body)
		if (doc.cmd?.readsScript === true) readCommand(body, state, depth + 1)
		else if (!doc.quoted) {
			const frame: MutableCommand[] = []
			for (let i = 0; i < body.length; i++) {
				const c = body[i]
				if (c === '\\') i++
				else if (c === '$' || c === '`') i = expand(body, i, state, depth, frame)[1]
			}
		}
	}
	return Math.min(at, text.length) - 1
}

/** A refusal found inside `$(...)`, carried out of the word being read. */
class Refused extends Error {
	readonly why: string
	constructor(why: string) {
		super(why)
		this.why = why
	}
}

/** One simple command: assignments first, then wrappers, then the command, its recursion and its path words. */
function readSegment(words: readonly string[], state: ReadState, depth: number, shape?: Shape): string | undefined {
	let at = 0
	const assign = (word: string): boolean => {
		const m = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(word)
		if (m?.[1] === undefined) return false
		state.vars.set(m[1], m[2] ?? '')
		return true
	}
	while (at < words.length && assign(words[at] ?? '')) at++
	if (['export', 'local', 'declare', 'readonly', 'typeset'].includes(words[at] ?? '')) {
		for (const word of words.slice(at + 1)) assign(word)
	}
	while (KEYWORDS.has(words[at] ?? '')) at++
	if (words[at] === 'for' && words[at + 2] === 'in' && words[at + 1] !== undefined) state.vars.set(words[at + 1] ?? '', UNKNOWN)
	if (words[at] === 'read') for (const word of words.slice(at + 1)) if (/^[A-Za-z_]\w*$/.test(word)) state.vars.set(word, UNKNOWN)
	// Wrappers: skip their options (and the arguments of those that take one) to find the command they run.
	let recursive = false
	let pattern = -1
	const via: string[] = []
	let readsScript = false
	const first = at
	for (;;) {
		// With a sink the tool name is compared the way the volume compares names (`CURL` runs curl).
		const name = state.sink === undefined ? basename(words[at] ?? '') : fold(basename(words[at] ?? ''))
		const base = WRAPPERS[name] ?? (state.sink === undefined ? undefined : SINK_WRAPPERS[name])
		// With a sink, xargs is read as the BSD one too (`-J replstr`), and the long options of xargs and taskset that take a separate value are skipped.
		const takes = base !== undefined && name === 'xargs' && state.sink !== undefined ? `${base}J` : base
		if (takes !== undefined) {
			via.push(name)
			at++
			let cpuList = false
			while (at < words.length) {
				const word = words[at] ?? ''
				if (state.sink !== undefined && name === 'env' && /^(?:-S.|--split-string=|-S$|--split-string$)/.test(word)) {
					// `env -S 'curl -O u'`: the string is a command line that env splits itself, and the words after it are more arguments.
					const attached = word.startsWith('--split-string=') ? word.slice('--split-string='.length) : /^-S./.test(word) ? word.slice(2) : undefined
					const line = [attached ?? words[at + 1] ?? '', ...words.slice(at + (attached === undefined ? 2 : 1)).map(shellQuote)].join(' ')
					readCommand(line, state, depth + 1)
					at = words.length
					break
				}
				if (/^-[A-Za-z]$/.test(word) && takes.includes(word[1] ?? '')) { cpuList ||= word === '-c'; at += 2 }
				else if (state.sink !== undefined && WRAPPER_LONG_VALUE.has(word)) { cpuList ||= word === '--cpu-list'; at += 2 }
				else if (word.startsWith('-') || (name !== 'taskset' && (/^\d+(?:\.\d+)?[smhd]?$/.test(word) || /^[A-Za-z_]\w*=/.test(word)))) { cpuList ||= word.startsWith('--cpu-list='); at++ }
				else break
			}
			// taskset takes a CPU mask before the command unless it was given a list with -c.
			if (state.sink !== undefined && name === 'taskset' && !cpuList) at++
			continue
		}
		if (SHELLS.has(name) || name === 'eval' || name === 'watch') {
			const flag = words.slice(at + 1).findIndex((word) => /^-[A-Za-z]*c[A-Za-z]*$/.test(word))
			const plain = words.slice(at + 1).filter((word, i, all) => !word.startsWith('-') && !/^-[nd]$/.test(all[i - 1] ?? ''))
			let script = name === 'eval' || name === 'watch' ? plain.join(' ') : flag < 0 ? undefined : words.slice(at + flag + 2).find((word) => !word.startsWith('-'))
			if (state.sink !== undefined) {
				// With a sink the text is read as the shell reads it: eval joins every word (options of the command included), watch joins what follows its own options.
				const rest = words.slice(at + 1)
				if (name === 'eval') script = (rest[0] === '--' ? rest.slice(1) : rest).join(' ')
				else if (name === 'watch') {
					let k = 0
					while (k < rest.length && (rest[k] ?? '').startsWith('-') && rest[k] !== '-') k += rest[k] === '-n' || rest[k] === '--interval' ? 2 : 1
					script = rest.slice(k).join(' ')
				} else if (name === 'script' && flag < 0) {
					// BSD script: options, the typescript file, then the command as separate words.
					let k = 0
					while (k < rest.length && (rest[k] ?? '').startsWith('-')) k += rest[k] === '-t' || rest[k] === '-F' ? 2 : 1
					const command = rest.slice(k + 1)
					script = command.length === 0 ? undefined : command.length === 1 ? command[0] : command.map(shellQuote).join(' ')
				}
			}
			// A shell with no `-c` and no script file reads its program from standard input (`bash`, `bash -s`, `bash -`).
			readsScript = STDIN_SHELLS.has(name) && flag < 0 && (plain.length === 0 || plain[0] === '-' || words.slice(at + 1).includes('-s'))
			if (script !== undefined) {
				const why = readCommand(script, state, depth + 1)
				if (why !== undefined) return why
			}
			break
		}
		if (WALKERS.has(name)) recursive = true
		const sub = WALKING_SUBCOMMANDS[name]
		if (sub?.includes(words.slice(at + 1).find((word) => !word.startsWith('-')) ?? '') === true) recursive = true
		if (/^[ef]?grep$/.test(name) && words.some((word, i) => word === '--directories=recurse' || (word === 'recurse' && words[i - 1] === '-d'))) recursive = true
		const flags = RECURSIVE_FLAGS[name]
		if (flags !== undefined && words.slice(at + 1).some((word) => flags.test(word))) recursive = true
		if (PATTERN_FIRST.has(name) && !words.slice(at + 1).some((word) => /^-(?:e|f|-regexp|-file)/.test(word))) {
			pattern = words.findIndex((word, i) => i > at && !word.startsWith('-'))
		}
		break
	}
	if (state.sink !== undefined && shape !== undefined) {
		const argv = words.slice(at)
		if (argv.length > 0) {
			const command: MutableCommand = { argv, via, prefix: words.slice(first, at), redirects: shape.redirects, piped: shape.piped, grouped: shape.grouped || words[0] === '{', depth, inside: shape.inside, stdin: [], readsScript }
			state.sink.out.push(command)
			for (const doc of shape.docs) doc.cmd = command
			if (readsScript) for (const redirect of shape.redirects) if (redirect.op === '<<<') readCommand(redirect.target, state, depth + 1)
		}
		return undefined
	}
	for (const [i, raw] of words.entries()) {
		// Unknown values collapse to one; a word longer than any real path cannot be opened and is not a path.
		const word = raw.replace(/\uE000+/g, UNKNOWN)
		if (i === pattern || word.length > 4096) continue
		// `--volume=a:b`, `type=bind,source=x`, `-v a:b`, `-Cdir`: each piece after `=`, `:` or `,` may be a path.
		const parts = [word]
		if (/^-[A-Za-z]./.test(word)) parts.push(word.slice(2))
		if (!word.includes('://')) {
			for (const piece of word.split(/[:,]/).slice(0, 64)) {
				parts.push(piece)
				const eq = piece.indexOf('=')
				if (eq > 0) parts.push(piece.slice(eq + 1))
			}
		}
		for (const part of parts) {
			if (part === '' || (part.startsWith('-') && part === word)) continue
			const key = `${recursive ? 'r' : 'f'}${part}`
			if (state.seen.has(key)) continue
			state.seen.add(key)
			if (Date.now() > state.until) return TOO_SLOW
			const why = checkWord(part, recursive && state.searchRoots, state)
			if (why !== undefined) return why
		}
	}
	return undefined
}

/** One word as a path: plain, or a glob whose wildcards (and unknown values) are matched against the stores. */
function checkWord(word: string, recursive: boolean, state: ReadState): string | undefined {
	const { cwds, rules } = state
	let path = word
	const user = basename(rules.home)
	if (path.startsWith(`~${user}`) && (path.length === user.length + 1 || path[user.length + 1] === '/')) path = `~${path.slice(user.length + 1)}`
	if (path.startsWith(UNKNOWN)) path = `~${path.replace(/^+/, '')}`.replace(/^~(?=[^/])/, '~/')
	const wild = path.search(/[*?[{]/)
	if (wild < 0) {
		if (!recursive && (path === '.' || path === '/')) return undefined
		return recursive ? refuseSearchRoot(path, cwds, rules, false) : refuseFile(path, cwds, rules, false)
	}
	const slash = path.lastIndexOf('/', wild)
	const folder = slash < 0 ? '.' : slash === 0 ? '/' : path.slice(0, slash)
	const direct = refuseFile(folder, cwds, rules, false)
	if (direct !== undefined) return direct
	const rest = fold(path.slice(slash + 1)).split('/').filter((part) => part !== '')
	for (const base of resolveCandidates(folder, cwds, rules)) {
		// `/.vol` is matched like a store: `/.v?l/1/2` and `/.v*` name it for the shell.
		for (const root of [...rules.subpaths, ...rules.files, ...(rules.volumeIds !== false ? [VOLUME_ID_ROOT] : [])]) {
			if (Date.now() > state.until) return TOO_SLOW
			if (root === base || !isWithin(root, base) || (root !== VOLUME_ID_ROOT && rules.allow.some((entry) => isWithin(root, entry)))) continue
			const below = root.slice(base.endsWith(sep) ? base.length : base.length + 1).split(sep)
			let matched = true
			let reaches = false
			for (const [i, part] of rest.entries()) {
				if (part.includes(UNKNOWN) || part === '**' || i >= below.length) { reaches = true; break }
				if (!segmentMatches(part, below[i] ?? '')) { matched = false; break }
			}
			if (!matched) continue
			if (reaches || rest.length === below.length || recursive) return root === VOLUME_ID_ROOT ? VOLUME_ID : STORE
		}
	}
	return undefined
}

/** Whether one glob segment matches one name, as the shell matches it (a leading wildcard does not match a dot name). */
function segmentMatches(pattern: string, name: string): boolean {
	// The shell does not let `*`, `?` or a negated class match a leading dot; `[.]` does match it.
	if (name.startsWith('.') && /^(?:[*?]|\[[!^])/.test(pattern)) return false
	return braceAlternatives(pattern).some((alternative) => globMatch(alternative, name))
}

/** `a{b,c}d` as `abd` and `acd` (at most 64 alternatives; past that every name matches, which refuses). */
function braceAlternatives(pattern: string): string[] {
	const open = pattern.indexOf('{')
	const close = open < 0 ? -1 : pattern.indexOf('}', open + 1)
	if (close < 0) return [pattern]
	const out: string[] = []
	for (const middle of pattern.slice(open + 1, close).split(',')) {
		for (const rest of braceAlternatives(pattern.slice(close + 1))) {
			out.push(pattern.slice(0, open) + middle + rest)
			if (out.length > 64) return ['*']
		}
	}
	return out
}

/** Glob match in O(pattern × name) time: `*` and `?` and `[...]`, with one backtrack point (no regex). */
function globMatch(pattern: string, name: string): boolean {
	let p = 0
	let n = 0
	let starP = -1
	let starN = 0
	while (n < name.length) {
		const c = pattern[p]
		if (c === '*') { starP = p++; starN = n; continue }
		if (c !== undefined && (c === '?' || classMatches(pattern, p, name[n] ?? '') !== undefined || c === name[n])) {
			const end = c === '[' ? classMatches(pattern, p, name[n] ?? '') : undefined
			if (c === '[' && end === undefined) return false
			p = end ?? p + 1
			n++
			continue
		}
		if (starP < 0) return false
		p = starP + 1
		n = ++starN
	}
	while (pattern[p] === '*') p++
	return p === pattern.length
}

/** When `pattern[at]` opens a class that matches `char`, the index after its `]`; otherwise `undefined`. */
function classMatches(pattern: string, at: number, char: string): number | undefined {
	if (pattern[at] !== '[') return undefined
	const end = pattern.indexOf(']', at + 2)
	if (end < 0) return undefined
	let body = pattern.slice(at + 1, end)
	const negate = body.startsWith('!') || body.startsWith('^')
	if (negate) body = body.slice(1)
	let hit = false
	for (let i = 0; i < body.length; i++) {
		if (body[i + 1] === '-' && body[i + 2] !== undefined) { if (char >= (body[i] ?? '') && char <= (body[i + 2] ?? '')) hit = true; i += 2 }
		else if (body[i] === char) hit = true
	}
	return hit !== negate ? end + 1 : undefined
}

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
	const text = fold(command)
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
					const allowed = rules.allow.some((entry) => isWithin(fold(join(rules.home, rel)), entry))
					if (!allowed) return `~/${rel}`
				}
				from = at + 1
			}
		}
	}
	return undefined
}

/** One redirection of a simple command: `2> f` is fd `2`, op `>`, target `f`; `&> f` has fd `` and op `&>`. */
export interface Redirect { readonly fd: string; readonly op: string; readonly target: string }

/**
 * One simple command as the reader sees it, for a rule that judges a command by what it runs and not by the paths it names.
 * Quotes, escapes, variables, `$(...)`, `bash -c` and `eval` are read as for the path rules, so `\curl`, `"cu"rl` and
 * `C=curl; $C` all read as `curl`. A command inside `$(...)`, backquotes, `<(...)` or `bash -c '...'` is listed too, before
 * the command that holds it; the commands of a here-document that a shell reads come after the shell, since the body
 * starts on the next line.
 */
export interface SimpleCommand {
	/** The command and its arguments, after assignments, shell keywords and the prefixes `env`, `command`, `exec`, `nohup`, `time`, `sudo` and the like. Redirections are not in it. An unknown value is {@link UNKNOWN}. */
	readonly argv: readonly string[]
	/** The prefixes that were skipped to reach the command, in order (`sudo`, `env`, `xargs`, ...). */
	readonly via: readonly string[]
	/** The words of those prefixes with their options and values (`xargs`, `-I`, `{}`, `sudo`), for a rule that needs to know how a wrapper was called. */
	readonly prefix: readonly string[]
	readonly redirects: readonly Redirect[]
	/** Its input is the output of the command before it (`a | b`, `a |& b`; not `||`). */
	readonly piped: boolean
	/** It opens a group, `( ... )` or `{ ... }`, so it is the first word of a whole list that the pipe feeds (`a | (b; c)`, `a | { b; }`). */
	readonly grouped: boolean
	/** How many levels of `$(...)`, `bash -c` or here-document the command sits inside (0 for the text the call carries). */
	readonly depth: number
	/** The commands read inside `$(...)`, backquotes and `<(...)` in this command's words. */
	readonly inside: readonly SimpleCommand[]
	/** The bodies of the here-documents fed to it. */
	readonly stdin: readonly string[]
}

/**
 * Every simple command in `command`, in the order the reader meets them, or `undefined` when the text is nested too deeply
 * or a word is too long to read (the caller decides what that means; the path rules refuse). Only the first 64 KiB is read.
 */
export function readCommands(command: string, rules: GuardRules, cwds: readonly string[]): readonly SimpleCommand[] | undefined {
	const sink: Sink = { out: [] }
	const state: ReadState = { until: Date.now() + DEADLINE_MS, seen: new Set(), vars: new Map(), cwds, rules, searchRoots: false, sink }
	try {
		readCommand(command.length > LIMIT ? command.slice(0, LIMIT) : command, state, 0)
		return sink.out
	} catch (error) {
		if (error instanceof TooLarge) return undefined
		throw error
	}
}
