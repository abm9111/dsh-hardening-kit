/**
 * Path rules for the guard. No DSH imports: this file is plain Node, so it is unit-tested on its own.
 *
 * DSH's file tools (read, read_image, write, edit, grep, glob) run inside the Host process. `dsh-fs-sandbox` confines
 * their writes and leaves reads as the local filesystem allows, and DSH's process sandbox confines commands, not these
 * tools. So the paths below are refused to the file tools here. If you also confine commands with an OS sandbox
 * profile (seatbelt, bubblewrap, Landlock), deny the same paths there and keep the two lists in step.
 */
import { lstatSync, readlinkSync, realpathSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, isAbsolute, join, posix, resolve, sep } from 'node:path'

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
	let hasUpper = false
	for (let i = 0; i < text.length; i += 1) {
		const code = text.charCodeAt(i)
		if (code > 0x7f) return text.normalize('NFD').toLowerCase().toUpperCase().toLowerCase()
		if (code >= 0x41 && code <= 0x5a) hasUpper = true
	}
	return hasUpper ? text.toLowerCase() : text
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
 * encoded name, a script) is not seen; a command longer than 64 KiB or one that cannot be read within
 * 750 ms is refused. Only an OS sandbox (`dsh-guarded --sandbox`) confines commands.
 * @param command - the command text.
 * @param cwds - working folders a relative word may resolve against (the call's `workdir` first, when it has one).
 */
export function refuseCommandPaths(command: string, cwds: readonly string[], rules: GuardRules, searchRoots = true, deadlineMs = DEADLINE_MS): string | undefined {
	if (command.length > LIMIT) return TOO_LARGE
	const state: ReadState = { until: Date.now() + deadlineMs, seen: new Set(), vars: new Map(), cwds, rules, searchRoots, work: 0, ticks: 0, segmentTmpdir: false }
	try {
		return readCommand(command, state, 0)
	} catch (error) {
		if (error instanceof TooLarge) return TOO_LARGE
		if (error instanceof TooSlow) return TOO_SLOW
		if (error instanceof Refused) return error.why
		throw error
	}
}

const LIMIT = 65_536
const DEADLINE_MS = 750
const MAX_DEPTH = 4
/** The most text one read may handle in all: every word built, every script and substitution read again, every here-document body. A command that expands past it (`v12="$v11;$v11"` doubled twelve times and used a hundred times) is refused, not read. */
const WORK_LIMIT = LIMIT * 16
const TOO_SLOW = 'a part that could not be checked in time (split the command)'
const TOO_LARGE = 'a part too large or too deeply nested to read (split the command)'
const STORE = 'a credential store or agent transcript folder'
/** Stands for a value nobody knows: an unset variable, `$1`, `$(...)`. At the start of a word it is read as home. */
export const UNKNOWN = ''
/** Stands for a variable explicitly cleared by `unset` or `env -u`/`-i`: unknown in direct expansion, unset in `${VAR:-default}`/`${VAR-default}`. */
const UNSET = '\uE001'
/** Tools that walk a folder tree on their own. */
const WALKERS = new Set(['rg', 'ag', 'ack', 'find', 'fd', 'tree', 'du', 'tar', 'rsync', 'locate', 'mdfind', 'zip', '7z', '7za', '7zz', 'rclone', 'restic', 'borg', 'duplicity', 'rar', 'ditto', 'pax', 'cpio', 'azcopy'])
/** Tools that walk a folder for some subcommands (`aws s3 sync ~ ...`, `docker build ~`). */
const WALKING_SUBCOMMANDS: Readonly<Record<string, readonly string[]>> = { aws: ['s3'], gsutil: ['cp', 'rsync'], gcloud: ['storage'], docker: ['build', 'buildx', 'cp'], podman: ['build', 'cp'], buildah: ['bud', 'build'], az: ['storage'], git: ['add'] }
/**
 * `-abc`: one dash and letters or digits only (`grep -r1` is `-r -1`), and one of `letters` among them. Written as two linear tests because
 * `/^-[A-Za-z]*r[A-Za-z]*$/` is quadratic on `-rrrr...r1` (a 60 KB word took 2 s).
 */
const clusterHas = (word: string, letters: string): boolean => /^-[A-Za-z0-9]+$/.test(word) && [...letters].some((letter) => word.includes(letter))
/** Tools that walk a tree with a flag, and the flags that make them do it. */
const RECURSIVE_FLAGS: Readonly<Record<string, (word: string) => boolean>> = {
	grep: (word) => clusterHas(word, 'rR') || word === '--recursive' || word === '--dereference-recursive', egrep: (word) => clusterHas(word, 'rR') || word === '--recursive', fgrep: (word) => clusterHas(word, 'rR') || word === '--recursive',
	cp: (word) => clusterHas(word, 'rRa') || word === '--recursive' || word === '--archive', scp: (word) => clusterHas(word, 'r'), diff: (word) => clusterHas(word, 'r') || word === '--recursive',
	ls: (word) => clusterHas(word, 'R') || word === '--recursive', chmod: (word) => clusterHas(word, 'R'), chown: (word) => clusterHas(word, 'R'),
}
/** Commands that run another command, and which of their one-letter options take an argument. */
const WRAPPERS: Readonly<Record<string, string>> = {
	sudo: 'ugCDhprtU', doas: 'uC', env: 'uSC', command: '', exec: 'a', xargs: 'IEnLPdsaJ', time: 'fo', nice: 'n', nohup: '', timeout: 'sk', stdbuf: 'ioe', caffeinate: 'tw',
	builtin: '', setsid: '', ionice: 'cnp', torsocks: '', torify: '', proxychains: '', proxychains4: '', unbuffer: '', arch: '', chronic: '', taskset: 'c',
}
/** Long options of those commands whose value is the next word (`sudo --user x cmd`, `timeout --signal TERM 30 cmd`). */
const WRAPPER_LONG_VALUE: Readonly<Record<string, ReadonlySet<string>>> = {
	sudo: new Set(['--user', '--group', '--host', '--prompt', '--chdir', '--close-from', '--role', '--type', '--other-user', '--command-timeout', '--login-class']),
	env: new Set(['--unset', '--chdir', '--argv0', '--block-signal', '--default-signal', '--ignore-signal']), timeout: new Set(['--signal', '--kill-after']), nice: new Set(['--adjustment']),
	xargs: new Set(['--arg-file', '--delimiter', '--max-args', '--max-chars', '--max-lines', '--max-procs', '--process-slot-var']), taskset: new Set(['--cpu-list']), stdbuf: new Set(['--input', '--output', '--error']), time: new Set(['--format', '--output']),
}
/**
 * Whether the short option `word` of a wrapper takes the NEXT word as its value: `-u x` does, `-Eu x` does (the first letter that
 * takes a value ends the cluster and takes the rest of the word, or the next word when nothing is left), `-un` does not (`n` is its value).
 */
function takesNextWord(word: string, takes: string): boolean {
	if (!/^-[A-Za-z0-9]+$/.test(word)) return false
	for (let i = 1; i < word.length; i++) if (takes.includes(word[i] ?? '')) return i === word.length - 1
	return false
}
/** Shell words that come before a command (`do grep -r ...`, `if find ...`). */
const KEYWORDS = new Set(['do', 'then', 'else', 'elif', 'if', 'while', 'until', '!', '{', '}', 'done', 'fi'])
const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'su', 'script', 'runuser'])
/** Tools whose first plain argument is a pattern, not a path. */
const PATTERN_FIRST = new Set(['grep', 'egrep', 'fgrep', 'rg', 'ag', 'ack'])

interface ReadState { readonly until: number; readonly seen: Set<string>; readonly vars: Map<string, string>; readonly cwds: readonly string[]; readonly rules: GuardRules; readonly searchRoots: boolean; readonly sink?: Sink; work: number; ticks: number; segmentTmpdir: boolean; tmpdirAssigned?: boolean }
class TooLarge extends Error {}
/** The deadline passed while reading. */
class TooSlow extends Error {}

/** Count `amount` characters (or members) of work and stop a read that has taken more than {@link WORK_LIMIT}; every few steps, stop one that has run past its deadline. */
function spend(state: ReadState, amount: number): void {
	state.work += amount
	if (state.work > WORK_LIMIT) throw new TooLarge()
	if ((++state.ticks & 255) === 0 && Date.now() > state.until) throw new TooSlow()
}

/** A command being collected for `readCommands`; the same shape as `SimpleCommand`, still being filled in. */
interface MutableCommand {
	argv: readonly string[]; via: string[]; prefix: string[]; redirects: Redirect[]; piped: boolean; grouped: boolean; procSubst: boolean; depth: number
	inside: MutableCommand[]; holds: MutableCommand[]; stdin: string[]; readsScript: boolean; legacyPsEnv: boolean; groupPiped: boolean; argProcSubstIn?: MutableCommand[]
}
/** Where `readCommands` collects. Set only for that reader. */
interface Sink { readonly out: MutableCommand[] }
/** A here-document whose body starts on the line after the one that opened it. */
interface HereDoc { readonly fd: string; readonly delim: string; readonly strip: boolean; readonly quoted: boolean; cmd?: MutableCommand }
/** An open `( ... )`, `{ ... }`, loop, `if` or `case` of one reader frame: where its commands start in the sink, whether `)` closes it, and whether it opened on a pipe's RHS. */
interface Group { readonly start: number; readonly paren: boolean; readonly piped: boolean }
/** What the reader knows about one segment besides its words, while a sink is collecting. */
interface Shape { readonly redirects: Redirect[]; readonly piped: boolean; readonly grouped: boolean; readonly procSubst: boolean; readonly inside: MutableCommand[]; readonly argProcSubstIn: MutableCommand[]; readonly docs: HereDoc[]; readonly groups: Group[] }
/** The name of the command a closed group is recorded as. */
export const GROUP = '{group}'
const shellQuote = (word: string): string => `'${word.replace(/'/g, "'\\''")}'`
/** Shells that run a program read from their standard input. */
const STDIN_SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish'])
const STDIN_PATHS = new Set(['-', '/dev/stdin', '/dev/fd/0', '/proc/self/fd/0', '/proc/thread-self/fd/0'])

export function isStdinPath(word: string | undefined): boolean {
	if (word === undefined) return false
	if (word === '-') return true
	const normalized = posix.normalize(stripFirmlink(stripOpenPrefixes(word.replace(/\/+/g, '/')))).replace(/\/+$/, '')
	return STDIN_PATHS.has(fold(normalized))
}

/** Collapse adjacent string-literal concatenations (`"a" + "b"`, `"a" & "b"`, `"a" .. "b"`, or Python `"a" f"b"`). */
export function collapseStringConcat(text: string): string {
	let current = text
	for (let pass = 0; pass < 16; pass += 1) {
		const next = current
			.replace(/["']\s*(?:[&+.]|\.\.)\s*(?:[rfbuRFBU]{1,2})?["']/g, '')
			.replace(/(?<=[^=:,([\s])["']\s*(?:[rfbuRFBU]{1,2})?["']/g, '')
		if (next === current) break
		current = next
	}
	return current
}

function ifsPattern(state: ReadState): RegExp | undefined {
	const ifs = state.vars.get('IFS')
	if (ifs === undefined || ifs === UNSET || ifs === UNKNOWN) return /[ \t\n]+/
	if (ifs === '') return undefined
	const known = ifs.replaceAll(UNKNOWN, '')
	if (known === '') return /[ \t\n]+/
	const escaped = known.slice(0, 32).replace(/[-\\^[\]]/g, '\\$&')
	return new RegExp(`[${escaped}]+`)
}

/**
 * What a shell's arguments carry: `code` when an option carried `c` (`-c`, `-lc`, `-ceo pipefail`), `stdinFlag` when `-s` was given,
 * and the first word that is not an option, past the words that `-o`, `-O` (or `+o`) and `--rcfile` take: the program text with `code`,
 * the script file without it.
 */
export function shellWords(rest: readonly string[]): { readonly code: boolean; readonly operand: string | undefined; readonly stdinFlag: boolean } {
	let code = false
	let stdinFlag = false
	let skip = 0
	for (let i = 0; i < rest.length; i++) {
		const word = rest[i] ?? ''
		if (skip > 0 && !word.startsWith('-')) { skip--; continue }
		if (word === '--') return { code, operand: rest[i + 1], stdinFlag }
		if (word === '--rcfile' || word === '--init-file') { i++; continue }
		if (word.startsWith('--')) continue
		if (/^[-+][A-Za-z]+$/.test(word)) {
			const minus = word.startsWith('-')
			for (const letter of word.slice(1)) {
				if (minus && letter === 'c') code = true
				else if (minus && letter === 's') stdinFlag = true
				else if (letter === 'o' || letter === 'O') skip++
			}
			continue
		}
		if (word.startsWith('-') || word.startsWith('+')) continue
		return { code, operand: word, stdinFlag }
	}
	return { code, operand: undefined, stdinFlag }
}

/** The program text of `bash -c '...'`, or `undefined` when no option carries `c` (or a script file comes first). */
function shellScript(rest: readonly string[]): string | undefined {
	const { code, operand } = shellWords(rest)
	return code ? operand : undefined
}

/** Splits a command into segments of words and checks each segment as soon as it ends, so assignments apply in order. */
function readCommand(text: string, state: ReadState, depth: number): string | undefined {
	if (depth > MAX_DEPTH) throw new TooLarge()
	spend(state, text.length)
	const sink = state.sink
	let words: string[] = []
	let current = ''
	let started = false
	let quote: '' | "'" | '"' = ''
	// Only while a sink collects: redirections (kept apart from the words), how the segment before this one ended, the commands
	// found inside substitutions, here-documents (opened by a segment, their bodies read after the line that holds them), and the
	// groups that are open (a group is recorded as one command when it closes, so what follows it can see what it holds).
	let redirects: Redirect[] = []
	let waiting: { readonly fd: string; readonly op: string } | undefined
	let escaped = false
	let lastEnd = ''
	const frame: MutableCommand[] = []
	let opened: HereDoc[] = []
	let groupOpen = false
	let procSubst = false
	let wordInProcSubst: MutableCommand[] = []
	let argInProcSubst: MutableCommand[] = []
	const owed: HereDoc[] = []
	const groups: Group[] = []
	let closed: { readonly start: number; readonly end: number; readonly piped: boolean } | undefined
	const pushWord = (): void => {
		if (started) {
			if (waiting === undefined) {
				words.push(current)
				if (wordInProcSubst.length > 0) argInProcSubst.push(...wordInProcSubst)
				if (
					/^TMPDIR=/.test(current) &&
					words.slice(0, -1).every((w) => /^[A-Za-z_][A-Za-z0-9_]*=/.test(w) || ['export', 'local', 'declare', 'readonly', 'typeset', 'env', 'sudo'].includes(basename(w)) || w.startsWith('-'))
				) {
					state.segmentTmpdir = true
				}
			}
			else {
				redirects.push(
					wordInProcSubst.length > 0
						? { fd: waiting.fd, op: waiting.op, target: current, procSubstIn: wordInProcSubst }
						: { fd: waiting.fd, op: waiting.op, target: current },
				)
				if (waiting.op === '<<' || waiting.op === '<<-') opened.push({ fd: waiting.fd, delim: current, strip: waiting.op === '<<-', quoted: escaped })
				waiting = undefined
			}
		}
		wordInProcSubst = []
		current = ''
		started = false
		escaped = false
	}
	const endSegment = (): string | undefined => {
		pushWord()
		// A `( ... )` that closed just before is recorded now, so the redirections written after it (`(a; b) > f`) belong to it.
		if (sink !== undefined && closed !== undefined) {
			spend(state, closed.end - closed.start)
			const groupCmd: MutableCommand = { argv: [GROUP], via: [], prefix: [], redirects: words.length === 0 ? redirects : [], piped: false, grouped: false, procSubst: words.length === 0 && procSubst, depth, inside: words.length === 0 && frame.length > 0 ? frame.splice(0) : [], holds: sink.out.slice(closed.start, closed.end), stdin: [], readsScript: false, legacyPsEnv: false, groupPiped: closed.piped }
			sink.out.push(groupCmd)
			if (words.length === 0) for (const doc of opened) doc.cmd = groupCmd
			closed = undefined
		}
		const segment = words
		const shape: Shape | undefined = sink === undefined ? undefined : { redirects, piped: lastEnd === '|', grouped: groupOpen, procSubst, inside: frame.length > 0 ? frame.splice(0) : [], argProcSubstIn: argInProcSubst, docs: opened, groups }
		state.segmentTmpdir = false
		if (words.length > 0) groupOpen = false
		procSubst = false
		owed.push(...opened)
		words = []
		redirects = []
		argInProcSubst = []
		opened = []
		waiting = undefined
		return segment.length === 0 ? undefined : readSegment(segment, state, depth, shape)
	}
	const add = (value: string): void => {
		spend(state, value.length)
		current += value
		started = true
		if (current.length > LIMIT * 2) throw new TooLarge()
	}
	for (let i = 0; i < text.length; i++) {
		if ((++state.ticks & 255) === 0 && Date.now() > state.until) throw new TooSlow()
		const c = text[i] ?? ''
		if (quote === "'") { if (c === "'") quote = ''; else add(c); continue }
		if (quote === '' && c === '$' && text[i + 1] === "'") {
			const [value, end] = readAnsiCQuote(text, i + 2, state)
			started = true
			escaped = true
			add(value)
			i = end
			continue
		}
		if (quote === '' && c === '$' && text[i + 1] === '"') {
			quote = '"'
			started = true
			escaped = true
			i++
			continue
		}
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
			const isAssignRhs =
				/^[A-Za-z_][A-Za-z0-9_]*=/.test(current) &&
				words.every((w) => /^[A-Za-z_][A-Za-z0-9_]*=/.test(w) || ['export', 'local', 'declare', 'readonly', 'typeset'].includes(basename(w)) || w.startsWith('-'))
			const splitter = quote === '' && waiting === undefined && !isAssignRhs ? ifsPattern(state) : undefined
			if (splitter?.test(value)) {
				const parts = value.split(splitter)
				for (let k = 0; k < parts.length - 1; k++) {
					const part = parts[k] ?? ''
					if (part !== '') add(part)
					pushWord()
				}
				const tail = parts[parts.length - 1] ?? ''
				if (tail !== '') add(tail)
			} else {
				add(value)
			}
			i = end
			continue
		}
		if (quote === '"') { if (c === '"') quote = ''; else add(c); continue }
		if (c === "'" || c === '"') { quote = c; started = true; escaped = true; continue }
		if (sink !== undefined && (c === '<' || c === '>' || (c === '&' && text[i + 1] === '>'))) {
			// `<(cmd)` and `>(cmd)` run the command and stand for a path.
			if (c !== '&' && text[i + 1] === '(') {
				const before = frame.length
				const [value, end] = parenSubstitution(text, i + 1, state, depth, frame)
				if (c === '<') wordInProcSubst.push(...frame.slice(before))
				add(value)
				procSubst = true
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
				// A bracket opens a group, and its closing bracket closes the last one a bracket opened (a `)` after a `case` pattern closes nothing).
				if (c === '(') groups.push({ start: sink.out.length, paren: true, piped: empty && lastEnd === '|' })
				else if (c === ')' && groups.length > 0 && groups[groups.length - 1]?.paren === true) {
					const group = groups.pop()
					if (group !== undefined) closed = { start: group.start, end: sink.out.length, piped: group.piped }
				}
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
	const envTmpdir = (): string | undefined => {
		const raw = process.env['TMPDIR']
		return raw !== undefined && raw !== '' ? raw : undefined
	}
	const lookup = (name: string): string => {
		const bound = state.vars.get(name)
		if (bound !== undefined) return bound === UNSET ? UNKNOWN : bound
		if (name === 'HOME') return state.rules.home
		if (name === 'PWD') return state.cwds[0] ?? UNKNOWN
		if (name === 'TMPDIR') return envTmpdir() ?? UNKNOWN
		return UNKNOWN
	}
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
		// `${VAR%/}`: strip a trailing slash when VAR is known (common with `${TMPDIR%/}/...`).
		const trimSlash = /^([A-Za-z_][A-Za-z0-9_]*)%\/$/.exec(inner)
		if (trimSlash?.[1] !== undefined) {
			const val = lookup(trimSlash[1])
			return [val === UNKNOWN ? UNKNOWN : val.endsWith('/') ? val.slice(0, -1) : val, last]
		}
		// `${X:-default}` and friends: X when it is known, else the default when it is plain text.
		const fallback = /^([A-Za-z_][A-Za-z0-9_]*)(:?)[-=]([^$`]*)$/.exec(inner)
		if (fallback?.[1] !== undefined) {
			const varName = fallback[1]
			const colon = fallback[2] === ':'
			const raw = state.vars.get(varName) ?? (varName === 'HOME' ? state.rules.home : varName === 'PWD' ? (state.cwds[0] ?? UNKNOWN) : varName === 'TMPDIR' ? envTmpdir() : undefined)
			const known = raw === UNSET || (colon && raw === '') ? undefined : raw
			return [known ?? fallback[3] ?? UNKNOWN, last]
		}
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
	// `$(pwd)` is the working folder (the path rules keep it unknown, which they read as home).
	const pwdVar = state.vars.get('PWD')
	let value = state.sink !== undefined && inner.trim() === 'pwd' && state.cwds[0] !== undefined && pwdVar !== UNKNOWN && pwdVar !== UNSET ? state.cwds[0] : UNKNOWN
	const outerSegmentTmpdir = state.segmentTmpdir
	const varsBefore = state.sink === undefined && value === UNKNOWN && /\bmktemp\b/.test(inner) ? new Map(state.vars) : undefined
	const innerState: ReadState = { ...state, vars: new Map(state.vars), segmentTmpdir: false, tmpdirAssigned: false }
	state.segmentTmpdir = false
	try {
		const why = readCommand(inner, innerState, depth + 1)
		if (why !== undefined) throw new Refused(why)
	} finally {
		state.work = innerState.work
		state.ticks = innerState.ticks
		state.segmentTmpdir = outerSegmentTmpdir
	}
	let found: MutableCommand[] | undefined
	if (state.sink !== undefined) {
		found = state.sink.out.slice(before)
		spend(state, found.length)
		for (const command of found) frame.push(command)
	} else if (varsBefore !== undefined) {
		const localSink: Sink = { out: [] }
		const cloneState: ReadState = { ...state, sink: localSink, vars: varsBefore, segmentTmpdir: false }
		readCommand(inner, cloneState, depth + 1)
		state.work = cloneState.work
		state.ticks = cloneState.ticks
		found = localSink.out
	}
	if (found !== undefined) {
		const mkCmd = found[0]
		if (value === UNKNOWN && found.length === 1 && mkCmd !== undefined && basename(mkCmd.argv[0] ?? '') === 'mktemp' && mkCmd.via.length === 0 && mkCmd.prefix.length === 0 && mkCmd.redirects.length === 0 && mkCmd.inside.length === 0) {
			const mkArgs = mkCmd.argv.slice(1)
			const rawEnvTmp = process.env['TMPDIR']
			const hasEnvTmp = rawEnvTmp !== undefined && rawEnvTmp !== ''
			const sysTmp = (hasEnvTmp ? rawEnvTmp : tmpdir()).replace(/\/+$/, '')
			const homes = new Set([...state.rules.homes, fold(state.rules.home), fold(canonical(state.rules.home))])
			const tempRoots = [...new Set([sysTmp, '/tmp', '/private/tmp'].map((root) => fold(canonical(root))))]
			const isTempPath = (p: string): boolean => {
				if (p.includes(UNKNOWN) || !isAbsolute(p) || HAS_PARENT_SEGMENT.test(p)) return false
				if (refuseFile(p, state.cwds, state.rules) !== undefined) return false
				const real = fold(canonical(p))
				return tempRoots.some(
					(root) => real !== root && isWithin(real, root) && ![...homes].some((h) => isWithin(h, root) && isWithin(real, h)),
				)
			}
			const customTmpdir = innerState.vars.get('TMPDIR') !== undefined || outerSegmentTmpdir || innerState.tmpdirAssigned === true
			let flagsOk = !customTmpdir
			let hasT = false
			const operands: string[] = []
			for (let idx = 0; idx < mkArgs.length; idx++) {
				const arg = mkArgs[idx] ?? ''
				if (arg === '--') { operands.push(...mkArgs.slice(idx + 1)); break }
				if (arg.startsWith('-') && arg.length > 1) {
					if (arg === '--directory' || arg === '--quiet' || arg === '--dry-run' || /^-[dqu]+$/.test(arg)) continue
					if (/^-[dqu]*t$/.test(arg)) { hasT = true; continue }
					flagsOk = false
					break
				}
				operands.push(arg)
			}
			const operandsOk = operands.length === 0
				? hasEnvTmp
				: operands.length > 1
					? false
					: hasT
						? hasEnvTmp && operands.every((a) => !a.includes(UNKNOWN) && !a.includes('/') && a !== '.' && a !== '..' && refuseFile(join(sysTmp, `${a}.XXXXXX`), state.cwds, state.rules) === undefined)
						: operands.every((a) => isTempPath(a))
			if (flagsOk && operandsOk) {
				value = !hasT && operands[0] !== undefined ? operands[0] : join(sysTmp, 'mktemp')
			}
		}
	}
	return [value, end]
}

const ANSI_C_ESCAPES: Readonly<Record<string, string>> = {
	a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v',
	"'": "'", '"': '"', '\\': '\\', '?': '?',
}

/** Decode bash/zsh ANSI-C `$'...'` starting after `$'`; returns `[decoded, endIndex]`. */
function readAnsiCQuote(text: string, from: number, state: ReadState): [string, number] {
	let out = ''
	let truncated = false
	const emit = (ch: string): void => {
		spend(state, ch.length)
		if (!truncated) {
			out += ch
			if (out.length > LIMIT * 2) throw new TooLarge()
		}
	}
	const emitCode = (cp: number): void => {
		if (cp === 0) { truncated = true; return }
		if (cp >= 0 && cp <= 0x10ffff) emit(String.fromCodePoint(cp))
	}
	for (let j = from; j < text.length; j++) {
		if ((++state.ticks & 255) === 0 && Date.now() > state.until) throw new TooSlow()
		const c = text[j] ?? ''
		if (c === "'") return [out, j]
		if (c !== '\\') { emit(c); continue }
		const next = text[j + 1]
		if (next === undefined) { emit('\\'); return [out, text.length] }
		if (Object.hasOwn(ANSI_C_ESCAPES, next)) {
			emit(ANSI_C_ESCAPES[next] ?? next)
			j++
			continue
		}
		if (next === 'x') {
			const hex = /^[0-9a-fA-F]{1,2}/.exec(text.slice(j + 2, j + 4))?.[0]
			if (hex !== undefined) { emitCode(Number.parseInt(hex, 16)); j += 1 + hex.length; continue }
		} else if (next === 'u') {
			const hex = /^[0-9a-fA-F]{1,4}/.exec(text.slice(j + 2, j + 6))?.[0]
			if (hex !== undefined) { emitCode(Number.parseInt(hex, 16)); j += 1 + hex.length; continue }
		} else if (next === 'U') {
			const hex = /^[0-9a-fA-F]{1,8}/.exec(text.slice(j + 2, j + 10))?.[0]
			if (hex !== undefined) { emitCode(Number.parseInt(hex, 16)); j += 1 + hex.length; continue }
		} else if (next >= '0' && next <= '7') {
			const oct = /^[0-7]{1,3}/.exec(text.slice(j + 1, j + 4))?.[0]
			if (oct !== undefined) { emitCode(Number.parseInt(oct, 8) & 0xff); j += oct.length; continue }
		} else if (next === 'c') {
			const ctrl = text[j + 2]
			if (ctrl === '\\' && text[j + 3] === '\\') { emitCode(0x1c); j += 3; continue }
			if (ctrl !== undefined) { emitCode(ctrl.toUpperCase().charCodeAt(0) ^ 0x40); j += 2; continue }
		}
		emit(`\\${next}`)
		j++
	}
	return [out, text.length]
}

/**
 * The index of the `)` that closes the `(` at `open`, or the end of the text when none does. Read with the shell's own
 * quoting: a `)` inside `'...'`, `"..."`, backquotes, after a backslash, in a comment or ending a `case` pattern does not close it
 * (counting raw brackets let `"$(printf ')'; cmd)"` hide `cmd`), and `$(...)` inside double quotes nests.
 */
function closingParen(text: string, open: number, state: ReadState, nest: number): number {
	if (nest > 32) throw new TooLarge()
	let level = 0
	const cases: number[] = []
	let wordStart = true
	for (let i = open; i < text.length; i++) {
		if ((++state.ticks & 255) === 0 && Date.now() > state.until) throw new TooSlow()
		const c = text[i] ?? ''
		if (c === '$' && text[i + 1] === "'") { i = readAnsiCQuote(text, i + 2, state)[1]; wordStart = false; continue }
		if (c === "'") { const end = text.indexOf("'", i + 1); i = end < 0 ? text.length : end; wordStart = false; continue }
		if (c === '\\') { i++; wordStart = false; continue }
		if (c === '"') { i = closingQuote(text, i + 1, state, nest); wordStart = false; continue }
		if (c === '`') { const end = text.indexOf('`', i + 1); i = end < 0 ? text.length : end; wordStart = false; continue }
		if (c === '#' && wordStart) { const end = text.indexOf('\n', i); i = end < 0 ? text.length : end - 1; continue }
		if (c === '(') { level++; wordStart = true; continue }
		if (c === ')') {
			// The `)` after a `case` pattern ends the pattern; one that closes a bracket opened since the `case` is a bracket.
			if (cases.length > 0 && cases[cases.length - 1] === level) { wordStart = true; continue }
			if (--level === 0) return i
			wordStart = true
			continue
		}
		if (wordStart && /[A-Za-z]/.test(c)) {
			let end = i
			while (end < text.length && /[A-Za-z0-9_]/.test(text[end] ?? '')) end++
			const word = text.slice(i, end)
			if (word === 'case' && /\s/.test(text[end] ?? '')) cases.push(level)
			else if (word === 'esac') cases.pop()
			i = end - 1
			wordStart = false
			continue
		}
		wordStart = /[\s;&|]/.test(c)
	}
	return text.length
}

/** The index of the `"` that closes the double quote begun just before `from`; a `$(...)` inside it is skipped as a whole. */
function closingQuote(text: string, from: number, state: ReadState, nest: number): number {
	for (let i = from; i < text.length; i++) {
		if ((++state.ticks & 255) === 0 && Date.now() > state.until) throw new TooSlow()
		const c = text[i]
		if (c === '\\') i++
		else if (c === '"') return i
		else if (c === '`') { const end = text.indexOf('`', i + 1); i = end < 0 ? text.length : end }
		else if (c === '$' && text[i + 1] === '(') i = closingParen(text, i + 1, state, nest + 1)
	}
	return text.length
}

/** `(...)` opened at `open`, up to its closing bracket, read as a command: `$(...)`, `<(...)` and `>(...)`. */
function parenSubstitution(text: string, open: number, state: ReadState, depth: number, frame: MutableCommand[]): [string, number] {
	const end = closingParen(text, open, state, 0)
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
 * `$(...)` and backquotes (the commands found there are the owner's `inside`).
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
		spend(state, body.length)
		if (doc.fd === '' || doc.fd === '0') doc.cmd?.stdin.push(body)
		const sink = state.sink
		if (doc.cmd?.readsScript === true) {
			const before = sink?.out.length ?? 0
			readCommand(body, state, depth + 1)
			if (sink !== undefined) for (const found of sink.out.slice(before)) doc.cmd.holds.push(found)
		} else if (!doc.quoted) {
			const found: MutableCommand[] = []
			for (let i = 0; i < body.length; i++) {
				const c = body[i]
				if (c === '\\') i++
				else if (c === '$' || c === '`') i = expand(body, i, state, depth, found)[1]
			}
			if (doc.cmd !== undefined) for (const command of found) doc.cmd.inside.push(command)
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
	const wrapperSaved = new Map<string, string | undefined>()
	const setWrapperVar = (key: string, val: string): void => {
		if (key === 'TMPDIR') state.tmpdirAssigned = true
		if (!wrapperSaved.has(key)) wrapperSaved.set(key, state.vars.get(key))
		state.vars.set(key, val)
	}
	const clearWrapperEnv = (): void => {
		for (const key of state.vars.keys()) {
			if (key === 'PWD' && state.vars.get('PWD') === UNKNOWN) continue
			setWrapperVar(key, UNSET)
		}
		setWrapperVar('TMPDIR', UNSET)
		setWrapperVar('HOME', UNSET)
	}
	const assign = (word: string, scoped: boolean): boolean => {
		const m = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(word)
		if (m?.[1] === undefined) return false
		if (m[1] === 'TMPDIR') state.tmpdirAssigned = true
		if (scoped) setWrapperVar(m[1], m[2] ?? '')
		else {
			wrapperSaved.delete(m[1])
			state.vars.set(m[1], m[2] ?? '')
		}
		return true
	}
	let prefixEnd = 0
	while (prefixEnd < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[prefixEnd] ?? '')) prefixEnd++
	const scopedPrefix = prefixEnd < words.length
	try {
	while (at < prefixEnd && assign(words[at] ?? '', scopedPrefix)) at++
	if (['export', 'local', 'declare', 'readonly', 'typeset'].includes(words[at] ?? '')) {
		for (const word of words.slice(at + 1)) assign(word, false)
	}
	const keywordsAt = at
	while (KEYWORDS.has(words[at] ?? '')) at++
	// With a sink: a group that these words open is remembered, and one they close is recorded as a command (below).
	const closedGroups: Group[] = []
	if (state.sink !== undefined && shape !== undefined) {
		for (let ki = keywordsAt; ki < at; ki++) {
			const keyword = words[ki]
			if (keyword === '{' || keyword === 'if' || keyword === 'while' || keyword === 'until') {
				shape.groups.push({ start: state.sink.out.length, paren: false, piped: ki === keywordsAt && shape.piped })
			} else if ((keyword === '}' || keyword === 'done' || keyword === 'fi') && shape.groups[shape.groups.length - 1]?.paren === false) {
				const popped = shape.groups.pop()
				if (popped !== undefined) closedGroups.push(popped)
			}
		}
		const head = words[at]
		if (head === 'for' || head === 'case' || head === 'select') {
			shape.groups.push({ start: state.sink.out.length, paren: false, piped: at === keywordsAt && shape.piped })
		} else if (head === 'esac' && shape.groups[shape.groups.length - 1]?.paren === false) {
			const popped = shape.groups.pop()
			if (popped !== undefined) closedGroups.push(popped)
		}
	}
	if (words[at] === 'function' && words[at + 2] === '{') {
		if (state.sink !== undefined && shape !== undefined) {
			shape.groups.push({ start: state.sink.out.length, paren: false, piped: at === keywordsAt && shape.piped })
		}
		at += 3
	}
	const postPrefixStart = at
	let postPrefixEnd = postPrefixStart
	if (at > prefixEnd) {
		while (postPrefixEnd < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[postPrefixEnd] ?? '')) postPrefixEnd++
		const postScoped = postPrefixEnd < words.length
		for (let k = postPrefixStart; k < postPrefixEnd; k++) assign(words[k] ?? '', postScoped)
		if (postScoped) at = postPrefixEnd
		if (['export', 'local', 'declare', 'readonly', 'typeset'].includes(words[at] ?? '')) {
			for (const word of words.slice(at + 1)) assign(word, false)
		}
	}
	const assignPrefix = [
		...(prefixEnd > 0 && prefixEnd < words.length ? words.slice(0, prefixEnd) : []),
		...(postPrefixEnd > postPrefixStart && postPrefixEnd < words.length ? words.slice(postPrefixStart, postPrefixEnd) : []),
	]
	if (words[at] === 'for' && words[at + 2] === 'in' && words[at + 1] !== undefined) state.vars.set(words[at + 1] ?? '', UNKNOWN)
	if (words[at] === 'read') for (const word of words.slice(at + 1)) if (/^[A-Za-z_]\w*$/.test(word)) state.vars.set(word, UNKNOWN)
	// Wrappers: skip their options (and the arguments of those that take one) to find the command they run.
	let recursive = false
	let pattern = -1
	const via: string[] = []
	let readsScript = false
	const first = at
	// The commands that a script this command runs (`bash -c '...'`, `eval`, `env -S`, `watch`) holds, with a sink.
	const held: MutableCommand[] = []
	const readHeld = (text: string): string | undefined => {
		const before = state.sink?.out.length ?? 0
		const why = readCommand(text, state, depth + 1)
		if (state.sink !== undefined) for (const found of state.sink.out.slice(before)) held.push(found)
		return why
	}
	for (;;) {
		// The tool name is compared the way the volume compares names (`CURL` runs curl).
		const name = fold(basename(words[at] ?? ''))
		const takes = WRAPPERS[name]
		if (takes !== undefined) {
			via.push(name)
			at++
			let cpuList = false
			const longValue = WRAPPER_LONG_VALUE[name]
			while (at < words.length) {
				const word = words[at] ?? ''
				if (name === 'env') {
					const runEnvSplit = (attached: string | undefined): string | undefined => {
						const outerPrefix = [...assignPrefix, ...words.slice(first, at)]
						const outerVia = [...via]
						const line = [attached ?? words[at + 1] ?? '', ...words.slice(at + (attached === undefined ? 2 : 1)).map(shellQuote)].join(' ')
						const beforeSink = state.sink?.out.length ?? 0
						const why = readCommand(`env ${line}`, state, depth + 1)
						if (why !== undefined) return why
						if (state.sink !== undefined) {
							const children = state.sink.out.slice(beforeSink)
							for (const child of children) {
								held.push(child)
								child.prefix = [...outerPrefix, ...child.prefix]
								child.via = [...outerVia, ...child.via]
								if (child.depth === depth + 1) child.depth = depth
							}
							if (shape !== undefined) {
								const top = children.filter((child) => child.depth === depth)
								const firstTop = top[0]
								const lastTop = top.at(-1)
								if (firstTop !== undefined) {
									if (shape.piped) firstTop.piped = true
									if (shape.grouped || words[0] === '{') firstTop.grouped = true
									if (shape.procSubst) firstTop.procSubst = true
									if (shape.inside.length > 0) firstTop.inside = [...shape.inside, ...firstTop.inside]
								}
								if (lastTop !== undefined) {
									if (shape.redirects.length > 0) lastTop.redirects = [...lastTop.redirects, ...shape.redirects]
									if (shape.argProcSubstIn.length > 0) {
										lastTop.argProcSubstIn = [...(lastTop.argProcSubstIn ?? []), ...shape.argProcSubstIn]
									}
									for (const doc of shape.docs) doc.cmd = lastTop
									if (lastTop.readsScript) {
										for (const redirect of shape.redirects) {
											if (redirect.op === '<<<') {
												const beforeHere = state.sink.out.length
												const hereWhy = readCommand(redirect.target, state, depth + 1)
												if (hereWhy !== undefined) return hereWhy
												for (const child of state.sink.out.slice(beforeHere)) lastTop.holds.push(child)
											}
										}
									}
								}
							}
						}
						at = words.length
						return undefined
					}
					if (word === '--split-string' || word.startsWith('--split-string=')) {
						const why = runEnvSplit(word.startsWith('--split-string=') ? word.slice('--split-string='.length) : undefined)
						if (why !== undefined) return why
						break
					}
					if (word === '-' || word === '--ignore-environment') {
						clearWrapperEnv()
						at++
						continue
					}
					if (word === '--unset' || word.startsWith('--unset=')) {
						const targetVar = word.startsWith('--unset=') ? word.slice('--unset='.length) : words[at + 1]
						if (targetVar !== undefined && /^[A-Za-z_]\w*$/.test(targetVar)) setWrapperVar(targetVar, UNSET)
						at += word.startsWith('--unset=') ? 1 : 2
						continue
					}
					if (word === '--chdir' || word.startsWith('--chdir=')) {
						setWrapperVar('PWD', UNKNOWN)
						at += word.startsWith('--chdir=') ? 1 : 2
						continue
					}
					if (/^-[A-Za-z0-9]/.test(word) && !word.startsWith('--')) {
						let step = 1
						let splitWhy: string | undefined
						let didSplit = false
						for (let k = 1; k < word.length; k++) {
							const letter = word[k] ?? ''
							if (letter === 'i') clearWrapperEnv()
							else if (letter === 'S') {
								const rest = word.slice(k + 1)
								splitWhy = runEnvSplit(rest !== '' ? rest : undefined)
								didSplit = true
								break
							} else if (letter === 'u') {
								const rest = word.slice(k + 1)
								const targetVar = rest !== '' ? rest : words[at + 1]
								if (targetVar !== undefined && /^[A-Za-z_]\w*$/.test(targetVar)) setWrapperVar(targetVar, UNSET)
								if (rest === '') step = 2
								break
							} else if (letter === 'C') {
								setWrapperVar('PWD', UNKNOWN)
								if (k === word.length - 1) step = 2
								break
							}
						}
						if (splitWhy !== undefined) return splitWhy
						if (didSplit) break
						at += step
						continue
					}
				}
				if (name === 'sudo' && (/^-[A-Za-z0-9]*D/.test(word) || word === '--chdir' || word.startsWith('--chdir='))) {
					setWrapperVar('PWD', UNKNOWN)
				}
				if (takesNextWord(word, takes)) { cpuList ||= word === '-c'; at += 2 }
				else if (longValue?.has(word) === true) { cpuList ||= word === '--cpu-list'; at += 2 }
				else if (word.startsWith('-') || (name !== 'taskset' && (/^\d+(?:\.\d+)?[smhd]?$/.test(word) || /^[A-Za-z_]\w*=/.test(word)))) {
					if (name !== 'taskset') {
						const m = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(word)
						if (m?.[1] !== undefined) setWrapperVar(m[1], m[2] ?? '')
					}
					cpuList ||= word.startsWith('--cpu-list=')
					at++
				}
				else break
			}
			// taskset takes a CPU mask before the command unless it was given a list with -c.
			if (name === 'taskset' && !cpuList) at++
			continue
		}
		if (SHELLS.has(name) || name === 'eval' || name === 'watch') {
			const rest = words.slice(at + 1)
			const flag = rest.findIndex((word) => clusterHas(word, 'c'))
			const parsedShell = shellWords(rest)
			// `eval` joins every word it is given, options of the command included; `watch` joins what follows its own options.
			let script: string | undefined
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
			} else script = shellScript(rest) ?? (flag < 0 ? undefined : words.slice(at + flag + 2).find((word) => !word.startsWith('-')))
			// A shell with no `-c` and no script file reads its program from standard input (`bash`, `bash -s`, `bash -`, `bash /dev/stdin`).
			readsScript =
				STDIN_SHELLS.has(name) &&
				!parsedShell.code &&
				flag < 0 &&
				(parsedShell.stdinFlag || parsedShell.operand === undefined || isStdinPath(parsedShell.operand))
			if (script !== undefined) {
				const why = readHeld(script)
				if (why !== undefined) return why
			}
			break
		}
		if (name === 'source' || name === '.') {
			const operand = words.slice(at + 1).find((word) => word !== '--')
			readsScript = isStdinPath(operand)
			break
		}
		if (name === 'cd' || name === 'pushd' || name === 'popd') {
			wrapperSaved.delete('PWD')
			state.vars.set('PWD', UNKNOWN)
		}
		if (name === 'unset') {
			for (const word of words.slice(at + 1)) {
				if (/^[A-Za-z_]\w*$/.test(word)) {
					wrapperSaved.delete(word)
					state.vars.set(word, UNSET)
				}
			}
		}
		if (WALKERS.has(name)) recursive = true
		const sub = WALKING_SUBCOMMANDS[name]
		if (sub?.includes(words.slice(at + 1).find((word) => !word.startsWith('-')) ?? '') === true) recursive = true
		if ((name === 'grep' || name === 'egrep' || name === 'fgrep') && words.some((word, i) => word === '--directories=recurse' || (word === 'recurse' && words[i - 1] === '-d'))) recursive = true
		const flags = RECURSIVE_FLAGS[name]
		if (flags !== undefined && words.slice(at + 1).some((word) => flags(word))) recursive = true
		if (PATTERN_FIRST.has(name) && !words.slice(at + 1).some((word) => /^-(?:e|f|-regexp|-file)/.test(word))) {
			pattern = words.findIndex((word, i) => i > at && !word.startsWith('-'))
		}
		break
	}
	if (state.sink !== undefined && shape !== undefined) {
		// `esac` is a word the keyword list does not skip, but it only closes the `case`.
		const rawArgv = at === 0 && closedGroups.length === 0 ? words : words.slice(at + (closedGroups.length > 0 && words[at] === 'esac' ? 1 : 0))
		const argv = rawArgv.length > 0 ? rawArgv : via.includes('xargs') ? ['echo'] : []
		if (argv.length > 0) {
			const cmdPrefix = assignPrefix.length === 0 && first === at ? [] : [...assignPrefix, ...words.slice(first, at)]
			const command: MutableCommand = {
				argv, via, prefix: cmdPrefix, redirects: shape.redirects, piped: shape.piped, grouped: shape.grouped || words[0] === '{', procSubst: shape.procSubst, depth,
				inside: shape.inside, holds: held, stdin: [], readsScript,
				legacyPsEnv: state.vars.size > 0 && (/^legacy$/i.test(state.vars.get('COMMAND_MODE') ?? '') || /^bsd$/i.test(state.vars.get('PS_PERSONALITY') ?? '')),
				groupPiped: false,
				...(shape.argProcSubstIn.length > 0 ? { argProcSubstIn: shape.argProcSubstIn } : {}),
			}
			state.sink.out.push(command)
			for (const doc of shape.docs) doc.cmd = command
			if (readsScript) for (const redirect of shape.redirects) if (redirect.op === '<<<') readHeld(redirect.target)
		} else if (closedGroups.length > 0) {
			// `done`, `fi`, `}` and `esac` end a group: it is one command that holds what was inside, and takes the redirections written after it.
			let lastGroup: MutableCommand | undefined
			for (let i = 0; i < closedGroups.length; i += 1) {
				const closedGroup = closedGroups[i]
				if (closedGroup === undefined) continue
				spend(state, state.sink.out.length - closedGroup.start)
				const outer = i === closedGroups.length - 1
				lastGroup = { argv: [GROUP], via: [], prefix: [], redirects: shape.redirects, piped: false, grouped: false, procSubst: outer && shape.procSubst, depth, inside: outer ? shape.inside : [], holds: state.sink.out.slice(closedGroup.start), stdin: [], readsScript: false, legacyPsEnv: false, groupPiped: closedGroup.piped }
				state.sink.out.push(lastGroup)
			}
			if (lastGroup !== undefined) for (const doc of shape.docs) doc.cmd = lastGroup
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
	} finally {
		for (const [key, prior] of wrapperSaved) {
			if (prior === undefined) state.vars.delete(key)
			else state.vars.set(key, prior)
		}
	}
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
	const rest = fold(path.slice(slash + 1)).split('/').filter((part) => part !== '' && part !== '.')
	const bases = resolveCandidates(folder, cwds, rules)
	const roots = [...rules.subpaths, ...rules.files, ...(rules.volumeIds !== false ? [VOLUME_ID_ROOT] : [])]
	const matchAgainst = (candidates: readonly string[], segments: readonly string[]): string | undefined => {
		for (const base of candidates) {
			// `/.vol` is matched like a store: `/.v?l/1/2` and `/.v*` name it for the shell.
			for (const root of roots) {
				if (Date.now() > state.until) return TOO_SLOW
				if (root !== VOLUME_ID_ROOT && rules.allow.some((entry) => isWithin(root, entry))) continue
				if (root === base) {
					if (segments.length === 0) return root === VOLUME_ID_ROOT ? VOLUME_ID : STORE
					continue
				}
				if (!isWithin(root, base)) continue
				const below = root.slice(base.endsWith(sep) ? base.length : base.length + 1).split(sep)
				let matched = true
				let reaches = false
				for (const [i, part] of segments.entries()) {
					if (part === '**' || i >= below.length) { reaches = true; break }
					if (part.includes(UNKNOWN)) {
						const prefix = part.slice(0, part.indexOf(UNKNOWN))
						if (prefix !== '' && !/[*?[{]/.test(prefix) && !(below[i] ?? '').startsWith(prefix) && !segments.slice(i + 1).some((seg) => seg === '..' || seg.includes(UNKNOWN))) {
							matched = false
							break
						}
						reaches = true
						break
					}
					if (!segmentMatches(part, below[i] ?? '')) { matched = false; break }
				}
				if (!matched) continue
				if (reaches || segments.length === below.length || recursive) return root === VOLUME_ID_ROOT ? VOLUME_ID : STORE
			}
		}
		return undefined
	}
	const directMatch = matchAgainst(bases, rest)
	if (directMatch !== undefined) return directMatch
	if (rest.includes('..')) {
		const collapsed: string[] = []
		let ups = 0
		for (const part of rest) {
			if (part === '..') {
				if (collapsed.length > 0) {
					const popped = collapsed.pop()
					if (popped === '**' || popped?.includes(UNKNOWN) === true) ups++
				} else {
					ups++
				}
			} else {
				collapsed.push(part)
			}
		}
		const upBases = new Set<string>(bases)
		for (const base of bases) {
			let cur = base
			for (let i = 0; i < ups; i++) {
				const parent = dirname(cur)
				if (parent === cur) break
				upBases.add(parent)
				cur = parent
			}
		}
		const baseList = [...upBases]
		const collapsedMatch = matchAgainst(baseList, collapsed)
		if (collapsedMatch !== undefined) return collapsedMatch
		if (collapsed.some((seg) => seg === '**' || seg.includes(UNKNOWN))) {
			const lastUp = rest.lastIndexOf('..')
			const tail = rest.slice(lastUp + 1)
			const tailMatch = matchAgainst(baseList, tail)
			if (tailMatch !== undefined) return tailMatch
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
export function globMatch(pattern: string, name: string): boolean {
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
export interface Redirect { readonly fd: string; readonly op: string; readonly target: string; readonly procSubstIn?: readonly SimpleCommand[] }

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
	/** Something in this command's words or input is a `<(...)` or `>(...)` substitution. */
	readonly procSubst: boolean
	/** The commands read inside `$(...)`, backquotes and `<(...)` in this command's words (and here-document). */
	readonly inside: readonly SimpleCommand[]
	/** The commands this one runs from a script it was given (`bash -c '...'`, `eval`, `env -S`, `watch`, a here-string for a shell), or, for a group (`{group}`), every command in it. */
	readonly holds: readonly SimpleCommand[]
	/** The bodies of the here-documents fed to it. */
	readonly stdin: readonly string[]
	/** Whether `COMMAND_MODE=legacy` or `PS_PERSONALITY=bsd` is active in shell variables when this command runs. */
	readonly legacyPsEnv?: boolean
	/** For a `{group}` command, whether the group itself was opened directly on the right-hand side of a pipe. */
	readonly groupPiped?: boolean
	/** Commands inside `<(...)` passed as word operands to this command (excluding redirections). */
	readonly argProcSubstIn?: readonly SimpleCommand[]
}

/**
 * Every simple command in `command`, in the order the reader meets them, or `undefined` when the command exceeds the
 * 64 KiB cap, is nested too deeply, a word is too long, or the read takes more than a few hundred milliseconds or more
 * than 16 times the 64 KiB cap in all (the caller decides what that means; the path rules refuse). `deadlineMs` is for tests.
 */
export function readCommands(command: string, rules: GuardRules, cwds: readonly string[], deadlineMs = DEADLINE_MS): readonly SimpleCommand[] | undefined {
	if (command.length > LIMIT) return undefined
	const sink: Sink = { out: [] }
	const state: ReadState = { until: Date.now() + deadlineMs, seen: new Set(), vars: new Map(), cwds, rules, searchRoots: false, sink, work: 0, ticks: 0, segmentTmpdir: false }
	try {
		readCommand(command, state, 0)
		return sink.out
	} catch (error) {
		if (error instanceof TooLarge || error instanceof TooSlow) return undefined
		throw error
	}
}
