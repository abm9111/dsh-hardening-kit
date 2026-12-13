/**
 * The download route (config `downloadRoute`, off by default): a command that downloads a file or clones a repository
 * straight to disk is refused in every permission mode, with the owner's message naming the scanned route to use instead.
 * It exists because Full access runs commands unconfined, so nothing else stops `curl -o` there.
 *
 * This is a text tripwire, not a network control. The command is read the way rule 2 reads it (`readCommands` in
 * `paths.ts`: quotes, escapes, variables, `$(...)`, `bash -c`, `eval`, here-documents a shell reads), every simple command
 * is judged by the tool it runs, and what the text only mentions (`grep "git clone" README.md`, `echo curl -o`, a
 * here-document that writes a README) is not a command. A command built at run time, a script's own text, another
 * machine's shell and any tool the list does not name are not seen. No code here opens a socket or touches a file.
 */
import { tmpdir } from 'node:os'
import { basename, isAbsolute } from 'node:path'
import { canonical, fold, GROUP, isWithin, readCommands, refuseFile, resolveCandidates, shellWords, UNKNOWN, type GuardRules, type Redirect, type SimpleCommand } from './paths.ts'

export interface DownloadRoute {
	/** Shown in every refusal: what to do instead (the owner's words). */
	readonly message: string
	/** The tools the rule reads, from {@link DOWNLOAD_COMMANDS}. */
	readonly commands: readonly string[]
}
export interface DownloadHit {
	/** What was found, starting with the tool in backticks. */
	readonly what: string
}

/** Every tool the rule can read; the default set, and the only names `commands` may use. `pip` also covers `python -m pip` and `uv pip`. */
export const DOWNLOAD_COMMANDS: readonly string[] = ['curl', 'wget', 'git', 'gh', 'pip', 'npm', 'aria2c', 'axel', 'svn', 'hg', 'scp', 'rsync', 'sftp', 'python', 'node', 'ruby', 'perl']

const SUB_KEYS = new Set(['message', 'commands'])

/** Validate the `downloadRoute` value of the plugin row. Absent is off; anything else that is not exactly right throws (an empty value too), so a typo cannot leave the rule silently off or weakened. */
export function parseDownloadRoute(raw: unknown): DownloadRoute | undefined {
	if (raw === undefined) return undefined
	if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('dsh-hardening-kit: downloadRoute must be a mapping with a message (and, optionally, commands)')
	const record = raw as Record<string, unknown>
	for (const key of Object.keys(record)) if (!SUB_KEYS.has(key)) throw new Error(`dsh-hardening-kit: unknown downloadRoute key "${key}"`)
	const message = record['message']
	if (typeof message !== 'string' || message.trim() === '') throw new Error('dsh-hardening-kit: downloadRoute.message must be a non-empty string (what to do instead of downloading)')
	const listed = record['commands']
	if (listed === undefined) return { message: message.trim(), commands: DOWNLOAD_COMMANDS }
	if (!Array.isArray(listed) || listed.length === 0 || listed.some((entry) => typeof entry !== 'string')) throw new Error('dsh-hardening-kit: downloadRoute.commands must be a non-empty list of command names')
	for (const entry of listed as readonly string[]) {
		if (!DOWNLOAD_COMMANDS.includes(entry)) throw new Error(`dsh-hardening-kit: unknown command "${entry}" in downloadRoute.commands (one of ${DOWNLOAD_COMMANDS.join(', ')})`)
	}
	return { message: message.trim(), commands: [...new Set(listed as readonly string[])] }
}

/** The refusal text: the tool that was found, the owner's route, and the way out. The rest of the command is not repeated. */
export function downloadRefusal(tool: string, hit: DownloadHit, route: DownloadRoute): string {
	const instead = route.message.replace(/[\s.]+$/, '')
	return `dsh-hardening-kit: "${tool}" refused: ${hit.what}. This profile lets files and repositories in only through the scanned download route, never straight to disk. Instead: ${instead}. If it is really needed, the owner can run it outside DSH.`
}

// ---------------------------------------------------------------------------------------------------------------------
// Reading one command

const isFlag = (word: string): boolean => word.length > 1 && word.startsWith('-')
const nameOf = (word: string | undefined): string => fold(basename(word ?? ''))
const onlyUnknown = (word: string): boolean => word !== '' && word.replaceAll(UNKNOWN, '') === ''

/** One command with the tool it runs and the arguments after it, past the prefixes the shared reader does not know. */
interface Call { readonly tool: string; readonly args: readonly string[]; readonly cmd: SimpleCommand; readonly xargs: boolean; /** Run under `xargs -I`/`-i`/`-J`/`--replace`: some argument is a placeholder for text nobody has read yet. */ readonly replaces: boolean }

/** Lookups that print where a tool lives: `$(which curl) -O ...` runs curl. */
const LOOKUPS = new Set(['which', 'type', 'whence', 'whereis'])

function lookedUp(cmd: SimpleCommand): string | undefined {
	for (const inner of cmd.inside) {
		if (LOOKUPS.has(nameOf(inner.argv[0]))) {
			const target = inner.argv.slice(1).filter((word) => !isFlag(word)).at(-1)
			if (target !== undefined) return nameOf(target)
		}
		// `$(command -v curl)`: the reader skips `command -v`, so the tool is the whole command.
		if (inner.via.includes('command') && inner.argv.length === 1) return nameOf(inner.argv[0])
	}
	return undefined
}

const EMPTY_ARGS: readonly string[] = []

function resolve(cmd: SimpleCommand): Call | undefined {
	// The reader has already looked through the prefixes (`env`, `sudo`, `time`, `nohup`, `setsid`, `taskset`, `chronic`, ...).
	const first = cmd.argv[0]
	if (first === undefined) return undefined
	const tool = onlyUnknown(first) ? lookedUp(cmd) ?? nameOf(first) : nameOf(first)
	return {
		tool,
		args: cmd.argv.length <= 1 ? EMPTY_ARGS : cmd.argv.slice(1),
		cmd,
		xargs: cmd.via.length > 0 && cmd.via.includes('xargs'),
		replaces: cmd.prefix.length > 0 && xargsReplaces(cmd.prefix),
	}
}

/** Whether the `xargs` in a command's prefix was given a replacement string (`-I{}`, `-I %`, `-rI {}`, `-0I {}`, `-i`, `-J %`, `--replace=@`). */
function xargsReplaces(prefix: readonly string[]): boolean {
	const at = prefix.findIndex((word) => nameOf(word) === 'xargs')
	return at >= 0 && prefix.slice(at + 1).some((word) => /^-[A-Za-z0-9]*[IJi]/.test(word) || word.startsWith('--replace'))
}

/** Whether `env` (`-C`, `--chdir`) or `sudo` (`-D`, `--chdir`) in a command's prefix changes the working directory. */
function prefixChangesDir(prefix: readonly string[]): boolean {
	for (let i = 0; i < prefix.length; i++) {
		const tool = nameOf(prefix[i])
		if (tool === 'env' && prefix.slice(i + 1).some((word) => /^-[A-Za-z0-9]*C/.test(word) || word === '--chdir' || word.startsWith('--chdir='))) return true
		if (tool === 'sudo' && prefix.slice(i + 1).some((word) => /^-[A-Za-z0-9]*D/.test(word) || word === '--chdir' || word.startsWith('--chdir='))) return true
	}
	return false
}

const HELP = new Set(['--help', '-h'])
/**
 * Whether the arguments are a request for help and nothing else: `--help` or `-h` plus plain words (`pull --help`,
 * `release download -h`, `curl --help all`). An option, a URL, a path or anything else beside it is not: `-o --help` writes a
 * file called `--help`, and `clone -b --help URL` clones. Tools print their help and exit before they fetch.
 */
function asksForHelp(args: readonly string[]): boolean {
	return args.some((word) => HELP.has(word)) && args.every((word) => HELP.has(word) || /^[A-Za-z][A-Za-z0-9_-]*$/.test(word))
}

/** Long options that name a file to write or a list of files to fetch; tools accept any unique prefix of a long option, so a prefix of one counts as the option. */
const CURL_FILE_OPTIONS = ['--output', '--output-dir', '--remote-name', '--remote-name-all', '--remote-header-name', '--config', '--dump-header', '--trace', '--trace-ascii', '--stderr']
const WGET_FILE_OPTIONS = ['--output-document', '--directory-prefix', '--input-file']
/** Whether `name` (`--out`, `--remote-n`) is an abbreviation of, or is, one of `options`. The bare `--` is not. */
const abbreviates = (name: string, options: readonly string[]): boolean => name.length > 2 && options.some((option) => option.startsWith(name))

/** The tool group a call belongs to (a name from {@link DOWNLOAD_COMMANDS}) and the arguments that group reads. */
function groupOf(call: Call): { readonly group: string; readonly args: readonly string[]; readonly launcher?: string } | undefined {
	const { tool, args } = call
	if (['curl', 'wget', 'git', 'gh', 'npm', 'aria2c', 'axel', 'svn', 'hg', 'scp', 'rsync', 'sftp', 'ruby', 'perl'].includes(tool)) return { group: tool, args }
	// Launchers that fetch a package and run it: read with the tool they belong to (`npx` and `bunx` with npm; `pipx`, `uvx` and `uv tool` with pip).
	if (tool === 'npx' || tool === 'bunx') return { group: 'npm', args, launcher: tool }
	if (tool === 'pipx' || tool === 'uvx') return { group: 'pip', args, launcher: tool }
	if (/^pip[0-9.]*$/.test(tool)) return { group: 'pip', args }
	if (tool === 'uv') {
		// uv's global options can come first: `uv -q pip install ...`, `uv --directory /tmp tool install ...`.
		const { verb, rest } = splitVerb(args, UV_GLOBAL_VALUE)
		if (verb === 'pip') return { group: 'pip', args: rest }
		if (verb === 'run' || verb === 'add') return { group: 'pip', args: rest, launcher: `uv ${verb}` }
		if (verb === 'tool') {
			const inner = splitVerb(rest, UV_GLOBAL_VALUE)
			if (inner.verb === 'run' || inner.verb === 'install') return { group: 'pip', args: inner.rest, launcher: `uv tool ${inner.verb}` }
		}
		return undefined
	}
	if (/^python[0-9.]*$/.test(tool)) {
		// `python -m pip`, `python -Im pip`, `python -mpip`: the module option can be inside a cluster or carry its module in the same word.
		const kind = interpreterOf(tool)
		const scan = kind === undefined ? undefined : scanInterpreter(kind, args)
		return scan?.module === 'pip' ? { group: 'pip', args: args.slice(scan.after) } : { group: 'python', args }
	}
	if (tool === 'node' || tool === 'nodejs') return { group: 'node', args }
	return undefined
}

/** The words before the first operand (the options of a launcher) and that operand (the package or tool it launches); what follows is the launched tool's own. */
function headAndFirst(args: readonly string[], valued: ReadonlySet<string>): { readonly head: readonly string[]; readonly first: string | undefined } {
	for (let i = 0; i < args.length; i++) {
		const word = args[i] ?? ''
		if (word === '--') return { head: args.slice(0, i), first: args[i + 1] }
		if (isFlag(word)) { if (valued.has(word)) i++ } else return { head: args.slice(0, i), first: word }
	}
	return { head: args, first: undefined }
}

/** The operands of a command: its words that are not options, skipping the value of an option that takes one. */
function operandsOf(args: readonly string[], valued: ReadonlySet<string>): string[] {
	const out: string[] = []
	for (let i = 0; i < args.length; i++) {
		const word = args[i] ?? ''
		if (word === '--') { for (const rest of args.slice(i + 1)) out.push(rest); break }
		if (isFlag(word)) { if (valued.has(word)) i++ } else out.push(word)
	}
	return out
}

/** Whether a path argument names a place on this machine (an absolute, relative or home path, or a `file://` URL). */
const isLocalPath = (word: string): boolean => /^(?:\/|\.\.?(?:\/|$)|~|file:\/\/)/.test(word)

/** Whether a repository or copy source names another host: a URL, a transport helper (`ext::`), or `host:path` / `user@host:path`. */
function isRemoteSpec(word: string): boolean {
	if (isLocalPath(word)) return false
	// A value nobody knows at the very start can be `host:` as well as a folder; one that is followed by a slash (`"$(pwd)/src"`,
	// `"$ROOT/src"`) or that follows some text (`build-$(date)/`) is read as part of a path.
	if (word.startsWith(UNKNOWN)) return !/^\uE000+\//.test(word)
	return word.includes('://') || /^[A-Za-z][A-Za-z0-9+.-]*::/.test(word) || /^(?:[^/@\s:]+@)?[^/@\s:]+:/.test(word)
}

// ---------------------------------------------------------------------------------------------------------------------
// Where output goes

/** Targets that are not files on disk. */
const NOT_A_FILE = new Set(['-', '/dev/stdout', '/dev/stderr', '/dev/null', '/dev/tty'])
const isFile = (target: string): boolean => !NOT_A_FILE.has(target) && !target.startsWith('/dev/fd/')

/** Whether a redirection sends standard output to a file (`>`, `>>`, `>|`, `&>`, `>&file`; not `2>f`, `>&2`, `>/dev/null`). */
function writesFile(redirect: Redirect): boolean {
	if (redirect.op === '&>' || redirect.op === '&>>') return isFile(redirect.target)
	if (redirect.fd !== '' && redirect.fd !== '1') return false
	if (redirect.op === '>' || redirect.op === '>>' || redirect.op === '>|') return isFile(redirect.target)
	return redirect.op === '>&' && !/^(?:[0-9]+|-)$/.test(redirect.target) && isFile(redirect.target)
}

// ---------------------------------------------------------------------------------------------------------------------
// Code hosting

/** Hosts whose files this route sends through the scanner: GitHub, its archive and gist hosts, and its user-content hosts. Not `api.github.com`, which serves JSON (see {@link isGithubDownload}). */
function isGithubHost(host: string): boolean {
	return host === 'github.com' || host === 'www.github.com' || host === 'codeload.github.com' || host === 'gist.github.com' || host === 'githubusercontent.com' || host.endsWith('.githubusercontent.com')
}

/** The host a URL-looking word names (with or without a scheme, user or port), folded; `undefined` for a word that is not one. */
function hostOf(word: string): string | undefined {
	let rest = word.trim()
	const option = /^--[A-Za-z-]+=(.*)$/s.exec(rest)
	if (option?.[1] !== undefined) rest = option[1]
	if (rest === '' || /\s/.test(rest)) return undefined
	rest = rest.replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, '')
	const end = rest.search(/[/?#]/)
	if (end >= 0) rest = rest.slice(0, end)
	const at = rest.lastIndexOf('@')
	if (at >= 0) rest = rest.slice(at + 1)
	// Trailing dots are trimmed by hand: /\.+$/ is quadratic on `...a` (a 65 KB word took 2 s).
	let stop = rest.length
	while (stop > 0 && rest.charCodeAt(stop - 1) === 46) stop--
	rest = rest.slice(0, stop).replace(/:\d*$/, '')
	stop = rest.length
	while (stop > 0 && rest.charCodeAt(stop - 1) === 46) stop--
	rest = rest.slice(0, stop)
	return rest === '' ? undefined : fold(rest)
}

/** Whether a URL word is one of those hosts, or an archive or release-asset path on the API host (the API's JSON stays allowed). */
function isGithubDownload(word: string): boolean {
	const host = hostOf(word)
	if (host === undefined) return false
	return isGithubHost(host) || (host === 'api.github.com' && /\/(?:tarball|zipball)(?:[/?]|$)|\/assets\/\d/.test(word))
}
const namesGithub = (urls: readonly string[]): boolean => urls.some(isGithubDownload)

// ---------------------------------------------------------------------------------------------------------------------
// curl and wget

/** curl's one-letter options that take a value, which is the rest of the word or the next one. */
const CURL_SHORT_VALUE = 'AbcCdDeEFHKmoPQrtTuUwxXyYz'
const CURL_LONG_VALUE = new Set([
	'--header', '--data', '--data-raw', '--data-binary', '--data-urlencode', '--data-ascii', '--json', '--user', '--user-agent', '--request', '--proxy', '--proxy-user', '--cookie', '--cookie-jar', '--referer',
	'--max-time', '--connect-timeout', '--retry', '--retry-delay', '--retry-max-time', '--write-out', '--output-dir', '--form', '--form-string', '--upload-file', '--range', '--resolve', '--connect-to', '--cacert',
	'--cert', '--key', '--capath', '--interface', '--limit-rate', '--max-filesize', '--config', '--time-cond', '--continue-at', '--ftp-port', '--quote',
	'--proxy-header', '--oauth2-bearer', '--aws-sigv4', '--url-query', '--max-redirs', '--speed-limit', '--speed-time', '--keepalive-time', '--local-port', '--noproxy', '--proto', '--proto-redir', '--request-target',
])

const CURL_CONFIG = '`curl --config` takes its options (which can name a file to write) from a file this rule cannot read'

/** Whether `target` is an explicit path inside the system temp folder or a non-home workspace `cwd` (and not a refused path). */
function isSafeOutput(target: string, cwds: readonly string[], allowedWorkspaces: readonly string[], rules: GuardRules, dirChanged: boolean): boolean {
	if (target.includes(UNKNOWN)) return false
	if (/^~[^/]/.test(target) || /^~[^/]/.test(target.trim())) return false
	if (dirChanged && (!isAbsolute(target) || !isAbsolute(target.trim()))) return false
	if (refuseFile(target, cwds, rules) !== undefined) return false
	const candidates = resolveCandidates(target, cwds, rules)
	if (candidates.length === 0) return false
	const homes = new Set([...rules.homes, fold(rules.home), fold(canonical(rules.home))])
	const workspaces = allowedWorkspaces.map((c) => fold(canonical(c))).filter((c) => !homes.has(c))
	const sysTmp = tmpdir().replace(/\/+$/, '')
	const tempRoots = [...new Set([sysTmp, '/tmp', '/private/tmp'].map((root) => fold(canonical(root))))]
	const inTemp = (cand: string): boolean => tempRoots.some(
		(root) => cand !== root && isWithin(cand, root) && ![...homes].some((h) => isWithin(h, root) && isWithin(cand, h)),
	)
	return candidates.every((cand) => inTemp(cand) || workspaces.some((ws) => isWithin(cand, ws)))
}

function curlHit(args: readonly string[], call: Call, cwds: readonly string[], allowedWorkspaces: readonly string[], rules: GuardRules, dirChanged: boolean): string | undefined {
	let head = false
	let toDisk: string | undefined
	const urls: string[] = []
	for (let i = 0; i < args.length; i++) {
		const word = args[i] ?? ''
		if (word === '--') { for (const rest of args.slice(i + 1)) urls.push(rest); break }
		if (word.startsWith('--')) {
			const eq = word.indexOf('=')
			const name = eq < 0 ? word : word.slice(0, eq)
			const value = eq < 0 ? undefined : word.slice(eq + 1)
			const take = (): string | undefined => value ?? args[++i]
			if (name === '--head') head = true
			else if (name === '--remote-name' || name === '--remote-name-all') toDisk ??= `\`curl ${name}\` writes the response to a file named after the URL`
			else if (name === '--output') { const target = take(); if (target === undefined || (isFile(target) && (call.replaces || !isSafeOutput(target, cwds, allowedWorkspaces, rules, dirChanged)))) toDisk ??= '`curl --output` writes the response to a file' }
			else if (name === '--dump-header' || name === '--trace' || name === '--trace-ascii' || name === '--stderr') { const target = take(); if (target === undefined || isFile(target)) toDisk ??= `\`curl ${name}\` writes response or trace data to a file` }
			else if (name === '--url') { const url = take(); if (url !== undefined) urls.push(url) }
			else if (name === '--config') { take(); toDisk ??= CURL_CONFIG }
			else if (abbreviates(name, CURL_FILE_OPTIONS)) { take(); toDisk ??= `\`curl ${name}\` is, or abbreviates, an option that names a file to write` }
			else if (CURL_LONG_VALUE.has(name)) take()
			continue
		}
		if (isFlag(word)) {
			for (let k = 1; k < word.length; k++) {
				const letter = word[k] ?? ''
				if (letter === 'I') head = true
				else if (letter === 'O') toDisk ??= '`curl -O` writes the response to a file named after the URL'
				if (CURL_SHORT_VALUE.includes(letter)) {
					const rest = word.slice(k + 1)
					const value = rest !== '' ? rest : args[++i]
					if (letter === 'o' && (value === undefined || (isFile(value) && (call.replaces || !isSafeOutput(value, cwds, allowedWorkspaces, rules, dirChanged))))) toDisk ??= '`curl -o` writes the response to a file'
					else if (letter === 'D' && (value === undefined || isFile(value))) toDisk ??= '`curl -D` writes response headers to a file'
					else if (letter === 'K') toDisk ??= CURL_CONFIG
					break
				}
			}
			continue
		}
		urls.push(word)
	}
	if (toDisk !== undefined) return toDisk
	if (call.cmd.redirects.some(writesFile)) return '`curl` output is redirected into a file'
	if (!head && namesGithub(urls)) return '`curl` fetches from GitHub, which this profile reads only through the scanned route'
	return undefined
}

const WGET_SHORT_VALUE = 'aABDeIiloOPQRtTUwXY'
const WGET_LONG_VALUE = new Set([
	'--output-file', '--append-output', '--directory-prefix', '--user', '--password', '--header', '--user-agent', '--referer', '--tries', '--timeout', '--wait', '--waitretry', '--limit-rate', '--quota', '--execute', '--base',
	'--accept', '--reject', '--domains', '--exclude-domains', '--level', '--bind-address', '--ca-certificate', '--certificate', '--private-key', '--load-cookies', '--save-cookies', '--post-data', '--post-file',
	'--method', '--body-data', '--body-file', '--http-user', '--http-password', '--proxy-user', '--proxy-password', '--dns-timeout', '--connect-timeout', '--read-timeout', '--prefer-family', '--secure-protocol',
	'--restrict-file-names', '--default-page', '--accept-regex', '--reject-regex', '--include-directories', '--exclude-directories', '--follow-tags', '--ignore-tags', '--config', '--progress', '--retry-on-http-error',
])

function wgetHit(args: readonly string[], call: Call, cwds: readonly string[], allowedWorkspaces: readonly string[], rules: GuardRules, dirChanged: boolean): string | undefined {
	let hasDocument = false
	let unsafeDocument = false
	let input = false
	let spider = false
	let abbreviated: string | undefined
	const urls: string[] = []
	const checkDocument = (target: string | undefined): void => {
		hasDocument = true
		if (target === undefined || (isFile(target) && (call.replaces || !isSafeOutput(target, cwds, allowedWorkspaces, rules, dirChanged)))) unsafeDocument = true
	}
	for (let i = 0; i < args.length; i++) {
		const word = args[i] ?? ''
		if (word === '--') { for (const rest of args.slice(i + 1)) urls.push(rest); break }
		if (word.startsWith('--')) {
			const eq = word.indexOf('=')
			const name = eq < 0 ? word : word.slice(0, eq)
			const value = eq < 0 ? undefined : word.slice(eq + 1)
			const take = (): string | undefined => value ?? args[++i]
			if (name === '--spider') spider = true
			else if (name === '--output-document') checkDocument(take())
			else if (name === '--input-file') { input = true; take() }
			else if (abbreviates(name, WGET_FILE_OPTIONS)) { take(); abbreviated ??= `\`wget ${name}\` is, or abbreviates, an option that names a file to write or a list to fetch` }
			else if (WGET_LONG_VALUE.has(name)) take()
			continue
		}
		if (isFlag(word)) {
			for (let k = 1; k < word.length; k++) {
				const letter = word[k] ?? ''
				if (!WGET_SHORT_VALUE.includes(letter)) continue
				const rest = word.slice(k + 1)
				const value = rest !== '' ? rest : args[++i]
				if (letter === 'O') checkDocument(value)
				else if (letter === 'i') input = true
				break
			}
			continue
		}
		urls.push(word)
	}
	if (abbreviated !== undefined) return abbreviated
	if (spider) return undefined
	if (unsafeDocument) return '`wget -O` writes the response to a file'
	if (!hasDocument && (urls.length > 0 || input || call.xargs)) return '`wget` saves what it fetches to a file'
	if (call.cmd.redirects.some(writesFile)) return '`wget` output is redirected into a file'
	if (namesGithub(urls)) return '`wget` fetches from GitHub, which this profile reads only through the scanned route'
	return undefined
}

// ---------------------------------------------------------------------------------------------------------------------
// git, gh

const GIT_GLOBAL_VALUE = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env', '--attr-source'])
const GIT_CLONE_VALUE = new Set(['-b', '--branch', '-o', '--origin', '--depth', '-j', '--jobs', '--reference', '--reference-if-able', '--template', '--separate-git-dir', '--filter', '--shallow-since', '--shallow-exclude', '-u', '--upload-pack', '-c', '--config', '--config-env', '--bundle-uri', '--ref-format', '--revision', '--server-option'])
const GIT_FETCH_VALUE = new Set(['--depth', '--deepen', '-j', '--jobs', '--upload-pack', '--shallow-since', '--shallow-exclude', '-o', '--server-option', '--filter', '--refmap', '--negotiation-tip', '-s', '--strategy', '-X', '--strategy-option', '--cleanup', '--recurse-submodules-default', '-F', '--file', '-m', '--message', '--into-name'])
const GIT_SUBMODULE_VALUE = new Set(['-b', '--branch', '--name', '--reference', '--depth', '--jobs', '-j'])

/** Whether a `-c`, `--config` or `--config-env` setting overrides git's URL rewriting (`url.*.insteadOf` / `pushInsteadOf`), which turns a local-looking argument into a remote fetch. */
function gitConfigRewritesUrl(args: readonly string[]): boolean {
	for (let i = 0; i < args.length; i++) {
		const word = args[i] ?? ''
		if (word === '--') break
		let value: string | undefined
		if (word === '-c' || word === '--config' || word === '--config-env') value = args[++i]
		else if (word.startsWith('--config=')) value = word.slice('--config='.length)
		else if (word.startsWith('--config-env=')) value = word.slice('--config-env='.length)
		else if (word.startsWith('-c') && word.length > 2) value = word.slice(2)
		if (value !== undefined && /^url\..*\.(?:push)?insteadof(?:=|$)/i.test(value)) return true
	}
	return false
}

function gitHit(args: readonly string[], call: Call): string | undefined {
	let at = 0
	while (at < args.length && isFlag(args[at] ?? '')) at += GIT_GLOBAL_VALUE.has(args[at] ?? '') ? 2 : 1
	const sub = args[at]
	const rest = args.slice(at + 1)
	if (asksForHelp(rest)) return undefined
	if (call.replaces && (sub === 'clone' || sub === 'fetch' || sub === 'pull' || (sub === 'submodule' && operandsOf(rest, GIT_SUBMODULE_VALUE)[0] === 'add'))) {
		// `xargs -I{} git clone {}`: whatever the placeholder looks like, it stands for text that has not been read.
		return `\`git ${sub === 'submodule' ? 'submodule add' : sub}\` fetches whatever the xargs placeholder stands for`
	}
	if (sub === 'clone') {
		if (gitConfigRewritesUrl(args)) return '`git clone` uses a `url.*.insteadOf` config override that can redirect a local path to a remote'
		const operands = operandsOf(rest, GIT_CLONE_VALUE)
		const submodules = rest.some((word) => word === '--recursive' || word === '--recurse-submodules' || word.startsWith('--recurse-submodules=') || word === '--shallow-submodules')
		if (operands.length === 0) return call.xargs ? '`git clone` clones the repositories it is given' : undefined
		// A clone from a place on this machine downloads nothing, unless it also fetches submodules from their own URLs.
		return operands.some(isRemoteSpec) || submodules ? '`git clone` copies a repository from another place' : undefined
	}
	if (sub === 'fetch' || sub === 'pull') {
		if (gitConfigRewritesUrl(args)) return `\`git ${sub}\` uses a \`url.*.insteadOf\` config override that can redirect a local path to a remote`
		const operands = operandsOf(rest, GIT_FETCH_VALUE)
		const source = operands[0]
		if (operands.some(isRemoteSpec)) return `\`git ${sub}\` downloads from a remote`
		// With no source, or a remote's name, the remote is wherever its URL points: that is a download. A path (with a slash and no host) is not.
		return source !== undefined && (isLocalPath(source) || (source.includes('/') && !isRemoteSpec(source))) ? undefined : `\`git ${sub}\` downloads from a remote`
	}
	if (sub === 'archive') return rest.some((word) => word === '--remote' || word.startsWith('--remote=')) ? '`git archive --remote` downloads an archive from a remote' : undefined
	if (sub === 'remote') return operandsOf(rest, new Set())[0] === 'update' ? '`git remote update` downloads from every remote' : undefined
	if (sub === 'submodule') {
		const [verb, source] = operandsOf(rest, GIT_SUBMODULE_VALUE)
		// `--no-fetch` (`-N`) is the option that says not to.
		if (verb === 'update') return rest.some((word) => word === '--no-fetch' || (/^-[A-Za-z]+$/.test(word) && word.includes('N'))) ? undefined : '`git submodule update` downloads submodules from their recorded URLs'
		if (verb === 'add' && (gitConfigRewritesUrl(args) || (source !== undefined && isRemoteSpec(source)))) return '`git submodule add` clones a repository from another place'
	}
	return undefined
}

function ghHit(args: readonly string[]): string | undefined {
	// `-R owner/repo` names the repository and is not a word of the command.
	const kept: string[] = []
	for (let i = 0; i < args.length; i++) {
		const word = args[i] ?? ''
		if (word === '-R' || word === '--repo') i++
		else kept.push(word)
	}
	if (asksForHelp(kept)) return undefined
	const [group, verb] = kept.filter((word) => !isFlag(word))
	if (group === 'repo' && verb === 'clone') return '`gh repo clone` clones a repository'
	if (group === 'repo' && verb === 'fork' && args.some((word) => word === '--clone' || word === '--clone=true')) return '`gh repo fork --clone` clones a repository'
	if (group === 'gist' && verb === 'clone') return '`gh gist clone` clones a gist'
	if (group === 'release' && verb === 'download') return '`gh release download` downloads release files'
	if (group === 'run' && verb === 'download') return '`gh run download` downloads run artifacts'
	if (group === 'api') {
		const text = args.join(' ')
		// A release asset is the file only with `Accept: application/octet-stream`; without it the same path is JSON about the asset.
		if (/\/(?:tarball|zipball)(?:\/|\s|\?|$)/i.test(text) || /octet-stream|vnd\.github(?:\.v3)?\.raw/i.test(text)) return '`gh api` downloads an archive, a release asset or raw file content'
	}
	return undefined
}

// ---------------------------------------------------------------------------------------------------------------------
// Package tools, other downloaders, copies

/** The first operand of a command (its verb: `install`, `exec`, `checkout`) and the words after it, skipping options and the values of those that take one. */
function splitVerb(args: readonly string[], valued: ReadonlySet<string>): { readonly verb: string | undefined; readonly rest: readonly string[] } {
	for (let i = 0; i < args.length; i++) {
		const word = args[i] ?? ''
		if (word === '--') return { verb: args[i + 1], rest: args.slice(i + 2) }
		if (isFlag(word)) { if (valued.has(word)) i++ } else return { verb: word, rest: args.slice(i + 1) }
	}
	return { verb: undefined, rest: [] }
}

/** A spec that names a place other than the package index: a URL (a `file://` one is a path on this machine), or a git, hg, svn or bzr prefix. */
const isUrlSpec = (word: string): boolean => word.replace(/file:\/\//g, '').includes('://') || /^(?:git|hg|svn|bzr)\+/.test(word)
/** An npm spec that is not a registry name: a URL, a git or host prefix, or the `owner/repo` shorthand for GitHub. */
const isNpmSpec = (word: string): boolean => isUrlSpec(word) || /^(?:git:|git@|github:|gitlab:|bitbucket:|gist:)/.test(word) || /^(?![@./~])[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:#\S*)?$/.test(word)
/** The same, or a named one: `pkg@github:o/r`, `@scope/pkg@git@host:o/r.git` (the name before the `@` is only a name). */
const isNpmRemote = (word: string): boolean => {
	if (isNpmSpec(word)) return true
	const named = /^(?:@[^/@\s]+\/)?[^@/\s]+@(.+)$/s.exec(word)?.[1]
	return named !== undefined && isNpmSpec(named)
}

const NPX_VALUE = new Set(['--registry', '--cache', '--userconfig', '-c', '--call', '--node-arg', '--shell', '--loglevel'])
const PIPX_VALUE = new Set(['--python', '--suffix', '--pip-args', '--index-url', '-i', '--verbose'])
const UV_SPEC_OPTIONS = new Set(['--from', '--with', '--with-editable', '-w'])
const UV_VALUE = new Set(['--with-requirements', '--python', '-p', '--index-url', '--extra-index-url', '--index', '-i', '--env-file', '--constraint', '-c', '--override', '--build-constraint', '--refresh-package', '--reinstall-package', '--upgrade-package', '-P', '--python-platform', '--resolution', '--prerelease', '--exclude-newer', '--keyring-provider', '--link-mode'])
/** uv's global options that take a value, which can stand before the subcommand: `uv --directory /tmp tool install ...`. */
const UV_GLOBAL_VALUE = new Set(['--directory', '--project', '--config-file', '--cache-dir', '--color', '--python-preference', '--allow-insecure-host'])
const UV_RUN_VALUE = new Set([...UV_VALUE, ...UV_GLOBAL_VALUE, '--package', '--module', '-m', '--script', '--gui-script', '--extra', '--group', '--only-group', '--no-group'])
const UV_RUN_SCRIPT_OPTIONS = new Set(['--script', '--gui-script'])
const UV_RUN_TARGET_OPTIONS = new Set(['--script', '--gui-script', '--module', '-m'])
const UV_ADD_SPEC_OPTIONS = new Set(['-e', '--editable', '--git'])
const UV_ADD_VALUE = new Set([...UV_VALUE, ...UV_GLOBAL_VALUE, '--group', '--extra', '--optional', '--bounds', '--branch', '--tag', '--rev', '--subdirectory', '--script', '--package', '-r', '--requirements'])

/** The values a spec-carrying option has in `args`: `--from X`, `--from=X`. */
function specValues(args: readonly string[], options: ReadonlySet<string>): string[] {
	const out: string[] = []
	for (let i = 0; i < args.length; i++) {
		const word = args[i] ?? ''
		const eq = word.indexOf('=')
		if (options.has(word)) { const value = args[++i]; if (value !== undefined) out.push(value) }
		else if (word.startsWith('--') && eq > 0 && options.has(word.slice(0, eq))) out.push(word.slice(eq + 1))
	}
	return out
}

/**
 * `npx`, `bunx`, `npm exec`, `pipx`, `uvx` and `uv tool run|install` given a URL, a git or host prefix, or `owner/repo`: they fetch it
 * and run it. For `uv tool install` the options may come after the package (`uv tool install ruff --from git+...`); for the
 * others what follows the launched tool is its own.
 */
function launcherHit(label: string, kind: string, args: readonly string[]): string | undefined {
	const hit = `\`${label}\` fetches and runs a package from a URL or a repository, not from the registry`
	if (kind === 'npx') {
		const { head, first } = headAndFirst(args, new Set([...NPX_VALUE, '-p', '--package']))
		const specs = specValues(head, new Set(['-p', '--package']))
		if (first !== undefined) specs.push(first)
		return specs.some(isNpmRemote) ? hit : undefined
	}
	if (kind === 'pipx') {
		const { verb, rest } = splitVerb(args, new Set(PIPX_VALUE))
		if (verb !== 'install' && verb !== 'run' && verb !== 'inject' && verb !== 'upgrade') return undefined
		// `pipx run` launches its first operand (a name, or a URL to a script) with the rest as its arguments; the other verbs take every operand as a spec.
		const { head, first } = headAndFirst(rest, new Set([...PIPX_VALUE, '--spec']))
		const specs = verb === 'run' ? [...specValues(head, new Set(['--spec'])), ...(first === undefined ? [] : [first])] : [...specValues(rest, new Set(['--spec'])), ...operandsOf(rest, new Set([...PIPX_VALUE, '--spec']))]
		return specs.some(isUrlSpec) ? hit : undefined
	}
	if (kind === 'uv run') {
		const { head, first } = headAndFirst(args, new Set([...UV_RUN_VALUE, ...UV_SPEC_OPTIONS]))
		const specs = specValues(head, new Set([...UV_SPEC_OPTIONS, ...UV_RUN_SCRIPT_OPTIONS]))
		const hasTarget = head.some((word) => UV_RUN_TARGET_OPTIONS.has(word) || word.startsWith('--script=') || word.startsWith('--gui-script=') || word.startsWith('--module='))
		if (!hasTarget && first !== undefined) specs.push(first)
		return specs.some(isUrlSpec) ? hit : undefined
	}
	if (kind === 'uv add') {
		const specs = [...specValues(args, UV_ADD_SPEC_OPTIONS), ...operandsOf(args, new Set([...UV_ADD_VALUE, ...UV_ADD_SPEC_OPTIONS]))]
		return specs.some(isUrlSpec) ? hit : undefined
	}
	// uvx, uv tool run, uv tool install: the tool is the first operand.
	const valued = new Set([...UV_VALUE, ...UV_SPEC_OPTIONS])
	const { head, first } = headAndFirst(args, valued)
	const specs = specValues(kind === 'uv tool install' ? args : head, UV_SPEC_OPTIONS)
	if (first !== undefined) specs.push(first)
	return specs.some(isUrlSpec) ? hit : undefined
}

const PIP_GLOBAL_VALUE = new Set(['--proxy', '--retries', '--timeout', '--exists-action', '--trusted-host', '--cert', '--client-cert', '--cache-dir', '--log', '--python'])
const PIP_VALUE = new Set(['-r', '--requirement', '-c', '--constraint', '-i', '--index-url', '--extra-index-url', '-f', '--find-links', '-t', '--target', '--prefix', '--root', '--python', '--platform', '--abi', '--implementation', '--python-version', '--src', '--cache-dir', '--proxy', '--cert', '--client-cert', '--timeout', '--retries', '--log', '--trusted-host', '--exists-action', '--upgrade-strategy', '--config-settings', '-C', '--only-binary', '--no-binary', '--progress-bar', '--root-user-action', '-d', '--dest'])

function pipHit(args: readonly string[]): string | undefined {
	const { verb, rest } = splitVerb(args, PIP_GLOBAL_VALUE)
	if (verb === 'download') return '`pip download` fetches packages to disk'
	if (verb === 'wheel') return '`pip wheel` fetches what it builds into wheel files on disk'
	if (verb !== 'install') return undefined
	const specs: string[] = []
	for (let i = 0; i < rest.length; i++) {
		const word = rest[i] ?? ''
		if (word === '-e' || word === '--editable') { const value = rest[++i]; if (value !== undefined) specs.push(value) }
		else if (word.startsWith('--editable=')) specs.push(word.slice('--editable='.length))
		else if (isFlag(word)) { if (PIP_VALUE.has(word)) i++ }
		else specs.push(word)
	}
	return specs.some(isUrlSpec) ? '`pip install` installs from a URL or a repository, not from the package index' : undefined
}

const NPM_VERBS = new Set(['pack', 'install', 'i', 'add', 'install-test', 'it'])
const NPM_VALUE = new Set(['--registry', '--prefix', '-C', '--cache', '--tag', '--loglevel', '--userconfig', '--globalconfig', '--workspace', '-w', '--pack-destination', '--otp', '--scope', '--before', '--omit', '--include', '--install-strategy', '--save-prefix', '--fetch-retries'])

function npmHit(args: readonly string[]): string | undefined {
	// The verb is the first operand: `npm run add feature/login` and `npm test -- it src/app` run scripts, whatever those words are.
	const { verb, rest } = splitVerb(args, NPM_VALUE)
	if (verb === undefined) return undefined
	if (verb === 'exec' || verb === 'x') return launcherHit(`npm ${verb}`, 'npx', rest)
	if (verb === 'create' || verb === 'init' || verb === 'innit') {
		const first = operandsOf(rest, NPM_VALUE)[0]
		return first !== undefined && isNpmRemote(first) ? `\`npm ${verb}\` fetches a package from a URL or a repository, not from the registry` : undefined
	}
	if (!NPM_VERBS.has(verb)) return undefined
	return operandsOf(rest, NPM_VALUE).some(isNpmRemote) ? `\`npm ${verb === 'pack' ? 'pack' : 'install'}\` fetches a package from a URL or a repository, not from the registry` : undefined
}

const INFO_FLAGS = new Set(['-h', '--help', '-V', '--version'])
/** Tools that only download: refused unless they were asked for help or their version. */
function onlyDownloads(tool: string, args: readonly string[], call: Call): string | undefined {
	const info = tool === 'aria2c' ? new Set([...INFO_FLAGS, '-v']) : INFO_FLAGS
	return call.xargs || (args.length > 0 && !args.every((word) => info.has(word))) ? `\`${tool}\` downloads what it is given` : undefined
}

const SVN_VALUE = new Set(['--username', '--password', '--config-dir', '--config-option', '-r', '--revision', '-m', '--message', '-F', '--file'])
const HG_VALUE = new Set(['-R', '--repository', '--cwd', '--config', '--profile', '--color', '--pager'])
const SVN_FETCHES = new Set(['checkout', 'co', 'export', 'update', 'up', 'switch', 'sw'])

function copyHit(tool: string, args: readonly string[], valued: ReadonlySet<string>): string | undefined {
	const operands = operandsOf(args, valued)
	const dest = operands.at(-1)
	// When the destination is another host, nothing lands on this machine, whatever the sources are.
	if (dest !== undefined && operands.length > 1 && isRemoteSpec(dest) && !dest.startsWith(UNKNOWN)) return undefined
	// The last operand is where it lands; every other one is a source.
	const sources = operands.length > 1 ? operands.slice(0, -1) : []
	return sources.some(isRemoteSpec) ? `\`${tool}\` copies files from a remote host` : undefined
}
const SCP_VALUE = new Set(['-c', '-D', '-F', '-i', '-J', '-l', '-o', '-P', '-S'])
const RSYNC_VALUE = new Set(['-e', '--rsh', '-f', '--filter', '--exclude', '--include', '--exclude-from', '--include-from', '--files-from', '--rsync-path', '--bwlimit', '--port', '--timeout', '--partial-dir', '--temp-dir', '-T', '--backup-dir', '--suffix', '--log-file', '--password-file', '-M', '--remote-option'])

// ---------------------------------------------------------------------------------------------------------------------
// Programs that read code (a text tripwire)

/** How to read an interpreter's command line: the options that carry the program, the module option, and the ones that take a value. */
interface Interpreter {
	readonly name: string
	readonly shell: boolean
	/** One-letter options whose value is the program. */
	readonly code: string
	/** The one-letter option whose value is a module to run (python `-m`): what follows it is the module's own. */
	readonly module: string
	/** One-letter options that take a value (the rest of the word, or the next word) and are not the program. */
	readonly valued: string
	readonly longCode: readonly string[]
	readonly longValued: ReadonlySet<string>
	/** After the program, the rest are the program's own arguments (python), not more options. */
	readonly stopsAtCode: boolean
}
const NO_LONG: ReadonlySet<string> = new Set()
const NODE_LONG_VALUED: ReadonlySet<string> = new Set(['--require', '--import', '--loader', '--experimental-loader', '--input-type', '--conditions', '--env-file', '--stack-size'])

function interpreterOf(tool: string): Interpreter | undefined {
	if (['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'csh', 'tcsh'].includes(tool)) return { name: 'shell', shell: true, code: 'c', module: '', valued: 'oO', longCode: [], longValued: NO_LONG, stopsAtCode: false }
	if (/^python[0-9.]*$/.test(tool)) return { name: 'python', shell: false, code: 'c', module: 'm', valued: 'WXQ', longCode: [], longValued: NO_LONG, stopsAtCode: true }
	if (tool === 'node' || tool === 'nodejs') return { name: 'node', shell: false, code: 'ep', module: '', valued: 'rC', longCode: ['--eval', '--print'], longValued: NODE_LONG_VALUED, stopsAtCode: false }
	if (tool === 'ruby') return { name: 'ruby', shell: false, code: 'e', module: '', valued: 'IrCEF', longCode: [], longValued: NO_LONG, stopsAtCode: false }
	if (tool === 'perl') return { name: 'perl', shell: false, code: 'eE', module: '', valued: 'IFMm', longCode: [], longValued: NO_LONG, stopsAtCode: false }
	if (tool === 'php') return { name: 'php', shell: false, code: 'r', module: '', valued: 'd', longCode: [], longValued: NO_LONG, stopsAtCode: false }
	if (tool === 'lua') return { name: 'lua', shell: false, code: 'e', module: '', valued: 'l', longCode: [], longValued: NO_LONG, stopsAtCode: false }
	if (tool === 'osascript') return { name: 'osascript', shell: false, code: 'e', module: '', valued: '', longCode: [], longValued: NO_LONG, stopsAtCode: false }
	return undefined
}

/** An interpreter's command line, read the way the interpreter reads it. */
interface Scan {
	/** The program texts given with the code option (`-c`, `-e`, `-p`): only options that come BEFORE the script or module count. */
	readonly codes: readonly string[]
	/** The script file (or `-`), when no code was given; undefined with code or a module. */
	readonly operand: string | undefined
	/** The module `-m` runs, and where its own arguments start. */
	readonly module: string | undefined
	readonly after: number
	/** The options read before the program (`-MLWP::Simple`): part of what a tripwire reads. */
	readonly head: string
}

function scanInterpreter(kind: Interpreter, args: readonly string[]): Scan {
	if (kind.shell) {
		const { code, operand } = shellWords(args)
		return { codes: code && operand !== undefined ? [operand] : [], operand: code ? undefined : operand, module: undefined, after: args.length, head: '' }
	}
	const codes: string[] = []
	let module: string | undefined
	let i = 0
	scanning: for (; i < args.length; i++) {
		const word = args[i] ?? ''
		if (word === '--') { i++; break }
		if (!isFlag(word)) break
		if (word.startsWith('--')) {
			const eq = word.indexOf('=')
			const name = eq < 0 ? word : word.slice(0, eq)
			if (kind.longCode.includes(name)) { const value = eq < 0 ? args[++i] : word.slice(eq + 1); if (value !== undefined) codes.push(value) }
			else if (kind.longValued.has(name) && eq < 0) i++
			continue
		}
		for (let k = 1; k < word.length; k++) {
			const letter = word[k] ?? ''
			const attached = word.slice(k + 1)
			if (kind.code.includes(letter)) {
				const value = attached !== '' ? attached : args[++i]
				if (value !== undefined) codes.push(value)
				if (kind.stopsAtCode) { i++; break scanning }
				break
			}
			if (kind.module !== '' && letter === kind.module) { module = attached !== '' ? attached : args[++i]; i++; break scanning }
			if (kind.valued.includes(letter)) { if (attached === '') i++; break }
		}
	}
	return { codes, operand: module === undefined && codes.length === 0 ? args[i] : undefined, module, after: i, head: args.slice(0, i).join(' ') }
}

/** Network code in a one-liner. A tripwire on words, not an analysis: `urllib.parse` trips it as `urllib.request` does. A bare `fetch(` is JavaScript's: `ENV.fetch(` and `hash.fetch(` in Ruby, and `.fetch(` anywhere, are lookups. */
const NETWORK_CODE = /urlopen|urllib|requests\.get|https?['")\s]*\.(?:get|request)\(|Net::HTTP|LWP/
const JS_FETCH = /(?<![.\w$])fetch\(|(?:globalThis|window|self)\.fetch\(/
const looksNetwork = (kind: Interpreter, text: string): boolean => NETWORK_CODE.test(text) || (kind.name === 'node' && JS_FETCH.test(text))

/** Whether this interpreter, as called, runs a program it reads from its standard input (`sh`, `bash -s`, `python3 -`, `node`). */
function readsProgramFromStdin(call: Call): boolean {
	const kind = interpreterOf(call.tool)
	if (kind === undefined) return false
	const scan = scanInterpreter(kind, call.args)
	if (scan.codes.length > 0 || scan.module !== undefined) return false
	return scan.operand === undefined || scan.operand === '-' || (kind.shell && call.args.includes('-s'))
}

/** Whether this call runs text that something built (`eval`, `source`, `. file`, `bash -c "$(...)"`, `python -c "$(...)"`, a script path made by a substitution). */
function runsItsArguments(call: Call): boolean {
	if (call.tool === 'eval' || call.tool === 'source' || call.tool === '.') return true
	const kind = interpreterOf(call.tool)
	if (kind === undefined) return false
	const scan = scanInterpreter(kind, call.args)
	return scan.codes.some((code) => code.includes(UNKNOWN)) || (scan.operand !== undefined && onlyUnknown(scan.operand))
}

function scriptHit(group: string, call: Call): string | undefined {
	const kind = interpreterOf(call.tool)
	if (kind === undefined) return undefined
	const scan = scanInterpreter(kind, call.args)
	if (scan.codes.length > 0) return looksNetwork(kind, [scan.head, ...scan.codes].join(' ')) ? `\`${call.tool}\` runs inline code that opens a network connection (${group} one-liner tripwire)` : undefined
	if (!readsProgramFromStdin(call)) return undefined
	const given = [...call.cmd.stdin, ...call.cmd.redirects.filter((redirect) => redirect.op === '<<<').map((redirect) => redirect.target)]
	return given.some((text) => looksNetwork(kind, text)) ? `\`${call.tool}\` runs code from its input that opens a network connection (${group} tripwire)` : undefined
}

// ---------------------------------------------------------------------------------------------------------------------
// Judging a command

/** What one call is, by the tool it runs; `undefined` when this guard has no objection to it alone. */
function ownHit(group: string, args: readonly string[], call: Call, cwds: readonly string[], allowedWorkspaces: readonly string[], rules: GuardRules, dirChanged: boolean, launcher?: string): string | undefined {
	// A request for help fetches nothing. git and gh read their own arguments first (`git -C dir pull --help`, `gh -R o/r release download -h`).
	if (group !== 'git' && group !== 'gh' && asksForHelp(args)) return undefined
	if (launcher !== undefined) return launcherHit(launcher, launcher === 'bunx' ? 'npx' : launcher, args)
	switch (group) {
		case 'curl': return curlHit(args, call, cwds, allowedWorkspaces, rules, dirChanged)
		case 'wget': return wgetHit(args, call, cwds, allowedWorkspaces, rules, dirChanged)
		case 'git': return gitHit(args, call)
		case 'gh': return ghHit(args)
		case 'pip': return pipHit(args)
		case 'npm': return npmHit(args)
		case 'aria2c': case 'axel': case 'sftp': return onlyDownloads(group, args, call)
		case 'svn': { const verb = operandsOf(args, SVN_VALUE)[0]; return verb !== undefined && SVN_FETCHES.has(verb) ? `\`svn ${verb}\` downloads a working copy` : undefined }
		case 'hg': { const verb = operandsOf(args, HG_VALUE)[0]; return verb === 'clone' || verb === 'pull' ? `\`hg ${verb}\` downloads a repository` : undefined }
		case 'scp': return copyHit('scp', args, SCP_VALUE)
		case 'rsync': return copyHit('rsync', args, RSYNC_VALUE)
		case 'python': case 'node': case 'ruby': case 'perl': return scriptHit(group, call)
		default: return undefined
	}
}

/** Tools whose download the next command in a pipeline would run or save. */
const FETCHERS = new Set(['curl', 'wget'])

/** The only commands that may read a download from a pipe: filters that print text. Everything else after a downloader is refused. */
const TEXT_SINKS = new Set(['jq', 'head', 'tail', 'grep', 'rg', 'wc', 'less', 'more', 'cat', 'sort', 'uniq', 'cut', 'tr', 'sed', 'awk'])
/** Besides those, what may take text a substitution made on its standard input (`read x <<< "$(curl ...)"`). */
const STDIN_READERS = new Set([...TEXT_SINKS, 'read', 'echo', 'printf', 'test', '[', '[[', 'true', ':', 'mapfile', 'readarray'])
/** Code that writes, runs or reaches out, beyond {@link NETWORK_CODE}: a one-liner that filters a download may not contain it (`sys.stdout.write` is output and is fine). Every quantifier is single, so it is linear. */
const WRITES_OR_RUNS = /\bopen\s*\(|(?<!stdout\.)\bwrite\w*\s*\(|appendFile|createWriteStream|(?<!["'[])\b(?:system|exec\w*|spawn\w*|popen\w*)\s*[("'%]|subprocess|child_process|shutil|\bsocket\b|\bunlink|\brename|\beval\b|__import__|importlib|File\.|IO\.|Dir\.|FileUtils|Open3|Kernel|\b(?:rm|rmdir|mkdir|chmod|chown|copy|symlink|link|truncate|mv|move)\w*\s*\(/
/** Ruby runs a command with a backquote or `%x`; in JavaScript a backquote is a template string, so this is read for Ruby alone. */
const RUBY_RUNS = /`|%x[{([]/

/** Whether a `sed` script has an `e` command or flag, which runs the line as a command (GNU sed). The letter alone is everywhere in a script, so this reads where a command or a flag can stand and refuses a look-alike (`s/a/e /`). */
const SED_RUNS = /(?:^|[;{}]\s*)e(?:\s|;|}|$)|\/[gIpimM0-9w]*e[gIpimM0-9w]*(?:\s|;|}|$)|[0-9$]e(?:\s|;|}|$)/

/** Whether a `sed` call writes a file, runs a script file or runs a command: `-i`, `--in-place`, `-f`, a `w`/`W` command or flag, an `e` command or flag. */
function sedWrites(args: readonly string[]): boolean {
	if (args.some((word) => word.startsWith('--in-place') || word.startsWith('--file') || (/^-[A-Za-z]*[if]/.test(word) && !word.startsWith('--')))) return true
	const scripts = args.map((word) => word.replace(/^(?:--expression=|-e)/, '')).filter((word) => !isFlag(word))
	return scripts.some((word) => /(?:^|[/;{}\s0-9$])[wW]\s+\S/.test(word) || SED_RUNS.test(word))
}

/** Whether an `awk` call runs a command, writes a file or reads a program file. A `>` that is a comparison, not after `print`, is fine. */
function awkRuns(args: readonly string[]): boolean {
	if (args.some((word) => /^(?:-[fiE]|--file|--include|--exec)/.test(word))) return true
	const text = args.filter((word) => !isFlag(word)).join(' ')
	if (/\bsystem\s*\(|\|\s*getline|\|&/.test(text)) return true
	// A `print` or `printf` with a `>` or `|` later in the same statement redirects or pipes. Statement by statement: one pattern over the whole text is quadratic on `print print print ...`.
	for (const statement of text.split(/[;}\n]/)) {
		const at = statement.search(/\bprintf?\b/)
		if (at >= 0 && /[>|]/.test(statement.slice(at))) return true
	}
	return false
}

/** Whether a call is one of the text filters, used so that it cannot write, run or fetch (`sort -o`, `rg --pre`, `sed -i`, `awk system(...)`, a one-liner that opens files). */
function isTextSink(call: Call): boolean {
	const { tool, args } = call
	if (TEXT_SINKS.has(tool)) {
		if (tool === 'sed') return !sedWrites(args)
		if (tool === 'awk') return !awkRuns(args)
		if (tool === 'sort') return !args.some((word) => word.startsWith('--output') || word.startsWith('--compress-program') || (/^-[A-Za-z]*o/.test(word) && !word.startsWith('--')))
		if (tool === 'uniq') return operandsOf(args, new Set(['-f', '-s', '-w'])).length < 2
		if (tool === 'rg') return !args.some((word) => word.startsWith('--pre') && !word.startsWith('--pre-glob') || word.startsWith('--hostname-bin'))
		return true
	}
	const kind = interpreterOf(tool)
	if (kind === undefined) return false
	const scan = scanInterpreter(kind, args)
	// `python3 -m json.tool` with options and no file operands is the usual pretty-printer.
	if (kind.name === 'python' && scan.module === 'json.tool') return args.slice(scan.after).every((word) => isFlag(word) || /^\d+$/.test(word))
	// A one-liner that is given as text and neither writes, runs nor reaches out; the strict reading of "read-only".
	if (kind.name !== 'python' && kind.name !== 'node' && kind.name !== 'ruby') return false
	if (scan.codes.length === 0) return false
	const text = [scan.head, ...scan.codes].join(' ')
	return !looksNetwork(kind, text) && !WRITES_OR_RUNS.test(text) && !(kind.name === 'ruby' && RUBY_RUNS.test(text))
}

/** What a later command in a pipeline does with a download that is piped into it, or `undefined` when it is a text-only filter. */
function sinkHit(fetcher: string, call: Call): string | undefined {
	const piped = `\`${fetcher}\` is piped into \`${call.tool}\``
	if (call.cmd.grouped) return `${piped}, a group of commands that this rule does not follow`
	if (call.xargs) return `${piped} through xargs, which turns the download into arguments`
	if (readsProgramFromStdin(call)) return `${piped}, which would run what it downloads`
	if (['tar', 'bsdtar', 'gtar'].includes(call.tool)) {
		const first = call.args[0] ?? ''
		const old = /^[A-Za-z]+$/.test(first) && first.includes('x')
		if (old || call.args.some((word) => word === '--extract' || word === '--get' || /^-[A-Za-z]*x[A-Za-z]*$/.test(word))) return `${piped}, which would unpack it to disk`
	}
	if (call.tool === 'tee' && call.args.some((word) => !isFlag(word))) return `${piped}, which would save it to a file`
	if (call.tool === 'dd' && call.args.some((word) => word.startsWith('of=') && isFile(word.slice(3)))) return `${piped}, which would save it to a file`
	if (call.cmd.redirects.some(writesFile)) return `${piped}, whose output is redirected into a file`
	if (!isTextSink(call)) return `${piped}, which is not one of the text-only filters this rule lets read a download (jq, head, tail, grep, rg, wc, less, more, cat, sort, uniq, cut, tr, sed, awk, or a read-only python, node or ruby one-liner)`
	return undefined
}

const TOO_COMPLEX = 'the command is too complex to read (too large, nested too deeply or too slow to expand), and this profile reads every command before it runs'
/** What the whole judgement may take: the reader keeps its own deadline, and this covers the pass over what it found. */
const JUDGE_MS = 750

/**
 * Why a command is a download or a clone straight to disk, or `undefined` when it is not. `what` names the tool that was
 * found. The first command found wins; the rest of the text is not repeated. A command too large, too deeply nested or too slow
 * to read is a hit (the path rules refuse such text too), and so is any failure while reading: this rule fails closed.
 */
export function refuseDownload(
	command: string,
	route: DownloadRoute,
	rules: GuardRules,
	cwds: readonly string[],
	deadlineMs = JUDGE_MS,
	allowedWorkspaces: readonly string[] = cwds,
	preparsed?: readonly SimpleCommand[] | null | undefined,
): DownloadHit | undefined {
	try {
		return judge(command, route, rules, cwds, deadlineMs, allowedWorkspaces, preparsed)
	} catch {
		return { what: TOO_COMPLEX }
	}
}

function judge(
	command: string,
	route: DownloadRoute,
	rules: GuardRules,
	cwds: readonly string[],
	deadlineMs: number,
	allowedWorkspaces: readonly string[],
	preparsed?: readonly SimpleCommand[] | null | undefined,
): DownloadHit | undefined {
	const started = Date.now()
	const commands = preparsed === undefined ? readCommands(command, rules, cwds, deadlineMs) : (preparsed ?? undefined)
	if (commands === undefined) return { what: TOO_COMPLEX }
	const enabled = new Set(route.commands)
	const calls = commands.map(resolve)
	const replaced = new Set<SimpleCommand>()
	const markReplaced = (cmd: SimpleCommand): void => {
		if (replaced.has(cmd)) return
		replaced.add(cmd)
		for (const child of cmd.holds) markReplaced(child)
		for (const child of cmd.inside) markReplaced(child)
	}
	for (const [index, cmd] of commands.entries()) {
		if (calls[index]?.replaces === true) markReplaced(cmd)
	}
	const resolvedCalls = replaced.size === 0
		? calls
		: calls.map((call, index) => {
			const cmd = commands[index]
			return call !== undefined && cmd !== undefined && replaced.has(cmd) && !call.replaces ? { ...call, replaces: true } : call
		})
	const anyDirChange = resolvedCalls.some((call) => call?.tool === 'cd' || call?.tool === 'pushd' || call?.tool === 'popd') || commands.some((cmd) => prefixChangesDir(cmd.prefix))
	let callOf: Map<SimpleCommand, Call | undefined> | undefined
	const fetcherOf = (call: Call | undefined): string | undefined => {
		const group = call === undefined ? undefined : groupOf(call)?.group
		return group !== undefined && FETCHERS.has(group) && enabled.has(group) ? group : undefined
	}
	/** The first curl or wget among commands that a substitution, a script or a group holds. */
	const fetcherIn = (list: readonly SimpleCommand[]): string | undefined => {
		if (list.length === 0) return undefined
		if (callOf === undefined) {
			callOf = new Map<SimpleCommand, Call | undefined>()
			for (const [index, cmd] of commands.entries()) callOf.set(cmd, resolvedCalls[index])
		}
		for (const held of list) {
			const found = fetcherOf(callOf.get(held))
			if (found !== undefined) return found
		}
		return undefined
	}
	/** For each depth, the first download in the pipeline being read there: one name, so a pipeline of any length costs one step per command. */
	const downloads = new Map<number, string | undefined>()
	for (const [index, cmd] of commands.entries()) {
		if ((index & 255) === 0 && Date.now() - started > deadlineMs) return { what: TOO_COMPLEX }
		const call = resolvedCalls[index]
		if (call === undefined) continue
		// `$(curl ...) args`, or a here-document that a shell reads and that holds one: what the download says is run as a command.
		if (onlyUnknown(call.tool)) {
			const supplier = fetcherIn(cmd.inside)
			if (supplier !== undefined) return { what: `\`${supplier}\` supplies the command that runs` }
		}
		const earlier = cmd.piped ? downloads.get(cmd.depth) : undefined
		const own = fetcherOf(call)
		const inside = fetcherIn(cmd.inside)
		// A command whose words or script hold a download (`echo "$(curl ...)"`, `bash -c 'curl ...'`, `( curl ...; true )`) passes it on to what the pipe feeds.
		const carried = own === undefined ? inside ?? fetcherIn(cmd.holds) : undefined
		const nextDownload = earlier ?? own ?? carried
		if (nextDownload !== undefined || downloads.has(cmd.depth)) downloads.set(cmd.depth, nextDownload)
		const grouped = groupOf(call)
		if (grouped !== undefined && enabled.has(grouped.group)) {
			const what = ownHit(grouped.group, grouped.args, call, cwds, allowedWorkspaces, rules, anyDirChange, grouped.launcher)
			if (what !== undefined) return { what }
		}
		// Something that was downloaded earlier in this pipeline arrives here.
		if (earlier !== undefined) {
			const what = sinkHit(earlier, call)
			if (what !== undefined) return { what }
		}
		if (carried === undefined) continue
		const label = call.tool === GROUP ? 'a group of commands' : `\`${call.tool}\``
		// What a download that a substitution or a script made is then written to, run as, or fed to.
		if (cmd.redirects.some(writesFile)) return { what: `\`${carried}\` output is captured inside ${label} and written to a file` }
		if (inside !== undefined) {
			if (runsItsArguments(call) || readsProgramFromStdin(call)) return { what: `\`${inside}\` supplies the program that ${label} runs` }
			if (cmd.procSubst && !isTextSink(call)) return { what: `\`${inside}\` is read through a process substitution by ${label}, which is not a text-only filter` }
			if (cmd.redirects.some((redirect) => redirect.op === '<<<' || redirect.op === '<<' || redirect.op === '<<-' || redirect.op === '<') && !isTextSink(call) && !STDIN_READERS.has(call.tool)) {
				return { what: `\`${inside}\` is fed to ${label} as its input, which is not a text-only filter` }
			}
		}
	}
	return undefined
}
