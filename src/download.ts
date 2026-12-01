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
import { basename } from 'node:path'
import { fold, readCommands, UNKNOWN, type GuardRules, type Redirect, type SimpleCommand } from './paths.ts'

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

/** Validate the `downloadRoute` value of the plugin row. Absent (or null) is off; anything else that is not exactly right throws, so a typo cannot leave the rule silently off or weakened. */
export function parseDownloadRoute(raw: unknown): DownloadRoute | undefined {
	if (raw === undefined || raw === null) return undefined
	if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error('dsh-hardening-kit: downloadRoute must be a mapping with a message (and, optionally, commands)')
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

/** Prefixes that run the command after them, beyond the ones the shared reader skips (`env`, `sudo`, `time`, `nohup`, ...). */
const EXTRA_WRAPPERS = new Set(['builtin', 'setsid', 'ionice', 'torsocks', 'torify', 'proxychains', 'proxychains4', 'unbuffer', 'arch'])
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

function resolve(cmd: SimpleCommand): Call | undefined {
	let at = 0
	while (EXTRA_WRAPPERS.has(nameOf(cmd.argv[at]))) {
		at++
		while (at < cmd.argv.length && (isFlag(cmd.argv[at] ?? '') || /^\d+$/.test(cmd.argv[at] ?? ''))) at++
	}
	const first = cmd.argv[at]
	if (first === undefined) return undefined
	const tool = onlyUnknown(first) ? lookedUp(cmd) ?? nameOf(first) : nameOf(first)
	return { tool, args: cmd.argv.slice(at + 1), cmd, xargs: cmd.via.includes('xargs'), replaces: xargsReplaces(cmd.prefix) }
}

/** Whether the `xargs` in a command's prefix was given a replacement string (`-I{}`, `-I %`, `-i`, `-J %`, `--replace=@`). */
function xargsReplaces(prefix: readonly string[]): boolean {
	const at = prefix.findIndex((word) => nameOf(word) === 'xargs')
	return at >= 0 && prefix.slice(at + 1).some((word) => /^(?:-[IJi]|--replace)/.test(word))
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
const CURL_FILE_OPTIONS = ['--output', '--output-dir', '--remote-name', '--remote-name-all', '--remote-header-name', '--config']
const WGET_FILE_OPTIONS = ['--output-document', '--directory-prefix', '--input-file']
/** Whether `name` (`--out`, `--remote-n`) is an abbreviation of, or is, one of `options`. The bare `--` is not. */
const abbreviates = (name: string, options: readonly string[]): boolean => name.length > 2 && options.some((option) => option.startsWith(name))

/** The tool group a call belongs to (a name from {@link DOWNLOAD_COMMANDS}) and the arguments that group reads. */
function groupOf(call: Call): { readonly group: string; readonly args: readonly string[] } | undefined {
	const { tool, args } = call
	if (['curl', 'wget', 'git', 'gh', 'npm', 'aria2c', 'axel', 'svn', 'hg', 'scp', 'rsync', 'sftp', 'ruby', 'perl'].includes(tool)) return { group: tool, args }
	if (/^pip[0-9.]*$/.test(tool)) return { group: 'pip', args }
	if (tool === 'uv' && args[0] === 'pip') return { group: 'pip', args: args.slice(1) }
	if (/^python[0-9.]*$/.test(tool)) {
		const module = args.indexOf('-m')
		return module >= 0 && args[module + 1] === 'pip' ? { group: 'pip', args: args.slice(module + 2) } : { group: 'python', args }
	}
	if (tool === 'node' || tool === 'nodejs') return { group: 'node', args }
	return undefined
}

/** The operands of a command: its words that are not options, skipping the value of an option that takes one. */
function operandsOf(args: readonly string[], valued: ReadonlySet<string>): string[] {
	const out: string[] = []
	for (let i = 0; i < args.length; i++) {
		const word = args[i] ?? ''
		if (word === '--') { out.push(...args.slice(i + 1)); break }
		if (isFlag(word)) { if (valued.has(word)) i++ } else out.push(word)
	}
	return out
}

/** Whether a path argument names a place on this machine (an absolute, relative or home path, or a `file://` URL). */
const isLocalPath = (word: string): boolean => /^(?:\/|\.\.?(?:\/|$)|~|file:\/\/)/.test(word)

/** Whether a repository or copy source names another host: a URL, a transport helper (`ext::`), or `host:path` / `user@host:path`. */
function isRemoteSpec(word: string): boolean {
	if (isLocalPath(word)) return false
	return word.includes(UNKNOWN) || word.includes('://') || /^[A-Za-z][A-Za-z0-9+.-]*::/.test(word) || /^(?:[^/@\s:]+@)?[^/@\s:]+:/.test(word)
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
	rest = rest.replace(/:\d*$/, '').replace(/\.+$/, '')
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
	'--cert', '--key', '--capath', '--interface', '--limit-rate', '--max-filesize', '--dump-header', '--config', '--trace', '--trace-ascii', '--time-cond', '--continue-at', '--ftp-port', '--quote',
	'--proxy-header', '--oauth2-bearer', '--aws-sigv4', '--url-query', '--max-redirs', '--speed-limit', '--speed-time', '--keepalive-time', '--local-port', '--noproxy', '--proto', '--proto-redir', '--request-target',
])

const CURL_CONFIG = '`curl --config` takes its options (which can name a file to write) from a file this rule cannot read'

function curlHit(args: readonly string[], call: Call): string | undefined {
	let head = false
	let toDisk: string | undefined
	const urls: string[] = []
	for (let i = 0; i < args.length; i++) {
		const word = args[i] ?? ''
		if (word === '--') { urls.push(...args.slice(i + 1)); break }
		if (word.startsWith('--')) {
			const eq = word.indexOf('=')
			const name = eq < 0 ? word : word.slice(0, eq)
			const value = eq < 0 ? undefined : word.slice(eq + 1)
			const take = (): string | undefined => value ?? args[++i]
			if (name === '--head') head = true
			else if (name === '--remote-name' || name === '--remote-name-all') toDisk ??= `\`curl ${name}\` writes the response to a file named after the URL`
			else if (name === '--output') { const target = take(); if (target === undefined || isFile(target)) toDisk ??= '`curl --output` writes the response to a file' }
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
					if (letter === 'o' && (value === undefined || isFile(value))) toDisk ??= '`curl -o` writes the response to a file'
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

function wgetHit(args: readonly string[], call: Call): string | undefined {
	let document: string | undefined
	let hasDocument = false
	let input = false
	let spider = false
	let abbreviated: string | undefined
	const urls: string[] = []
	for (let i = 0; i < args.length; i++) {
		const word = args[i] ?? ''
		if (word === '--') { urls.push(...args.slice(i + 1)); break }
		if (word.startsWith('--')) {
			const eq = word.indexOf('=')
			const name = eq < 0 ? word : word.slice(0, eq)
			const value = eq < 0 ? undefined : word.slice(eq + 1)
			const take = (): string | undefined => value ?? args[++i]
			if (name === '--spider') spider = true
			else if (name === '--output-document') { hasDocument = true; document = take() }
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
				if (letter === 'O') { hasDocument = true; document = value }
				else if (letter === 'i') input = true
				break
			}
			continue
		}
		urls.push(word)
	}
	if (abbreviated !== undefined) return abbreviated
	if (spider) return undefined
	if (hasDocument && (document === undefined || isFile(document))) return '`wget -O` writes the response to a file'
	if (!hasDocument && (urls.length > 0 || input || call.xargs)) return '`wget` saves what it fetches to a file'
	if (call.cmd.redirects.some(writesFile)) return '`wget` output is redirected into a file'
	if (namesGithub(urls)) return '`wget` fetches from GitHub, which this profile reads only through the scanned route'
	return undefined
}

// ---------------------------------------------------------------------------------------------------------------------
// git, gh

const GIT_GLOBAL_VALUE = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env', '--attr-source'])
const GIT_CLONE_VALUE = new Set(['-b', '--branch', '-o', '--origin', '--depth', '-j', '--jobs', '--reference', '--reference-if-able', '--template', '--separate-git-dir', '--filter', '--shallow-since', '--shallow-exclude', '-u', '--upload-pack', '-c', '--config', '--bundle-uri', '--ref-format', '--revision', '--server-option'])
const GIT_FETCH_VALUE = new Set(['--depth', '--deepen', '-j', '--jobs', '--upload-pack', '--shallow-since', '--shallow-exclude', '-o', '--server-option', '--filter', '--refmap', '--negotiation-tip', '-s', '--strategy', '-X', '--strategy-option'])
const GIT_SUBMODULE_VALUE = new Set(['-b', '--branch', '--name', '--reference', '--depth', '--jobs', '-j'])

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
		const source = operandsOf(rest, GIT_CLONE_VALUE)[0]
		const submodules = rest.some((word) => word === '--recursive' || word === '--recurse-submodules' || word.startsWith('--recurse-submodules=') || word === '--shallow-submodules')
		if (source === undefined) return call.xargs ? '`git clone` clones the repositories it is given' : undefined
		// A clone from a place on this machine downloads nothing, unless it also fetches submodules from their own URLs.
		return isRemoteSpec(source) || submodules ? '`git clone` copies a repository from another place' : undefined
	}
	if (sub === 'fetch' || sub === 'pull') {
		const source = operandsOf(rest, GIT_FETCH_VALUE)[0]
		// With no source, or a remote's name, the remote is wherever its URL points: that is a download.
		return source !== undefined && isLocalPath(source) ? undefined : `\`git ${sub}\` downloads from a remote`
	}
	if (sub === 'archive') return rest.some((word) => word === '--remote' || word.startsWith('--remote=')) ? '`git archive --remote` downloads an archive from a remote' : undefined
	if (sub === 'remote') return operandsOf(rest, new Set())[0] === 'update' ? '`git remote update` downloads from every remote' : undefined
	if (sub === 'submodule') {
		const [verb, source] = operandsOf(rest, GIT_SUBMODULE_VALUE)
		if (verb === 'update') return '`git submodule update` downloads submodules from their recorded URLs'
		if (verb === 'add' && source !== undefined && isRemoteSpec(source)) return '`git submodule add` clones a repository from another place'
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
		if (/\/(?:tarball|zipball)(?:\/|\s|\?|$)/i.test(text) || /\/assets\/\d/.test(text) || /octet-stream|vnd\.github(?:\.v3)?\.raw/i.test(text)) return '`gh api` downloads an archive, a release asset or raw file content'
	}
	return undefined
}

// ---------------------------------------------------------------------------------------------------------------------
// Package tools, other downloaders, copies

const PIP_VALUE = new Set(['-r', '--requirement', '-c', '--constraint', '-i', '--index-url', '--extra-index-url', '-f', '--find-links', '-t', '--target', '--prefix', '--root', '--python', '--platform', '--abi', '--implementation', '--python-version', '--src', '--cache-dir', '--proxy', '--cert', '--client-cert', '--timeout', '--retries', '--log', '--trusted-host', '--exists-action', '--upgrade-strategy', '--config-settings', '-C', '--only-binary', '--no-binary', '--progress-bar', '--root-user-action', '-d', '--dest'])
const isUrlSpec = (word: string): boolean => word.includes('://') || /^(?:git|hg|svn|bzr)\+/.test(word)

function pipHit(args: readonly string[]): string | undefined {
	const at = args.findIndex((word) => word === 'install' || word === 'download')
	if (at < 0) return undefined
	if (args[at] === 'download') return '`pip download` fetches packages to disk'
	const rest = args.slice(at + 1)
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
/** An npm spec that is not a registry name: a URL, a git or host prefix, or the `owner/repo` shorthand for GitHub. */
const isNpmRemote = (word: string): boolean => word.includes('://') || /^(?:git\+|git:|git@|github:|gitlab:|bitbucket:|gist:)/.test(word) || /^(?![@./~])[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:#\S*)?$/.test(word)

function npmHit(args: readonly string[]): string | undefined {
	const at = args.findIndex((word) => NPM_VERBS.has(word))
	if (at < 0) return undefined
	const verb = args[at] === 'pack' ? 'pack' : 'install'
	return operandsOf(args.slice(at + 1), NPM_VALUE).some(isNpmRemote) ? `\`npm ${verb}\` fetches a package from a URL or a repository, not from the registry` : undefined
}

const INFO_FLAGS = new Set(['-h', '--help', '-V', '--version'])
/** Tools that only download: refused unless they were asked for help or their version. */
function onlyDownloads(tool: string, args: readonly string[], call: Call): string | undefined {
	return call.xargs || (args.length > 0 && !args.every((word) => INFO_FLAGS.has(word))) ? `\`${tool}\` downloads what it is given` : undefined
}

const SVN_VALUE = new Set(['--username', '--password', '--config-dir', '--config-option', '-r', '--revision', '-m', '--message', '-F', '--file'])
const HG_VALUE = new Set(['-R', '--repository', '--cwd', '--config', '--profile', '--color', '--pager'])

function copyHit(tool: string, args: readonly string[], valued: ReadonlySet<string>): string | undefined {
	const operands = operandsOf(args, valued)
	// The last operand is where it lands; every other one is a source.
	const sources = operands.length > 1 ? operands.slice(0, -1) : []
	return sources.some(isRemoteSpec) ? `\`${tool}\` copies files from a remote host` : undefined
}
const SCP_VALUE = new Set(['-c', '-D', '-F', '-i', '-J', '-l', '-o', '-P', '-S'])
const RSYNC_VALUE = new Set(['-e', '--rsh', '-f', '--filter', '--exclude', '--include', '--exclude-from', '--include-from', '--files-from', '--rsync-path', '--bwlimit', '--port', '--timeout', '--partial-dir', '--temp-dir', '-T', '--backup-dir', '--suffix', '--log-file', '--password-file', '-M', '--remote-option'])

// ---------------------------------------------------------------------------------------------------------------------
// Programs that read code (a text tripwire)

interface Interpreter { readonly shell: boolean; /** The option that carries the program as an argument. */ readonly code: RegExp }

function interpreterOf(tool: string): Interpreter | undefined {
	if (['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'csh', 'tcsh'].includes(tool)) return { shell: true, code: /^-[A-Za-z]*c$/ }
	if (/^python[0-9.]*$/.test(tool)) return { shell: false, code: /^-[A-Za-z]*c/ }
	if (tool === 'node' || tool === 'nodejs') return { shell: false, code: /^(?:-[A-Za-z]*[ep]|--eval(?:=|$)|--print(?:=|$))/ }
	if (tool === 'ruby') return { shell: false, code: /^-[A-Za-z]*e/ }
	if (tool === 'perl') return { shell: false, code: /^-[A-Za-z]*[eE]/ }
	if (tool === 'php') return { shell: false, code: /^-r/ }
	if (tool === 'lua' || tool === 'osascript') return { shell: false, code: /^-e/ }
	return undefined
}

/** Network code in a one-liner. A tripwire on words, not an analysis: `urllib.parse` trips it as `urllib.request` does. */
const NETWORK_CODE = /urlopen|urllib|requests\.get|\bfetch\(|https?['")\s]*\.(?:get|request)\(|Net::HTTP|LWP/

/** Whether this interpreter, as called, runs a program it reads from its standard input (`sh`, `bash -s`, `python3 -`, `node`). */
function readsProgramFromStdin(call: Call): boolean {
	const kind = interpreterOf(call.tool)
	if (kind === undefined || call.args.some((word) => kind.code.test(word))) return false
	if (/^python[0-9.]*$/.test(call.tool) && call.args.includes('-m')) return false
	const operands = call.args.filter((word) => !isFlag(word))
	return operands.length === 0 || operands[0] === '-' || (kind.shell && call.args.includes('-s'))
}

/** Whether this call runs the text of its arguments as a program (`eval`, `source`, `. file`, `bash -c`, `python -c`, a script path made by a substitution). */
function runsItsArguments(call: Call): boolean {
	if (call.tool === 'eval' || call.tool === 'source' || call.tool === '.') return true
	const kind = interpreterOf(call.tool)
	if (kind === undefined) return false
	if (call.args.some((word) => kind.code.test(word))) return true
	// A script path that is itself a substitution (`bash <(curl ...)`).
	const first = call.args.filter((word) => !isFlag(word))[0]
	return first !== undefined && onlyUnknown(first)
}

function scriptHit(group: string, call: Call): string | undefined {
	const kind = interpreterOf(call.tool)
	if (kind === undefined) return undefined
	const tripped = (text: string): boolean => NETWORK_CODE.test(text)
	if (call.args.some((word) => kind.code.test(word))) return tripped(call.args.join(' ')) ? `\`${call.tool}\` runs inline code that opens a network connection (${group} one-liner tripwire)` : undefined
	if (!readsProgramFromStdin(call)) return undefined
	const given = [...call.cmd.stdin, ...call.cmd.redirects.filter((redirect) => redirect.op === '<<<').map((redirect) => redirect.target)]
	return given.some(tripped) ? `\`${call.tool}\` runs code from its input that opens a network connection (${group} tripwire)` : undefined
}

// ---------------------------------------------------------------------------------------------------------------------
// Judging a command

/** What one call is, by the tool it runs; `undefined` when this guard has no objection to it alone. */
function ownHit(group: string, args: readonly string[], call: Call): string | undefined {
	// A request for help fetches nothing. git and gh read their own arguments first (`git -C dir pull --help`, `gh -R o/r release download -h`).
	if (group !== 'git' && group !== 'gh' && asksForHelp(args)) return undefined
	switch (group) {
		case 'curl': return curlHit(args, call)
		case 'wget': return wgetHit(args, call)
		case 'git': return gitHit(args, call)
		case 'gh': return ghHit(args)
		case 'pip': return pipHit(args)
		case 'npm': return npmHit(args)
		case 'aria2c': case 'axel': case 'sftp': return onlyDownloads(group, args, call)
		case 'svn': { const verb = operandsOf(args, SVN_VALUE)[0]; return verb === 'checkout' || verb === 'co' || verb === 'export' ? `\`svn ${verb}\` downloads a working copy` : undefined }
		case 'hg': { const verb = operandsOf(args, HG_VALUE)[0]; return verb === 'clone' || verb === 'pull' ? `\`hg ${verb}\` downloads a repository` : undefined }
		case 'scp': return copyHit('scp', args, SCP_VALUE)
		case 'rsync': return copyHit('rsync', args, RSYNC_VALUE)
		case 'python': case 'node': case 'ruby': case 'perl': return scriptHit(group, call)
		default: return undefined
	}
}

/** Tools whose download the next command in a pipeline would run or save. */
const FETCHERS = new Set(['curl', 'wget'])

/** What a later command in a pipeline does with a download that is piped into it, or `undefined`. */
function sinkHit(fetcher: string, call: Call): string | undefined {
	const piped = `\`${fetcher}\` is piped into \`${call.tool}\``
	if (readsProgramFromStdin(call)) return `${piped}, which would run what it downloads`
	if (['tar', 'bsdtar', 'gtar'].includes(call.tool)) {
		const first = call.args[0] ?? ''
		const old = /^[A-Za-z]+$/.test(first) && first.includes('x')
		if (old || call.args.some((word) => word === '--extract' || word === '--get' || /^-[A-Za-z]*x[A-Za-z]*$/.test(word))) return `${piped}, which would unpack it to disk`
	}
	if (call.tool === 'tee' && call.args.some((word) => !isFlag(word))) return `${piped}, which would save it to a file`
	if (call.tool === 'dd' && call.args.some((word) => word.startsWith('of=') && isFile(word.slice(3)))) return `${piped}, which would save it to a file`
	if (call.cmd.redirects.some(writesFile)) return `${piped}, whose output is redirected into a file`
	return undefined
}

/**
 * Why a command is a download or a clone straight to disk, or `undefined` when it is not. `what` names the tool that was
 * found. The first command found wins; the rest of the text is not repeated. A command too large or too deeply nested to
 * read is a hit (the path rules refuse such text too).
 */
export function refuseDownload(command: string, route: DownloadRoute, rules: GuardRules, cwds: readonly string[]): DownloadHit | undefined {
	const commands = readCommands(command, rules, cwds)
	if (commands === undefined) return { what: 'the command is too large or nested too deeply for the download rule to read, and this profile reads every command before it runs' }
	const enabled = new Set(route.commands)
	const calls = commands.map(resolve)
	const fetcherAt = (index: number): string | undefined => {
		const call = calls[index]
		const group = call === undefined ? undefined : groupOf(call)?.group
		return group !== undefined && FETCHERS.has(group) && enabled.has(group) ? group : undefined
	}
	/** For each depth, the first download in the pipeline being read there: one name, so a pipeline of any length costs one step per command. */
	const downloads = new Map<number, string | undefined>()
	for (const [index, cmd] of commands.entries()) {
		const call = calls[index]
		if (call === undefined) continue
		const earlier = cmd.piped ? downloads.get(cmd.depth) : undefined
		downloads.set(cmd.depth, earlier ?? fetcherAt(index))
		const grouped = groupOf(call)
		if (grouped !== undefined && enabled.has(grouped.group)) {
			const what = ownHit(grouped.group, grouped.args, call)
			if (what !== undefined) return { what }
		}
		// Something that was downloaded earlier in this pipeline arrives here.
		if (earlier !== undefined) {
			const what = sinkHit(earlier, call)
			if (what !== undefined) return { what }
		}
		// A program whose text a download supplies: `bash -c "$(curl ...)"`, `eval "$(wget -qO- ...)"`, `source <(curl ...)`.
		if (runsItsArguments(call)) {
			const found = cmd.inside.map(resolve).map((inner) => (inner === undefined ? undefined : groupOf(inner)?.group)).find((group) => group !== undefined && FETCHERS.has(group) && enabled.has(group))
			if (found !== undefined) return { what: `\`${found}\` supplies the program that \`${call.tool}\` runs` }
		}
	}
	return undefined
}
