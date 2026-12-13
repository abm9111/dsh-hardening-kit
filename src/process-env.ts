import { posix } from 'node:path'
import { expandHome, fold, readCommands, resolveCandidates, stripFirmlink, stripOpenPrefixes, type GuardRules, type SimpleCommand } from './paths.ts'

const PS_VALUE_SHORT = new Set(['p', 'o', 'O', 'u', 'U', 'G', 'g', 't', 's', 'k'])
const PS_VALUE_LONG = new Set([
	'--pid',
	'--ppid',
	'--user',
	'--User',
	'--group',
	'--Group',
	'--tty',
	'--format',
	'--sort',
	'--cols',
	'--columns',
	'--lines',
	'--sid',
	'--quick-pid',
])
const PS_BSD_VALUE = new Set(['p', 'o', 'O', 'U', 'G', 't', 'k'])
const MULTI_CALL_BINS = new Set(['busybox', 'toybox'])
const SCRIPT_INTERPRETER_RE = /^(?:python(?:\d+(?:\.\d+)*)?|node|bun|deno|ruby|perl|php|swift|gawk|mawk|nawk|awk)$/
const PROC_ENVIRON_RE = /^\/proc\/.+\/environ$/
const PROC_SEARCH_ROOT_RE = /^\/proc(?:\/(?:\d+|self|thread-self)(?:\/task(?:\/\d+)?|\/root(?:\/proc(?:\/(?:\d+|self|thread-self)(?:\/task(?:\/\d+)?)?)?)?)?)?$/
const INLINE_PROC_ENVIRON_RE = /\/proc\/[^\s"'`),;\\]*\/environ\b/i

function normalizeProcPath(raw: string): string {
	const cleaned = stripFirmlink(stripOpenPrefixes(raw.replace(/\/+/g, '/')))
	return fold(posix.normalize(cleaned))
}

function isProcEnvironPath(word: string, cwds: readonly string[], rules: GuardRules): boolean {
	const bases = cwds.length > 0 ? cwds : [rules.home]
	const expanded = expandHome(word, rules.home)
	const candidates = [expanded]
	if (/^~[^/\s]+\//.test(word)) {
		const rest = word.replace(/^~[^/\s]+\//, '')
		candidates.push(posix.resolve('/root', rest), posix.resolve('/home/user', rest))
	}
	for (const candidate of candidates) {
		if (candidate.startsWith('/')) {
			if (PROC_ENVIRON_RE.test(normalizeProcPath(candidate))) return true
		} else {
			for (const cwd of bases) {
				if (PROC_ENVIRON_RE.test(normalizeProcPath(posix.resolve(cwd, candidate)))) return true
			}
		}
	}
	return false
}

/**
 * Refuse file-tool access (`read`, `read_image`, `write`, `edit`, `str_replace_editor`, `working_directory`)
 * targeting `/proc/<pid>/environ` or nested `/proc/.../environ` variants.
 */
export function refuseProcEnvironFile(path: string, cwds: readonly string[], rules: GuardRules): string | undefined {
	if (isProcEnvironPath(path, cwds, rules) || resolveCandidates(path, cwds, rules).some((candidate) => PROC_ENVIRON_RE.test(candidate))) {
		return 'a /proc process environment file'
	}
	return undefined
}

/**
 * Refuse `grep` / `glob` search roots targeting `/proc`, `/proc/<pid>`, `/proc/<pid>/task/...`, or `/proc/.../environ`.
 */
export function refuseProcEnvironSearchRoot(path: string, cwds: readonly string[], rules: GuardRules): string | undefined {
	const direct = refuseProcEnvironFile(path, cwds, rules)
	if (direct !== undefined) return direct
	if (resolveCandidates(path, cwds, rules).some((candidate) => PROC_SEARCH_ROOT_RE.test(candidate))) {
		return 'a /proc folder that exposes process environment files'
	}
	return undefined
}

function procCandidates(word: string): string[] {
	const out = [word]
	const eq = word.indexOf('=')
	if (eq >= 0) out.push(word.slice(eq + 1))
	if (/^-[A-Za-z]\//.test(word)) out.push(word.slice(2))
	return out
}

function collapseStringConcat(text: string): string {
	let current = text
	for (let pass = 0; pass < 16; pass += 1) {
		const next = current.replace(/"\s*[&+.]\s*"|'\s*[&+.]\s*'/g, '')
		if (next === current) break
		current = next
	}
	return current
}

const PYTHON_VALUE_FLAGS = new Set(['-W', '-X', '-Q', '--check-hash-based-pycs'])
const PHP_VALUE_FLAGS = new Set(['-c', '-d', '-z'])
const NODE_VALUE_FLAGS = new Set(['-r', '--require', '--import', '-C', '--conditions', '--loader', '--env-file'])
const DENO_VALUE_FLAGS = new Set(['--ext', '--import-map', '--config', '-c'])
const RUBY_VALUE_FLAGS = new Set(['-I', '-r', '-C', '-E', '-F', '-K'])
const PERL_VALUE_FLAGS = new Set(['-I', '-M', '-m', '-x'])
const AWK_VALUE_FLAGS = new Set(['-F', '-v'])

function extractInterpreterInlineBodies(bin: string, argv: readonly string[]): readonly string[] {
	const bodies: string[] = []
	if (bin.startsWith('python')) {
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--' || arg === '-' || arg === '-m' || arg.startsWith('-m') || !arg.startsWith('-')) break
			if (arg === '-c') {
				const body = argv[i + 1]
				if (body !== undefined) { bodies.push(body); i += 1 }
			} else if (arg.startsWith('-c') && arg.length > 2) {
				bodies.push(arg.slice(2))
			} else if (PYTHON_VALUE_FLAGS.has(arg)) {
				i += 1
			}
		}
		return bodies
	}
	if (bin === 'php') {
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--' || arg === '-' || arg === '-f' || !arg.startsWith('-')) break
			if (arg === '-r' || arg === '-B' || arg === '-R' || arg === '-E') {
				const body = argv[i + 1]
				if (body !== undefined) { bodies.push(body); i += 1 }
			} else if ((arg.startsWith('-r') || arg.startsWith('-B') || arg.startsWith('-R') || arg.startsWith('-E')) && arg.length > 2) {
				bodies.push(arg.slice(2))
			} else if (PHP_VALUE_FLAGS.has(arg)) {
				i += 1
			}
		}
		return bodies
	}
	if (bin === 'node' || bin === 'bun') {
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--' || arg === '-' || !arg.startsWith('-')) break
			if (arg === '-e' || arg === '-p' || arg === '--eval' || arg === '--print') {
				const body = argv[i + 1]
				if (body !== undefined) { bodies.push(body); i += 1 }
			} else if ((arg.startsWith('-e') || arg.startsWith('-p')) && arg.length > 2) {
				bodies.push(arg.slice(2))
			} else if (arg.startsWith('--eval=') || arg.startsWith('--print=')) {
				bodies.push(arg.slice(arg.indexOf('=') + 1))
			} else if (NODE_VALUE_FLAGS.has(arg)) {
				i += 1
			}
		}
		return bodies
	}
	if (bin === 'deno') {
		if (argv[1] !== 'eval') return bodies
		for (let i = 2; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--') {
				for (let j = i + 1; j < argv.length; j += 1) bodies.push(argv[j] ?? '')
				break
			}
			if (DENO_VALUE_FLAGS.has(arg)) { i += 1; continue }
			if (!arg.startsWith('-')) bodies.push(arg)
		}
		return bodies
	}
	if (bin === 'ruby') {
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--' || arg === '-' || !arg.startsWith('-')) break
			if (arg === '-e') {
				const body = argv[i + 1]
				if (body !== undefined) { bodies.push(body); i += 1 }
			} else if (arg.startsWith('-e') && arg.length > 2) {
				bodies.push(arg.slice(2))
			} else if (RUBY_VALUE_FLAGS.has(arg)) {
				i += 1
			}
		}
		return bodies
	}
	if (bin === 'perl') {
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--' || arg === '-' || !arg.startsWith('-')) break
			if (arg === '-e' || arg === '-E') {
				const body = argv[i + 1]
				if (body !== undefined) { bodies.push(body); i += 1 }
			} else if ((arg.startsWith('-e') || arg.startsWith('-E')) && arg.length > 2) {
				bodies.push(arg.slice(2))
			} else if (PERL_VALUE_FLAGS.has(arg)) {
				i += 1
			}
		}
		return bodies
	}
	if (bin === 'swift') {
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--' || !arg.startsWith('-')) break
			if (arg === '-e') {
				const body = argv[i + 1]
				if (body !== undefined) { bodies.push(body); i += 1 }
			}
		}
		return bodies
	}
	// awk / gawk / mawk / nawk
	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
		if (arg === '--') {
			const next = argv[i + 1]
			if (next !== undefined) bodies.push(next)
			break
		}
		if (arg === '-f' || arg === '--file') return []
		if (AWK_VALUE_FLAGS.has(arg)) { i += 1; continue }
		if (arg.startsWith('-')) continue
		bodies.push(arg)
		break
	}
	return bodies
}

function checkInterpreterProcEnviron(bin: string, cmd: SimpleCommand): string | undefined {
	const hereStrings = cmd.redirects.filter((redir) => redir.op === '<<<').map((redir) => redir.target)
	const bodies = [...extractInterpreterInlineBodies(bin, cmd.argv), ...hereStrings, ...cmd.stdin]
	for (const body of bodies) {
		if (INLINE_PROC_ENVIRON_RE.test(collapseStringConcat(body))) {
			return 'a read of /proc process environment data'
		}
	}
	return undefined
}

function checkFindProcEnviron(argv: readonly string[], cwds: readonly string[], rules: GuardRules): string | undefined {
	const paths: string[] = []
	let optStart = argv.length
	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
		if (arg.startsWith('-') || arg === '(' || arg === '!' || arg === ',') {
			optStart = i
			break
		}
		paths.push(arg)
	}
	if (paths.length === 0) paths.push('.')
	const hitsProc = paths.some((raw) => {
		const expanded = expandHome(raw, rules.home)
		const resolved = expanded.startsWith('/') ? [expanded] : cwds.map((cwd) => posix.resolve(cwd, expanded))
		return resolved.some((candidate) => {
			const norm = normalizeProcPath(candidate)
			return norm === '/proc' || norm.startsWith('/proc/')
		})
	})
	if (!hitsProc) return undefined
	for (let i = optStart; i < argv.length; i += 1) {
		const token = fold(argv[i] ?? '')
		if (token === 'environ' || token.includes('environ')) {
			return 'a read of /proc process environment data'
		}
	}
	return undefined
}

function checkPsCommand(argv: readonly string[]): string | undefined {
	for (let i = 1; i < argv.length; i++) {
		const arg = argv[i] ?? ''
		if (arg === '--') break
		if (arg.startsWith('--')) {
			if (!arg.includes('=') && PS_VALUE_LONG.has(arg)) i += 1
			continue
		}
		if (arg.startsWith('-') && arg.length > 1) {
			for (let j = 1; j < arg.length; j++) {
				const ch = arg[j] ?? ''
				if (ch === 'E') return 'a ps command that dumps process environments'
				if (PS_VALUE_SHORT.has(ch)) {
					if (j + 1 === arg.length) i += 1
					break
				}
			}
			continue
		}
		const prev = argv[i - 1] ?? ''
		if (/^-[^-]*C$/.test(prev)) continue
		if (/^[A-Za-z][A-Za-z0-9]*$/.test(arg)) {
			for (let j = 0; j < arg.length; j++) {
				const ch = arg[j] ?? ''
				if (ch === 'e' || ch === 'E') return 'a ps command that dumps process environments'
				if (PS_BSD_VALUE.has(ch)) {
					if (j + 1 === arg.length && i + 1 < argv.length && !(argv[i + 1] ?? '').startsWith('-')) i += 1
					break
				}
			}
		}
	}
	return undefined
}

function cdTarget(argv: readonly string[]): string | undefined {
	let afterDash = false
	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
		if (!afterDash && arg === '--') { afterDash = true; continue }
		if (!afterDash && arg.startsWith('-') && arg !== '-') continue
		return arg
	}
	return undefined
}

function visitCommands(commands: readonly SimpleCommand[], cwds: readonly string[], rules: GuardRules): string | undefined {
	const activeCwds = [...(cwds.length > 0 ? cwds : [rules.home])]
	for (const cmd of commands) {
		const first = cmd.argv[0]
		if (first !== undefined) {
			const bin = fold(posix.basename(first))
			if (bin === 'ps') {
				const why = checkPsCommand(cmd.argv)
				if (why !== undefined) return why
			} else if (MULTI_CALL_BINS.has(bin) && cmd.argv[1] !== undefined && fold(posix.basename(cmd.argv[1])) === 'ps') {
				const why = checkPsCommand(cmd.argv.slice(1))
				if (why !== undefined) return why
			} else if (bin === 'find') {
				const why = checkFindProcEnviron(cmd.argv, activeCwds, rules)
				if (why !== undefined) return why
			} else if (bin === 'cd' || bin === 'pushd') {
				const dir = cdTarget(cmd.argv)
				if (dir !== undefined && dir !== '') {
					const expanded = expandHome(dir, rules.home)
					const targets = expanded.startsWith('/') ? [expanded] : activeCwds.map((cwd) => posix.resolve(cwd, expanded))
					for (const target of targets) {
						const norm = posix.normalize(stripFirmlink(stripOpenPrefixes(target.replace(/\/+/g, '/'))))
						if (!activeCwds.includes(norm)) activeCwds.push(norm)
					}
				}
			}
			if (SCRIPT_INTERPRETER_RE.test(bin)) {
				const why = checkInterpreterProcEnviron(bin, cmd)
				if (why !== undefined) return why
			}
		}
		for (const word of cmd.argv) {
			if (procCandidates(word).some((candidate) => isProcEnvironPath(candidate, activeCwds, rules))) return 'a read of /proc process environment data'
		}
		for (const redir of cmd.redirects) {
			if (procCandidates(redir.target).some((candidate) => isProcEnvironPath(candidate, activeCwds, rules))) return 'a read of /proc process environment data'
		}
		const inside = visitCommands(cmd.inside, activeCwds, rules)
		if (inside !== undefined) return inside
		const held = visitCommands(cmd.holds, activeCwds, rules)
		if (held !== undefined) return held
	}
	return undefined
}

/**
 * Refuse commands that dump another process's environment variables (`ps -E`, BSD `ps e`/`auxe`, or
 * reading `/proc/<pid>/environ`). A text tripwire matching `paths.ts` command parsing.
 */
export function refuseProcessEnvDump(command: string, rules: GuardRules, cwds: readonly string[]): string | undefined {
	const commands = readCommands(command, rules, cwds)
	if (commands === undefined) return 'a command too complex or large to check for process-environment reads'
	return visitCommands(commands, cwds, rules)
}
