import { posix } from 'node:path'
import { expandHome, fold, readCommands, resolveCandidates, stripFirmlink, stripOpenPrefixes, UNKNOWN, type GuardRules, type SimpleCommand } from './paths.ts'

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
const SCRIPT_INTERPRETER_RE = /^(?:python(?:\d+(?:\.\d+)*)?|node|bun|deno|ruby|perl|php|swift|lua(?:\d+(?:\.\d+)*)?|luajit|gawk|mawk|nawk|awk)$/
const PROC_PID = `(?:\\d+|self|thread-self|[^/]*[*?\\[${UNKNOWN}][^/]*)`
const PROC_ENVIRON_RE = new RegExp(`^\\/proc\\/(?:.+\\/)?${PROC_PID}(?:\\/task\\/${PROC_PID})?\\/environ$`)
const PROC_FD_MAP_MEM_RE = new RegExp(`^\\/proc\\/(?:.+\\/)?${PROC_PID}(?:\\/task\\/${PROC_PID})?\\/(?:fd|map_files|mem)(?:\\/.*)?$`)
const PROC_SEARCH_ROOT_RE = new RegExp(`^\\/proc(?:\\/${PROC_PID}(?:\\/task(?:\\/${PROC_PID})?|\\/fd|\\/map_files|\\/root(?:\\/proc(?:\\/${PROC_PID}(?:\\/task(?:\\/${PROC_PID})?|\\/fd|\\/map_files)?)?)?)?)?$`)
const INLINE_PROC_ENVIRON_RE = /\/proc\/[^"'`;\\\r\n]{1,80}\/(?:environ|fd|map_files|mem)(?:\b|\/)/i
const INLINE_PROC_LITERAL_RE = /(?:["'`]|\[\[)\/proc(?:\/|["'`]|\]\])/i
const INLINE_ENVIRON_LITERAL_RE = /(?:["'`]|\[\[)\/?(?:environ|fd|map_files|mem)(?:\/[^"'`\]]*)?(?:["'`]|\]\])/i

function normalizeProcPath(raw: string): string {
	const cleaned = stripFirmlink(stripOpenPrefixes(raw.replace(/\/+/g, '/')))
	return fold(posix.normalize(cleaned))
}

function isSensitiveProcPath(normalized: string): boolean {
	return PROC_ENVIRON_RE.test(normalized) || PROC_FD_MAP_MEM_RE.test(normalized)
}

function resolveProcTokens(raw: string, cwds: readonly string[], rules: GuardRules): string[] {
	const bases = cwds.length > 0 ? cwds : [rules.home]
	const expanded = expandHome(raw, rules.home)
	const rawCandidates = [expanded]
	if (/^~[^/\s]+\//.test(raw)) {
		const rest = raw.replace(/^~[^/\s]+\//, '')
		rawCandidates.push(posix.resolve('/root', rest), posix.resolve('/home/user', rest))
	}
	const out: string[] = []
	for (const candidate of rawCandidates) {
		if (candidate.startsWith('/')) {
			out.push(normalizeProcPath(candidate))
		} else {
			for (const cwd of bases) {
				out.push(normalizeProcPath(posix.resolve(cwd, candidate)))
			}
		}
	}
	return out
}

function isProcEnvironPath(word: string, cwds: readonly string[], rules: GuardRules): boolean {
	return resolveProcTokens(word, cwds, rules).some(isSensitiveProcPath)
}

/**
 * Refuse file-tool access (`read`, `read_image`, `write`, `edit`, `str_replace_editor`, `working_directory`)
 * targeting `/proc/<pid>/environ`, `/proc/<pid>/fd`, `/proc/<pid>/map_files`, `/proc/<pid>/mem`, or nested `/proc/...` variants.
 */
export function refuseProcEnvironFile(path: string, cwds: readonly string[], rules: GuardRules): string | undefined {
	if (isProcEnvironPath(path, cwds, rules) || resolveCandidates(path, cwds, rules).some(isSensitiveProcPath)) {
		return 'a /proc process environment, memory, or file-descriptor path'
	}
	return undefined
}

/**
 * Refuse `grep` / `glob` search roots targeting `/proc`, `/proc/<pid>`, `/proc/<pid>/task/...`, `/proc/<pid>/fd`, `/proc/<pid>/map_files`, `/proc/<pid>/root`, or `/proc/.../environ`.
 */
export function refuseProcEnvironSearchRoot(path: string, cwds: readonly string[], rules: GuardRules): string | undefined {
	const direct = refuseProcEnvironFile(path, cwds, rules)
	if (direct !== undefined) return direct
	if (
		resolveProcTokens(path, cwds, rules).some((candidate) => PROC_SEARCH_ROOT_RE.test(candidate)) ||
		resolveCandidates(path, cwds, rules).some((candidate) => PROC_SEARCH_ROOT_RE.test(candidate))
	) {
		return 'a /proc folder that exposes process environment or file-descriptor entries'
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
		const next = current
			.replace(/["']\s*(?:[&+.]|\.\.)\s*(?:[rbuRBU]{1,2})?["']/g, '')
			.replace(/(?<=[^=:,([\s])["']\s*(?:[rbuRBU]{1,2})?["']/g, '')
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
	if (bin.startsWith('lua')) {
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--' || arg === '-' || !arg.startsWith('-')) break
			if (arg === '-e') {
				const body = argv[i + 1]
				if (body !== undefined) { bodies.push(body); i += 1 }
			} else if (arg.startsWith('-e') && arg.length > 2) {
				bodies.push(arg.slice(2))
			} else if (arg === '-l') {
				i += 1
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
		const collapsed = collapseStringConcat(body)
		if (INLINE_PROC_ENVIRON_RE.test(collapsed) || (INLINE_PROC_LITERAL_RE.test(collapsed) && INLINE_ENVIRON_LITERAL_RE.test(collapsed))) {
			return 'a read of /proc process environment data'
		}
	}
	return undefined
}

const FIND_NON_PATH_TOKENS = new Set(['(', ')', '!', ',', ';', '+', '{}'])
const FIND_TRAVERSAL_FLAGS = new Set(['-H', '-L', '-P', '-D', '-O'])

function resolvesToProcSearchRoot(raw: string, cwds: readonly string[], rules: GuardRules): boolean {
	if (raw === '' || raw.startsWith('-') || FIND_NON_PATH_TOKENS.has(raw)) return false
	return resolveProcTokens(raw, cwds, rules).some((norm) => PROC_SEARCH_ROOT_RE.test(norm) || isSensitiveProcPath(norm))
}

function checkFindProcEnviron(argv: readonly string[], cwds: readonly string[], rules: GuardRules): string | undefined {
	let hasExplicitPrePath = false
	let inPrePaths = true
	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
		if (resolvesToProcSearchRoot(arg, cwds, rules)) {
			return 'a read of /proc process environment data'
		}
		if (inPrePaths) {
			if (arg === '-D' || arg === '-O') {
				const next = argv[i + 1]
				if (next !== undefined && resolvesToProcSearchRoot(next, cwds, rules)) {
					return 'a read of /proc process environment data'
				}
				i += 1
				continue
			}
			if (FIND_TRAVERSAL_FLAGS.has(arg)) continue
			if (arg.startsWith('-') || FIND_NON_PATH_TOKENS.has(arg)) {
				inPrePaths = false
			} else {
				hasExplicitPrePath = true
			}
		}
	}
	if (!hasExplicitPrePath && cwds.some((cwd) => PROC_SEARCH_ROOT_RE.test(normalizeProcPath(cwd)))) {
		return 'a read of /proc process environment data'
	}
	return undefined
}

const PROC_RECURSIVE_SEARCH_BINS = new Set(['rg', 'ag', 'ack'])
const GREP_BINS = new Set(['grep', 'egrep', 'fgrep'])

function isRecursiveSearchCommand(bin: string, argv: readonly string[]): boolean {
	if (PROC_RECURSIVE_SEARCH_BINS.has(bin)) return true
	if (!GREP_BINS.has(bin)) return false
	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
		if (arg === '--') break
		if (arg === '--recursive' || arg === '--dereference-recursive' || /^-[^-]*[rR]/.test(arg)) {
			return true
		}
	}
	return false
}

function checkRecursiveProcSearch(bin: string, argv: readonly string[], cwds: readonly string[], rules: GuardRules): string | undefined {
	if (!isRecursiveSearchCommand(bin, argv)) return undefined
	for (let i = 1; i < argv.length; i += 1) {
		if (resolvesToProcSearchRoot(argv[i] ?? '', cwds, rules)) {
			return 'a recursive search of /proc process environment or file-descriptor entries'
		}
	}
	return undefined
}

const GDB_BINS = new Set(['gdb', 'gdb-multiarch', 'cgdb'])
const GDB_ATTACH_RE = /\b(?:attach|gcore)\b|\/proc\/[^\s"'`]*\/mem\b/i
const LLDB_ATTACH_RE = /\bprocess\s+attach\b|\battach\b/i
const XARGS_SENSITIVE_LEAF_RE = /(?:^|\/)(?:environ|fd|map_files|mem)(?:$|\/)/i

function checkProcessDumpCommand(bin: string, argv: readonly string[]): string | undefined {
	if (bin === 'gcore') {
		const onlyInfo = argv.slice(1).every((arg) => arg === '--help' || arg === '-h' || arg === '--version' || arg === '-v' || arg === '-V')
		return onlyInfo ? undefined : 'a process-memory dump command (gcore)'
	}
	if (GDB_BINS.has(bin)) {
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--') break
			if (arg === '-p' || arg === '--pid' || /^-p\d+$/.test(arg) || arg.startsWith('--pid=')) {
				return 'a debugger command attaching to a process or dumping memory'
			}
			if (arg === '-ex' || arg === '--eval-command' || arg === '-iex' || arg === '--init-eval-command') {
				const script = argv[i + 1] ?? ''
				if (GDB_ATTACH_RE.test(script)) return 'a debugger command attaching to a process or dumping memory'
				i += 1
				continue
			}
			if ((arg.startsWith('--eval-command=') || arg.startsWith('--init-eval-command=')) && GDB_ATTACH_RE.test(arg.slice(arg.indexOf('=') + 1))) {
				return 'a debugger command attaching to a process or dumping memory'
			}
		}
		return undefined
	}
	if (bin === 'lldb') {
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--') break
			if (arg === '-p' || arg === '--attach-pid' || arg === '--attach-name' || arg === '-n' || arg.startsWith('--attach-pid=') || arg.startsWith('--attach-name=')) {
				return 'a debugger command attaching to a process'
			}
			if (arg === '-o' || arg === '--one-line' || arg === '-O' || arg === '--one-line-before-file') {
				const script = argv[i + 1] ?? ''
				if (LLDB_ATTACH_RE.test(script)) return 'a debugger command attaching to a process'
				i += 1
				continue
			}
			if ((arg.startsWith('--one-line=') || arg.startsWith('--one-line-before-file=')) && LLDB_ATTACH_RE.test(arg.slice(arg.indexOf('=') + 1))) {
				return 'a debugger command attaching to a process'
			}
		}
	}
	return undefined
}

function commandMentionsProcSearchRoot(cmd: SimpleCommand, cwds: readonly string[], rules: GuardRules): boolean {
	const splitAndCheck = (text: string): boolean => {
		for (const raw of text.replace(/\\n/g, ' ').split(/\s+/)) {
			if (raw !== '' && procCandidates(raw).some((candidate) => resolvesToProcSearchRoot(candidate, cwds, rules))) {
				return true
			}
		}
		return false
	}
	if (cmd.argv.some(splitAndCheck)) return true
	if (cmd.redirects.some((redir) => splitAndCheck(redir.target))) return true
	if (cmd.stdin.some(splitAndCheck)) return true
	return cmd.inside.some((child) => commandMentionsProcSearchRoot(child, cwds, rules)) || cmd.holds.some((child) => commandMentionsProcSearchRoot(child, cwds, rules))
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

function visitCommands(commands: readonly SimpleCommand[], cwds: readonly string[], rules: GuardRules, inheritedProcRoot = false): string | undefined {
	const activeCwds = [...(cwds.length > 0 ? cwds : [rules.home])]
	let sawProcSearchRoot = inheritedProcRoot
	for (const cmd of commands) {
		const first = cmd.argv[0]
		const cmdMentionsProc = commandMentionsProcSearchRoot(cmd, activeCwds, rules)
		if (first !== undefined) {
			const rawBin = fold(posix.basename(first))
			const unwrapMultiCall = MULTI_CALL_BINS.has(rawBin) && cmd.argv[1] !== undefined
			const effectiveArgv = unwrapMultiCall ? cmd.argv.slice(1) : cmd.argv
			const effectiveBin = unwrapMultiCall ? fold(posix.basename(effectiveArgv[0] ?? '')) : rawBin
			const effectiveCmd = unwrapMultiCall ? { ...cmd, argv: effectiveArgv } : cmd
			if (cmd.via.includes('xargs') && (sawProcSearchRoot || cmdMentionsProc)) {
				if (effectiveBin === 'find' || isRecursiveSearchCommand(effectiveBin, effectiveArgv) || effectiveArgv.slice(1).some((arg) => XARGS_SENSITIVE_LEAF_RE.test(arg))) {
					return 'a read of /proc process environment data'
				}
			}
			if (effectiveBin === 'ps') {
				const why = checkPsCommand(effectiveArgv)
				if (why !== undefined) return why
			} else if (effectiveBin === 'find') {
				const why = checkFindProcEnviron(effectiveArgv, activeCwds, rules)
				if (why !== undefined) return why
			} else if (effectiveBin === 'cd' || effectiveBin === 'pushd') {
				const dir = cdTarget(effectiveArgv)
				if (dir !== undefined && dir !== '') {
					const expanded = expandHome(dir, rules.home)
					const targets = expanded.startsWith('/') ? [expanded] : activeCwds.map((cwd) => posix.resolve(cwd, expanded))
					for (const target of targets) {
						const norm = posix.normalize(stripFirmlink(stripOpenPrefixes(target.replace(/\/+/g, '/'))))
						if (!activeCwds.includes(norm)) activeCwds.push(norm)
					}
				}
			} else {
				const dumpWhy = checkProcessDumpCommand(effectiveBin, effectiveArgv)
				if (dumpWhy !== undefined) return dumpWhy
				const searchWhy = checkRecursiveProcSearch(effectiveBin, effectiveArgv, activeCwds, rules)
				if (searchWhy !== undefined) return searchWhy
			}
			if (SCRIPT_INTERPRETER_RE.test(effectiveBin)) {
				const why = checkInterpreterProcEnviron(effectiveBin, effectiveCmd)
				if (why !== undefined) return why
			}
		}
		for (const word of cmd.argv) {
			if (procCandidates(word).some((candidate) => isProcEnvironPath(candidate, activeCwds, rules))) return 'a read of /proc process environment data'
		}
		for (const redir of cmd.redirects) {
			if (procCandidates(redir.target).some((candidate) => isProcEnvironPath(candidate, activeCwds, rules))) return 'a read of /proc process environment data'
		}
		const nestedInherited = sawProcSearchRoot || cmdMentionsProc
		const inside = visitCommands(cmd.inside, activeCwds, rules, nestedInherited)
		if (inside !== undefined) return inside
		const held = visitCommands(cmd.holds, activeCwds, rules, nestedInherited)
		if (held !== undefined) return held
		if (cmdMentionsProc) sawProcSearchRoot = true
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
