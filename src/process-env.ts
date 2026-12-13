import { posix } from 'node:path'
import { collapseStringConcat, expandHome, fold, readCommands, resolveCandidates, stripFirmlink, stripOpenPrefixes, UNKNOWN, type GuardRules, type SimpleCommand } from './paths.ts'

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
const PROC_ENVIRON_LEAF_RE = /(?:^|[/"'`\s$])(?:environ|fd|map_files|mem)(?:$|[/"'`\s;)}])/i
const INLINE_PROC_ENVIRON_RE = /\/proc\/[^"'`;\\\r\n]{1,80}\/(?:environ|fd|map_files|mem)(?:\b|\/)/i
const INLINE_PROC_LITERAL_RE = /(?:["'`]|\[\[)\/proc(?:\/(?:["'`]|\]\]|\d|self\b|thread-self\b|\$|\{|%)|["'`]|\]\])/i
const INLINE_ENVIRON_LITERAL_RE = /(?:["'`]|\[\[)\/?(?:environ|fd|map_files|mem)(?:\/[^"'`\]]*)?(?:["'`]|\]\])/i
const LEGACY_PS_ENV_RE = /(?:^|[\s;|&(])(?:COMMAND_MODE\s*=\s*['"]?legacy['"]?|PS_PERSONALITY\s*=\s*['"]?bsd['"]?)(?=[\s;|&)]|$)/i

function normalizeProcPath(raw: string): string {
	const cleaned = stripFirmlink(stripOpenPrefixes(raw.replace(/\/+/g, '/')))
	const norm = fold(posix.normalize(cleaned))
	return norm.length > 1 && norm.endsWith('/') ? norm.slice(0, -1) : norm
}

function isProcPidSegment(seg: string): boolean {
	return /^(?:\d+|self|thread-self)$/.test(seg) || seg.includes('*') || seg.includes('?') || seg.includes('[') || seg.includes(UNKNOWN)
}

function isSensitiveProcPath(normalized: string): boolean {
	const parts = normalized.split('/')
	if (parts[0] !== '' || parts[1] !== 'proc' || parts.length < 4) return false
	for (let i = 2; i < parts.length - 1; i += 1) {
		if (!isProcPidSegment(parts[i] ?? '')) continue
		const next = parts[i + 1]
		if (next === 'environ' && i + 1 === parts.length - 1) return true
		if (next === 'fd' || next === 'map_files' || next === 'mem') return true
		if (next === 'task' && i + 3 < parts.length && isProcPidSegment(parts[i + 2] ?? '')) {
			const leaf = parts[i + 3]
			if ((leaf === 'environ' && i + 3 === parts.length - 1) || leaf === 'fd' || leaf === 'map_files' || leaf === 'mem') return true
		}
	}
	return false
}

function checkProcRootFrom(parts: readonly string[], idx: number, depth: number): boolean {
	if (idx >= parts.length || !isProcPidSegment(parts[idx] ?? '')) return false
	if (idx === parts.length - 1) return true
	const sub = parts[idx + 1]
	if (sub === 'fd' || sub === 'map_files') return idx + 1 === parts.length - 1
	if (sub === 'task') return idx + 1 === parts.length - 1 || (idx + 2 === parts.length - 1 && isProcPidSegment(parts[idx + 2] ?? ''))
	if (sub === 'root') {
		if (idx + 1 === parts.length - 1) return true
		if (depth < 2 && parts[idx + 2] === 'proc') {
			return idx + 2 === parts.length - 1 || checkProcRootFrom(parts, idx + 3, depth + 1)
		}
	}
	return false
}

function isProcSearchRoot(normalized: string): boolean {
	if (normalized === '/proc') return true
	const parts = normalized.split('/')
	if (parts[0] !== '' || parts[1] !== 'proc') return false
	return checkProcRootFrom(parts, 2, 0)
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
		resolveProcTokens(path, cwds, rules).some((candidate) => isProcSearchRoot(candidate)) ||
		resolveCandidates(path, cwds, rules).some((candidate) => isProcSearchRoot(candidate))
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

const PYTHON_VALUE_FLAGS = new Set(['-W', '-X', '-Q', '--check-hash-based-pycs'])
const PHP_VALUE_FLAGS = new Set(['-c', '-d', '-z'])
const NODE_VALUE_FLAGS = new Set(['-r', '--require', '--import', '-C', '--conditions', '--loader', '--env-file', '--input-type'])
const DENO_VALUE_FLAGS = new Set(['--ext', '--import-map', '--config', '-c'])
const RUBY_VALUE_FLAGS = new Set(['-I', '-r', '-C', '-E', '-F', '-K'])
const PERL_VALUE_FLAGS = new Set(['-I', '-M', '-m', '-x'])
const AWK_VALUE_FLAGS = new Set(['-F', '-v'])

function extractShortClusteredBodies(
	argv: readonly string[],
	codeChars: string,
	valueChars: string,
	valueLongs: ReadonlySet<string>,
	stopChars: string,
): readonly string[] {
	const bodies: string[] = []
	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
		if (arg === '--' || arg === '-' || !arg.startsWith('-')) break
		if (arg.startsWith('--')) {
			if (!arg.includes('=') && valueLongs.has(arg)) i += 1
			continue
		}
		let stop = false
		for (let j = 1; j < arg.length; j += 1) {
			const ch = arg[j] ?? ''
			if (stopChars.includes(ch)) { stop = true; break }
			if (codeChars.includes(ch)) {
				const tail = arg.slice(j + 1)
				if (tail !== '') { bodies.push(tail) }
				else {
					const body = argv[i + 1]
					if (body !== undefined) { bodies.push(body); i += 1 }
				}
				break
			}
			if (valueChars.includes(ch)) {
				if (j + 1 === arg.length) i += 1
				break
			}
		}
		if (stop) break
	}
	return bodies
}

function extractInterpreterInlineBodies(bin: string, argv: readonly string[]): readonly string[] {
	const bodies: string[] = []
	if (bin.startsWith('python')) {
		return extractShortClusteredBodies(argv, 'c', 'WXQ', PYTHON_VALUE_FLAGS, 'm')
	}
	if (bin === 'php') {
		return extractShortClusteredBodies(argv, 'rBRE', 'cdz', PHP_VALUE_FLAGS, 'f')
	}
	if (bin === 'node' || bin === 'bun') {
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--' || arg === '-' || !arg.startsWith('-')) break
			if (arg === '-e' || arg === '-p' || arg === '--eval' || arg === '--print' || arg === '-pe' || arg === '-ep') {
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
		return extractShortClusteredBodies(argv, 'e', 'IrCEFK', RUBY_VALUE_FLAGS, '')
	}
	if (bin === 'perl') {
		return extractShortClusteredBodies(argv, 'eE', 'IMmxF', PERL_VALUE_FLAGS, '')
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
		return extractShortClusteredBodies(argv, 'e', 'l', new Set(), '')
	}
	// awk / gawk / mawk / nawk
	let sawExplicitSource = false
	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
		if (arg === '--') {
			if (!sawExplicitSource) {
				const next = argv[i + 1]
				if (next !== undefined) bodies.push(next)
			}
			break
		}
		if (arg === '-f' || arg === '--file' || arg.startsWith('-f') || arg.startsWith('--file=')) return []
		if (arg === '-e' || arg === '--source') {
			sawExplicitSource = true
			const next = argv[i + 1]
			if (next !== undefined) { bodies.push(next); i += 1 }
			continue
		}
		if (arg.startsWith('-e') && arg.length > 2) {
			sawExplicitSource = true
			bodies.push(arg.slice(2))
			continue
		}
		if (arg.startsWith('--source=')) {
			sawExplicitSource = true
			bodies.push(arg.slice('--source='.length))
			continue
		}
		if (AWK_VALUE_FLAGS.has(arg)) { i += 1; continue }
		if (arg.startsWith('-')) continue
		if (!sawExplicitSource) bodies.push(arg)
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
	return resolveProcTokens(raw, cwds, rules).some((norm) => isProcSearchRoot(norm) || isSensitiveProcPath(norm))
}

function checkFindProcEnviron(argv: readonly string[], cwds: readonly string[], rules: GuardRules): string | undefined {
	let hasExplicitPrePath = false
	let inPrePaths = true
	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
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
				if (resolvesToProcSearchRoot(arg, cwds, rules)) return 'a read of /proc process environment data'
			}
		} else if ((arg.includes('/proc') || arg === '/proc') && resolvesToProcSearchRoot(arg, cwds, rules)) {
			return 'a read of /proc process environment data'
		}
	}
	if (!hasExplicitPrePath && cwds.some((cwd) => isProcSearchRoot(normalizeProcPath(cwd)))) {
		return 'a read of /proc process environment data'
	}
	return undefined
}

const PROC_RECURSIVE_SEARCH_BINS = new Set(['rg', 'ag', 'ack'])
const GREP_BINS = new Set(['grep', 'egrep', 'fgrep'])
const GREP_VALUE_SHORT = new Set(['A', 'B', 'C', 'm', 'd', 'D'])
const GREP_VALUE_LONG = new Set(['--max-count', '--directories', '--devices', '--after-context', '--before-context', '--context', '--label', '--binary-files', '--color', '--colour', '--glob', '--type', '--type-not', '--iglob', '--threads', '--encoding', '--sort', '--sortr'])

function isRecursiveSearchCommand(bin: string, argv: readonly string[]): boolean {
	if (PROC_RECURSIVE_SEARCH_BINS.has(bin)) return true
	if (!GREP_BINS.has(bin)) return false
	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
		if (arg === '--') break
		if (arg === '--recursive' || arg === '--dereference-recursive' || arg === '--directories=recurse' || arg === '-drecurse' || /^-[^-]*[rR]/.test(arg)) {
			return true
		}
		if (arg === '-d' && argv[i + 1] === 'recurse') return true
	}
	return false
}

function checkRecursiveProcSearch(bin: string, argv: readonly string[], cwds: readonly string[], rules: GuardRules): string | undefined {
	if (!isRecursiveSearchCommand(bin, argv)) return undefined
	let sawExplicitPattern = false
	const positionals: string[] = []
	let afterDoubleDash = false
	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
		if (!afterDoubleDash && arg === '--') { afterDoubleDash = true; continue }
		if (!afterDoubleDash && arg.startsWith('--')) {
			if (arg === '--regexp' || arg === '--file') {
				sawExplicitPattern = true
				i += 1
			} else if (arg.startsWith('--regexp=') || arg.startsWith('--file=')) {
				sawExplicitPattern = true
			} else if (!arg.includes('=') && GREP_VALUE_LONG.has(arg)) {
				i += 1
			}
			continue
		}
		if (!afterDoubleDash && arg.startsWith('-') && arg.length > 1) {
			for (let j = 1; j < arg.length; j += 1) {
				const ch = arg[j] ?? ''
				if (ch === 'e' || ch === 'f') {
					sawExplicitPattern = true
					if (j + 1 === arg.length) i += 1
					break
				}
				if (GREP_VALUE_SHORT.has(ch) || (bin !== 'grep' && bin !== 'egrep' && bin !== 'fgrep' && (ch === 'g' || ch === 't' || ch === 'T' || ch === 'j'))) {
					if (j + 1 === arg.length) i += 1
					break
				}
			}
			continue
		}
		positionals.push(arg)
	}
	const paths = sawExplicitPattern ? positionals : positionals.slice(1)
	if (paths.length > 0) {
		for (const target of paths) {
			if (resolvesToProcSearchRoot(target, cwds, rules)) {
				return 'a recursive search of /proc process environment or file-descriptor entries'
			}
		}
		return undefined
	}
	if (cwds.some((cwd) => isProcSearchRoot(normalizeProcPath(cwd)))) {
		return 'a recursive search of /proc process environment or file-descriptor entries'
	}
	return undefined
}

const GDB_BINS = new Set(['gdb', 'gdb-multiarch', 'cgdb'])
const GDB_VALUE_FLAGS = new Set(['-x', '--command', '-cd', '-d', '--directory', '-se', '-s', '--symbols', '-e', '--exec', '-c', '--core', '-b'])
const GDB_ATTACH_RE = /\b(?:attach|gcore)\b|\/proc\/[^\s"'`]*\/mem\b/i
const LLDB_ATTACH_RE = /\bprocess\s+attach\b|\battach\b/i
const XARGS_SENSITIVE_LEAF_RE = /(?:^|\/)(?:environ|fd|map_files|mem)(?:$|\/)/i

function checkProcessDumpCommand(bin: string, cmd: SimpleCommand): string | undefined {
	const argv = cmd.argv
	const inlineStdin = [...cmd.redirects.filter((r) => r.op === '<<<').map((r) => r.target), ...cmd.stdin]
	if (bin === 'gcore') {
		const onlyInfo = argv.slice(1).every((arg) => arg === '--help' || arg === '-h' || arg === '--version' || arg === '-v' || arg === '-V')
		return onlyInfo ? undefined : 'a process-memory dump command (gcore)'
	}
	if (GDB_BINS.has(bin)) {
		const positionals: string[] = []
		let afterDash = false
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (!afterDash && arg === '--') { afterDash = true; continue }
			if (!afterDash && (arg === '-p' || arg === '--pid' || (arg.startsWith('-p') && arg.length > 2) || arg.startsWith('--pid='))) {
				return 'a debugger command attaching to a process or dumping memory'
			}
			if (!afterDash && (arg === '-ex' || arg === '--eval-command' || arg === '-iex' || arg === '--init-eval-command')) {
				const script = argv[i + 1] ?? ''
				if (GDB_ATTACH_RE.test(script)) return 'a debugger command attaching to a process or dumping memory'
				i += 1
				continue
			}
			if (!afterDash && (arg.startsWith('--eval-command=') || arg.startsWith('--init-eval-command=')) && GDB_ATTACH_RE.test(arg.slice(arg.indexOf('=') + 1))) {
				return 'a debugger command attaching to a process or dumping memory'
			}
			if (!afterDash && GDB_VALUE_FLAGS.has(arg)) { i += 1; continue }
			if (!afterDash && arg.startsWith('-')) continue
			positionals.push(arg)
		}
		const second = positionals[1]
		if (second !== undefined && (/^\d+$/.test(second) || second === UNKNOWN)) {
			return 'a debugger command attaching to a process or dumping memory'
		}
		if (inlineStdin.some((body) => GDB_ATTACH_RE.test(body))) {
			return 'a debugger command attaching to a process or dumping memory'
		}
		return undefined
	}
	if (bin === 'lldb') {
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (arg === '--') break
			if (
				arg === '-p' ||
				arg === '--attach-pid' ||
				arg === '--attach-name' ||
				arg === '-n' ||
				(arg.startsWith('-p') && arg.length > 2) ||
				(arg.startsWith('-n') && arg.length > 2) ||
				arg.startsWith('--attach-pid=') ||
				arg.startsWith('--attach-name=')
			) {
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
		if (inlineStdin.some((body) => LLDB_ATTACH_RE.test(body))) {
			return 'a debugger command attaching to a process'
		}
	}
	return undefined
}

function commandMentionsProcSearchRoot(cmd: SimpleCommand, cwds: readonly string[], rules: GuardRules, visited = new Set<SimpleCommand>()): { proc: boolean; sensitiveLeaf: boolean } {
	if (visited.has(cmd)) return { proc: false, sensitiveLeaf: false }
	visited.add(cmd)
	let proc = false
	let sensitiveLeaf = false
	const scanText = (text: string): void => {
		if (!sensitiveLeaf && PROC_ENVIRON_LEAF_RE.test(text) && text.includes('/proc')) sensitiveLeaf = true
		for (const raw of text.replace(/\\n/g, ' ').split(/\s+/)) {
			if (raw !== '' && procCandidates(raw).some((candidate) => resolvesToProcSearchRoot(candidate, cwds, rules))) {
				proc = true
			}
			if (!sensitiveLeaf && PROC_ENVIRON_LEAF_RE.test(raw) && raw.includes('/')) sensitiveLeaf = true
		}
	}
	for (const word of cmd.argv) scanText(word)
	for (const redir of cmd.redirects) scanText(redir.target)
	for (const body of cmd.stdin) scanText(body)
	for (const child of cmd.inside) {
		const res = commandMentionsProcSearchRoot(child, cwds, rules, visited)
		if (res.proc) proc = true
		if (res.sensitiveLeaf) sensitiveLeaf = true
	}
	for (const child of cmd.holds) {
		const res = commandMentionsProcSearchRoot(child, cwds, rules, visited)
		if (res.proc) proc = true
		if (res.sensitiveLeaf) sensitiveLeaf = true
	}
	return { proc, sensitiveLeaf }
}

function extractPrefixChdirs(prefix: readonly string[], activeCwds: readonly string[], rules: GuardRules): string[] {
	const dirs: string[] = []
	for (let i = 0; i < prefix.length; i += 1) {
		const tok = prefix[i] ?? ''
		let rawDir: string | undefined
		if (tok === '-C' || tok === '-D' || tok === '--chdir') {
			rawDir = prefix[i + 1]
			i += 1
		} else if (tok.startsWith('--chdir=')) {
			rawDir = tok.slice('--chdir='.length)
		} else if ((tok.startsWith('-C') || tok.startsWith('-D')) && tok.length > 2) {
			rawDir = tok.slice(2)
		}
		if (rawDir === undefined || rawDir === '') continue
		const expanded = expandHome(rawDir, rules.home)
		if (expanded.startsWith('/')) dirs.push(normalizeProcPath(expanded))
		else for (const cwd of activeCwds) dirs.push(normalizeProcPath(posix.resolve(cwd, expanded)))
	}
	return dirs
}

function checkPsCommand(argv: readonly string[], legacyMode = false): string | undefined {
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
				if (ch === 'E' || (legacyMode && ch === 'e')) return 'a ps command that dumps process environments'
				if (PS_VALUE_SHORT.has(ch) && !(legacyMode && (ch === 'g' || ch === 'u'))) {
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

function visitCommands(
	commands: readonly SimpleCommand[],
	cwds: readonly string[],
	rules: GuardRules,
	visited: Set<SimpleCommand>,
	legacyPsEnv: boolean,
	inheritedPipeProc = false,
	inheritedPipeLeaf = false,
): string | undefined {
	const activeCwds = [...(cwds.length > 0 ? cwds : [rules.home])]
	const pipeByDepth = new Map<number, { proc: boolean; leaf: boolean }>()
	for (const cmd of commands) {
		if (visited.has(cmd)) continue
		visited.add(cmd)
		const prevDepth = pipeByDepth.get(cmd.depth) ?? { proc: false, leaf: false }
		const pipedFromPrevProc = cmd.piped ? prevDepth.proc : inheritedPipeProc
		const pipedFromPrevLeaf = cmd.piped ? prevDepth.leaf : inheritedPipeLeaf
		const prefixChdirs = extractPrefixChdirs(cmd.prefix, activeCwds, rules)
		const cmdCwds = prefixChdirs.length > 0 ? [...prefixChdirs, ...activeCwds] : activeCwds
		const cmdMentions = commandMentionsProcSearchRoot(cmd, cmdCwds, rules)
		const first = cmd.argv[0]
		if (first !== undefined) {
			const rawBin = fold(posix.basename(first))
			const unwrapMultiCall = MULTI_CALL_BINS.has(rawBin) && cmd.argv[1] !== undefined
			const effectiveArgv = unwrapMultiCall ? cmd.argv.slice(1) : cmd.argv
			const effectiveBin = unwrapMultiCall ? fold(posix.basename(effectiveArgv[0] ?? '')) : rawBin
			const effectiveCmd = unwrapMultiCall ? { ...cmd, argv: effectiveArgv } : cmd
			if (cmd.via.includes('xargs') && (pipedFromPrevProc || cmdMentions.proc)) {
				if (
					pipedFromPrevLeaf ||
					effectiveBin === 'find' ||
					isRecursiveSearchCommand(effectiveBin, effectiveArgv) ||
					effectiveArgv.slice(1).some((arg) => XARGS_SENSITIVE_LEAF_RE.test(arg) || PROC_ENVIRON_LEAF_RE.test(arg))
				) {
					return 'a read of /proc process environment data'
				}
			}
			if (effectiveBin === 'ps') {
				const prefixLegacy = cmd.prefix.some((w) => /^(?:command_mode=legacy|ps_personality=bsd)$/i.test(w))
				const why = checkPsCommand(effectiveArgv, legacyPsEnv || prefixLegacy)
				if (why !== undefined) return why
			} else if (effectiveBin === 'find') {
				const why = checkFindProcEnviron(effectiveArgv, cmdCwds, rules)
				if (why !== undefined) return why
			} else if (effectiveBin === 'cd' || effectiveBin === 'pushd') {
				const dir = cdTarget(effectiveArgv)
				if (dir !== undefined && dir !== '') {
					const expanded = expandHome(dir, rules.home)
					const targets = expanded.startsWith('/') ? [expanded] : activeCwds.map((cwd) => posix.resolve(cwd, expanded))
					for (const target of targets) {
						const norm = normalizeProcPath(target)
						if (!activeCwds.includes(norm)) activeCwds.push(norm)
					}
				}
			} else {
				const dumpWhy = checkProcessDumpCommand(effectiveBin, effectiveCmd)
				if (dumpWhy !== undefined) return dumpWhy
				const searchWhy = checkRecursiveProcSearch(effectiveBin, effectiveArgv, cmdCwds, rules)
				if (searchWhy !== undefined) return searchWhy
			}
			if (SCRIPT_INTERPRETER_RE.test(effectiveBin)) {
				const why = checkInterpreterProcEnviron(effectiveBin, effectiveCmd)
				if (why !== undefined) return why
			}
		}
		for (const word of cmd.argv) {
			if (procCandidates(word).some((candidate) => isProcEnvironPath(candidate, cmdCwds, rules))) return 'a read of /proc process environment data'
		}
		for (const redir of cmd.redirects) {
			if (procCandidates(redir.target).some((candidate) => isProcEnvironPath(candidate, cmdCwds, rules))) return 'a read of /proc process environment data'
		}
		const inside = visitCommands(cmd.inside, cmdCwds, rules, visited, legacyPsEnv, pipedFromPrevProc, pipedFromPrevLeaf)
		if (inside !== undefined) return inside
		const held = visitCommands(cmd.holds, cmdCwds, rules, visited, legacyPsEnv, pipedFromPrevProc, pipedFromPrevLeaf)
		if (held !== undefined) return held
		pipeByDepth.set(cmd.depth, {
			proc: cmdMentions.proc || (cmd.piped && prevDepth.proc),
			leaf: cmdMentions.sensitiveLeaf || (cmd.piped && prevDepth.leaf),
		})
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
	return visitCommands(commands, cwds, rules, new Set<SimpleCommand>(), LEGACY_PS_ENV_RE.test(command))
}
