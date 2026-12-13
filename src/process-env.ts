import { posix } from 'node:path'
import { collapseStringConcat, expandHome, fold, globMatch, GROUP, isStdinPath, readCommands, resolveCandidates, stripFirmlink, stripOpenPrefixes, UNKNOWN, type GuardRules, type SimpleCommand } from './paths.ts'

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
const INLINE_PROC_ENVIRON_RE = /\/proc\/[^"'`;\\\r\n]{1,512}\/(?:environ|fd|map_files|mem)(?:\b|\/)/i
const INLINE_PROC_LITERAL_RE =
	/(?:["'`]|\[\[)\/proc(?:\/(?:(?:(?:\d+|self|thread-self)(?:\/task(?:\/(?:\d+|self|thread-self))?)?\/?)?(?:["'`]|\]\])|[^"'`\]]{0,128}[$%{]))|(?:["'`]|\[\[)\/proc(?:["'`]|\]\])/i
const INLINE_ENVIRON_LITERAL_RE =
	/(?:["'`]|\[\[)\/?(?:[A-Za-z0-9_.${}%-]{1,32}\/){0,4}(?:environ|fd|map_files|mem)(?:\/[^"'`\]]{0,64})?(?:["'`]|\]\])/i
const LEGACY_STANDALONE_ASSIGN_RE =
	/(?:^|[;|&(\n])\s*(?:COMMAND_MODE=['"]?legacy['"]?|PS_PERSONALITY=['"]?bsd['"]?)(?=\s*(?:[;|&)\n]|$))/i

function normalizeProcPath(raw: string): string {
	const cleaned = stripFirmlink(stripOpenPrefixes(raw.replace(/\/+/g, '/')))
	const norm = fold(posix.normalize(cleaned))
	return norm.length > 1 && norm.endsWith('/') ? norm.slice(0, -1) : norm
}

function isProcPidSegment(seg: string): boolean {
	return (
		/^(?:\d+|self|thread-self)$/.test(seg) ||
		seg.includes('*') ||
		seg.includes('?') ||
		seg.includes('[') ||
		(seg.includes('{') && seg.includes('..') && seg.includes('}')) ||
		seg.includes(UNKNOWN)
	)
}

function isOpaqueProcPath(normalized: string): boolean {
	if (isSensitiveProcPath(normalized) || isProcSearchRoot(normalized)) return true
	const parts = normalized.split('/')
	if (parts[0] !== '' || !leafMatches(parts[1] ?? '', 'proc')) return false
	for (let i = 2; i < parts.length - 1; i += 1) {
		if (!isProcPidSegment(parts[i] ?? '')) continue
		if (parts.slice(i + 1).some((seg) => seg.includes(UNKNOWN))) return true
	}
	return false
}

const XARGS_VALUE_SHORT = 'nPLdsEaRS'
const XARGS_VALUE_LONG = new Set([
	'--max-args',
	'--max-procs',
	'--max-lines',
	'--delimiter',
	'--max-chars',
	'--arg-file',
])

function extractXargsPlaceholders(prefix: readonly string[]): string[] {
	const out = new Set<string>()
	let inXargs = false
	for (let i = 0; i < prefix.length; i += 1) {
		const arg = prefix[i] ?? ''
		if (!inXargs) {
			if (fold(posix.basename(arg)) === 'xargs') inXargs = true
			continue
		}
		if (arg === '--') {
			inXargs = false
			continue
		}
		if (!arg.startsWith('-') || arg === '-') {
			inXargs = fold(posix.basename(arg)) === 'xargs'
			continue
		}
		if (arg.startsWith('--')) {
			if (arg === '--replace') {
				out.add('{}')
			} else if (arg.startsWith('--replace=')) {
				const val = arg.slice('--replace='.length)
				out.add(val !== '' ? val : '{}')
			} else if (!arg.includes('=') && XARGS_VALUE_LONG.has(arg)) {
				i += 1
			}
			continue
		}
		for (let j = 1; j < arg.length; j += 1) {
			const ch = arg[j] ?? ''
			if (ch === 'I' || ch === 'J') {
				const tail = arg.slice(j + 1)
				if (tail !== '') {
					out.add(tail)
				} else {
					const next = prefix[i + 1]
					if (next !== undefined && next !== '') {
						out.add(next)
						i += 1
					}
				}
				break
			}
			if (ch === 'i') {
				const tail = arg.slice(j + 1)
				out.add(tail !== '' ? tail : '{}')
				break
			}
			if (ch === 'e') break
			if (XARGS_VALUE_SHORT.includes(ch)) {
				if (j + 1 === arg.length) i += 1
				break
			}
		}
	}
	return [...out]
}

function leafMatches(seg: string, target: string): boolean {
	if (seg === target) return true
	if (!seg.includes('*') && !seg.includes('?') && !seg.includes('[')) return false
	return globMatch(seg, target)
}

function isSensitiveProcPath(normalized: string): boolean {
	const parts = normalized.split('/')
	if (parts[0] !== '' || !leafMatches(parts[1] ?? '', 'proc') || parts.length < 4) return false
	for (let i = 2; i < parts.length - 1; i += 1) {
		if (!isProcPidSegment(parts[i] ?? '')) continue
		const next = parts[i + 1] ?? ''
		if (leafMatches(next, 'environ') && i + 1 === parts.length - 1) return true
		if (leafMatches(next, 'fd') || leafMatches(next, 'map_files') || leafMatches(next, 'mem')) return true
		if (leafMatches(next, 'task') && i + 3 < parts.length && isProcPidSegment(parts[i + 2] ?? '')) {
			const leaf = parts[i + 3] ?? ''
			if ((leafMatches(leaf, 'environ') && i + 3 === parts.length - 1) || leafMatches(leaf, 'fd') || leafMatches(leaf, 'map_files') || leafMatches(leaf, 'mem')) return true
		}
	}
	return false
}

function checkProcRootFrom(parts: readonly string[], idx: number, depth: number): boolean {
	if (idx >= parts.length || !isProcPidSegment(parts[idx] ?? '')) return false
	if (idx === parts.length - 1) return true
	const sub = parts[idx + 1] ?? ''
	if (leafMatches(sub, 'fd') || leafMatches(sub, 'map_files')) return idx + 1 === parts.length - 1
	if (leafMatches(sub, 'task')) return idx + 1 === parts.length - 1 || (idx + 2 === parts.length - 1 && isProcPidSegment(parts[idx + 2] ?? ''))
	if (leafMatches(sub, 'root')) {
		if (idx + 1 === parts.length - 1) return true
		if (depth < 2 && leafMatches(parts[idx + 2] ?? '', 'proc')) {
			return idx + 2 === parts.length - 1 || checkProcRootFrom(parts, idx + 3, depth + 1)
		}
	}
	return false
}

function isProcSearchRoot(normalized: string): boolean {
	if (normalized === '/proc') return true
	const parts = normalized.split('/')
	if (parts[0] !== '') return false
	const rootSeg = parts[1] ?? ''
	if (parts.length === 2) {
		return rootSeg === 'proc' || (rootSeg !== '*' && leafMatches(rootSeg, 'proc'))
	}
	if (!leafMatches(rootSeg, 'proc')) return false
	return checkProcRootFrom(parts, 2, 0)
}

function isSequenceBrace(body: string): boolean {
	return /^(?:-?\d+\.\.-?\d+|[A-Za-z]\.\.[A-Za-z])(?:\.\.-?\d+)?$/.test(body)
}

function expandBraceBody(body: string): readonly string[] | undefined {
	if (body.includes(',')) {
		const alts = body.split(',')
		return alts.length <= 32 ? alts : undefined
	}
	const numMatch = /^(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?$/.exec(body)
	if (numMatch?.[1] !== undefined && numMatch[2] !== undefined) {
		const start = Number(numMatch[1])
		const end = Number(numMatch[2])
		const rawStep = numMatch[3] !== undefined ? Math.abs(Number(numMatch[3])) : 1
		const step = rawStep > 0 ? rawStep : 1
		const count = Math.floor(Math.abs(end - start) / step) + 1
		if (count > 32) return undefined
		const dir = end >= start ? step : -step
		const out: string[] = []
		for (let k = 0; k < count; k += 1) out.push(String(start + k * dir))
		return out
	}
	const alphaMatch = /^([A-Za-z])\.\.([A-Za-z])(?:\.\.(-?\d+))?$/.exec(body)
	if (alphaMatch?.[1] !== undefined && alphaMatch[2] !== undefined) {
		const start = alphaMatch[1].charCodeAt(0)
		const end = alphaMatch[2].charCodeAt(0)
		const rawStep = alphaMatch[3] !== undefined ? Math.abs(Number(alphaMatch[3])) : 1
		const step = rawStep > 0 ? rawStep : 1
		const count = Math.floor(Math.abs(end - start) / step) + 1
		if (count > 32) return undefined
		const dir = end >= start ? step : -step
		const out: string[] = []
		for (let k = 0; k < count; k += 1) out.push(String.fromCharCode(start + k * dir))
		return out
	}
	return undefined
}

function findInnerBrace(item: string): { start: number; end: number } | undefined {
	const stack: { open: number; hasComma: boolean }[] = []
	for (let i = 0; i < item.length; i += 1) {
		const ch = item[i]
		if (ch === '{') {
			stack.push({ open: i, hasComma: false })
		} else if (ch === ',') {
			const top = stack[stack.length - 1]
			if (top !== undefined) top.hasComma = true
		} else if (ch === '}') {
			const top = stack.pop()
			if (top !== undefined && (top.hasComma || isSequenceBrace(item.slice(top.open + 1, i)))) {
				return { start: top.open, end: i }
			}
		}
	}
	return undefined
}

interface OuterBraceSpan {
	readonly start: number
	readonly end: number
	readonly hasSlash: boolean
}

interface AnalyzedBraceSpan extends OuterBraceSpan {
	readonly hasProc: boolean
	readonly hasZeroDepth: boolean
	readonly hasDotDot: boolean
	readonly hasInnerConcat: boolean
}

interface DotMaskFrame {
	union: number
	cur: number
	hasComma: boolean
	readonly openIdx: number
}

function findOuterBraceSpans(item: string): readonly OuterBraceSpan[] {
	const stack: { open: number; hasComma: boolean; hasSlash: boolean }[] = []
	const valid: OuterBraceSpan[] = []
	for (let i = 0; i < item.length; i += 1) {
		const ch = item[i]
		if (ch === '{') {
			stack.push({ open: i, hasComma: false, hasSlash: false })
		} else if (ch === ',') {
			const top = stack[stack.length - 1]
			if (top !== undefined) top.hasComma = true
		} else if (ch === '/') {
			const top = stack[stack.length - 1]
			if (top !== undefined) top.hasSlash = true
		} else if (ch === '}') {
			const top = stack.pop()
			if (top === undefined) continue
			const parent = stack[stack.length - 1]
			if (top.hasSlash && parent !== undefined) parent.hasSlash = true
			if (top.hasComma || isSequenceBrace(item.slice(top.open + 1, i))) {
				while (valid.length > 0 && (valid[valid.length - 1]?.start ?? -1) > top.open) {
					valid.pop()
				}
				valid.push({ start: top.open, end: i, hasSlash: top.hasSlash })
			}
		}
	}
	return valid
}

function dotMaskCombine(a: number, b: number): number {
	let out = 0
	if ((a & 1) !== 0) out |= b
	if ((a & 2) !== 0) out |= (b << 1) & 7
	if ((a & 4) !== 0) out |= (b << 2) & 7
	return out
}

function scanDotMask(expr: string): number {
	if (!expr.includes(',') && isSequenceBrace(expr)) return 0
	const stack: DotMaskFrame[] = [{ union: 0, cur: 1, hasComma: true, openIdx: -1 }]
	for (let i = 0; i < expr.length; i += 1) {
		const top = stack[stack.length - 1]
		if (top === undefined) break
		const ch = expr[i]
		if (ch === '{') {
			stack.push({ union: 0, cur: 1, hasComma: false, openIdx: i })
		} else if (ch === ',') {
			top.hasComma = true
			top.union |= top.cur
			top.cur = 1
		} else if (ch === '}') {
			if (stack.length > 1) {
				const popped = stack.pop()
				const parent = stack[stack.length - 1]
				if (popped !== undefined && parent !== undefined) {
					if (popped.hasComma || isSequenceBrace(expr.slice(popped.openIdx + 1, i))) {
						popped.union |= popped.cur
						parent.cur = dotMaskCombine(parent.cur, popped.union)
					} else {
						parent.cur = 0
					}
				}
			} else {
				top.cur = 0
			}
		} else if (ch === '.') {
			top.cur = (top.cur << 1) & 7
		} else {
			top.cur = 0
		}
	}
	while (stack.length > 1) {
		stack.pop()
		const parent = stack[stack.length - 1]
		if (parent !== undefined) parent.cur = 0
	}
	const root = stack[0]
	return root !== undefined ? root.union | root.cur : 0
}

function hasSensitiveLeafSeg(pathStr: string): boolean {
	for (const seg of pathStr.split('/')) {
		const f = fold(seg)
		if (f === '' || f === '*' || f === '**') continue
		if (leafMatches(f, 'environ') || leafMatches(f, 'fd') || leafMatches(f, 'map_files') || leafMatches(f, 'mem')) return true
	}
	return false
}

const INNER_BRACE_CONCAT_RE = /(?:}{|[^\s,/{]\{|\}[^\s,/}])/

function analyzeBraceSpan(item: string, span: OuterBraceSpan): AnalyzedBraceSpan {
	const inner = item.slice(span.start + 1, span.end)
	const foldedInner = fold(inner)
	const hasInnerConcat = INNER_BRACE_CONCAT_RE.test(inner)
	let hasProc = foldedInner.includes('proc')
	if (!hasProc) {
		for (const tok of foldedInner.split(/[/,{}\s]+/)) {
			if (tok === '') continue
			if (leafMatches(tok, 'proc')) {
				hasProc = true
				break
			}
		}
	}
	if (!hasProc && hasInnerConcat && /[p*?[]|[a-z]\.\.[a-z]/.test(foldedInner)) {
		hasProc = true
	}
	let hasZeroDepth = false
	let hasDotDot = false
	if (!span.hasSlash) {
		const mask = scanDotMask(inner)
		hasZeroDepth = (mask & 3) !== 0
		hasDotDot = (mask & 4) !== 0
	}
	return { ...span, hasProc, hasZeroDepth, hasDotDot, hasInnerConcat }
}

function renderSpans(item: string, spans: readonly AnalyzedBraceSpan[], choose: (span: AnalyzedBraceSpan, idx: number) => string): string {
	let out = ''
	let cursor = 0
	for (let i = 0; i < spans.length; i += 1) {
		const span = spans[i]
		if (span === undefined) continue
		out += item.slice(cursor, span.start)
		out += choose(span, i)
		cursor = span.end + 1
	}
	out += item.slice(cursor)
	return out
}

function hasSensitiveLeafInItem(
	item: string,
	spans: readonly AnalyzedBraceSpan[],
	collapsedStar: string,
	collapsedSlashStar: string,
): boolean {
	if (hasSensitiveLeafSeg(collapsedStar) || (collapsedSlashStar !== collapsedStar && hasSensitiveLeafSeg(collapsedSlashStar))) return true
	for (const tok of fold(item).split(/[/,{}\s]+/)) {
		if (tok === '') continue
		if ((tok === '*' || tok === '**') && collapsedSlashStar.split('/').length < 3) continue
		if (leafMatches(tok, 'environ') || leafMatches(tok, 'fd') || leafMatches(tok, 'map_files') || leafMatches(tok, 'mem')) {
			return true
		}
	}
	if (collapsedSlashStar.includes('**')) return true
	if (spans.some((span) => span.hasSlash && span.hasInnerConcat)) return true
	const lastSlash = collapsedSlashStar.lastIndexOf('/')
	const tail = lastSlash >= 0 ? collapsedSlashStar.slice(lastSlash + 1) : collapsedSlashStar
	if (item.endsWith('}') && lastSlash > 0 && (tail.includes('*') || tail.includes('?') || tail.includes('['))) return true
	return false
}

function canReachProcRoot(
	item: string,
	firstSpan: OuterBraceSpan,
	hasTraversal: boolean,
	inProcCwd: boolean,
	inRootCwd: boolean,
): boolean {
	if (hasTraversal) return true
	const rawHead = item.slice(0, firstSpan.start)
	let absHead: string
	if (rawHead.startsWith('/')) {
		absHead = fold(stripFirmlink(stripOpenPrefixes(rawHead.replace(/\/+/g, '/'))))
	} else if (inProcCwd) {
		return true
	} else if (inRootCwd) {
		absHead = fold(`/${rawHead.replace(/\/+/g, '/')}`)
	} else {
		return false
	}
	const trailingSlash = absHead.endsWith('/')
	let headNorm = posix.normalize(absHead)
	if (trailingSlash && !headNorm.endsWith('/')) headNorm += '/'
	const headParts = headNorm.split('/')
	if (headParts.length <= 2) return true
	const seg1 = headParts[1] ?? ''
	if (leafMatches(seg1, 'proc')) {
		return headParts.length <= 3 || isProcPidSegment(headParts[2] ?? '')
	}
	return false
}

function collapseRemainingBracesSingle(item: string, inProcCwd: boolean, inProcTree: boolean, inRootCwd: boolean): readonly string[] {
	const rawSpans = findOuterBraceSpans(item)
	if (rawSpans.length === 0) return [item]
	const spans = rawSpans.map((span) => analyzeBraceSpan(item, span))
	const collapsedStar = renderSpans(item, spans, () => '*')
	const out = new Set<string>([collapsedStar])
	const hasSlashSpan = spans.some((span) => span.hasSlash)
	const collapsedSlashStar = hasSlashSpan ? renderSpans(item, spans, (span) => (span.hasSlash ? '*/*' : '*')) : collapsedStar
	if (hasSlashSpan) {
		out.add(collapsedSlashStar)
	}
	const hasPlainProc = spans.some((span) => !span.hasSlash && span.hasProc)
	if (hasPlainProc) {
		out.add(renderSpans(item, spans, (span) => (!span.hasSlash && span.hasProc ? 'proc' : '*')))
	}
	const segMatchesProc = (pathStr: string): boolean =>
		pathStr.split('/').some((seg) => {
			const f = fold(seg)
			return f !== '' && f !== '*' && leafMatches(f, 'proc')
		})
	const hasZeroDepth = spans.some((span) => span.hasZeroDepth)
	const hasDotDot = /(?:^|[/,{}\s])\.\.(?:$|[/,{}\s])/.test(item) || spans.some((span) => span.hasDotDot)
	const hasSplitDotDot =
		/(?:\.\{|\}\.)/.test(item) ||
		(hasZeroDepth && item.includes('}{')) ||
		(item.includes('}{') && /(?:^|[/,{}\s])\.(?:$|[/,{}\s])/.test(item))
	const hasTraversal = hasDotDot || hasSplitDotDot
	const mentionsProc =
		inProcCwd ||
		(inProcTree && hasTraversal) ||
		hasPlainProc ||
		spans.some((span) => span.hasProc) ||
		fold(item).includes('proc') ||
		segMatchesProc(collapsedStar) ||
		(hasSlashSpan && segMatchesProc(collapsedSlashStar))
	const firstSpan = spans[0]
	const reachesProcRoot = firstSpan !== undefined && canReachProcRoot(item, firstSpan, hasTraversal, inProcCwd, inRootCwd)
	if (mentionsProc && reachesProcRoot) {
		if (hasSlashSpan || hasTraversal || hasZeroDepth || inProcCwd) {
			if (hasSensitiveLeafInItem(item, spans, collapsedStar, collapsedSlashStar)) out.add('/proc/1/environ')
			out.add('/proc')
		}
		if (spans.some((span) => span.hasSlash && span.hasProc)) {
			out.add('/proc/*/*')
		}
	}
	return [...out]
}

function collapseRemainingBraces(item: string, inProcCwd = false, inProcTree = false, inRootCwd = false): readonly string[] {
	const primary = collapseRemainingBracesSingle(item, inProcCwd, inProcTree, inRootCwd)
	if (!item.includes(UNKNOWN)) return primary
	const stripped = collapseRemainingBracesSingle(item.replaceAll(UNKNOWN, ''), inProcCwd, inProcTree, inRootCwd)
	return [...new Set([...primary, ...stripped])]
}

function expandBraceSegment(raw: string, inProcCwd = false, inProcTree = false, inRootCwd = false): readonly string[] {
	if (!raw.includes('{') || (!raw.includes(',') && !raw.includes('..'))) return [raw]
	let variants = [raw]
	for (let pass = 0; pass < 4; pass += 1) {
		const next: string[] = []
		let expanded = false
		for (const item of variants) {
			const span = findInnerBrace(item)
			if (span === undefined) {
				next.push(item)
				continue
			}
			expanded = true
			const prefix = item.slice(0, span.start)
			const suffix = item.slice(span.end + 1)
			const body = item.slice(span.start + 1, span.end)
			const alts = expandBraceBody(body)
			if (alts !== undefined && next.length + alts.length <= 32 && alts.length * (prefix.length + suffix.length) <= 65_536) {
				for (const alt of alts) next.push(`${prefix}${alt}${suffix}`)
			} else if (body.includes(',')) {
				const hasSiblingBraces =
					(prefix.includes('{') && findOuterBraceSpans(prefix).length > 0) ||
					(suffix.includes('{') && findOuterBraceSpans(suffix).length > 0)
				if (hasSiblingBraces) {
					next.push(...collapseRemainingBraces(item, inProcCwd, inProcTree, inRootCwd))
				} else {
					const rawAlts = body.split(',')
					if (next.length + rawAlts.length <= 512 && rawAlts.length * (prefix.length + suffix.length) <= 65_536) {
						for (const alt of rawAlts) next.push(`${prefix}${alt}${suffix}`)
					} else {
						next.push(...collapseRemainingBraces(item, inProcCwd, inProcTree, inRootCwd))
					}
				}
			} else {
				next.push(...collapseRemainingBraces(item, inProcCwd, inProcTree, inRootCwd))
			}
		}
		variants = next
		if (!expanded) break
	}
	return variants.flatMap((item) => (findInnerBrace(item) === undefined ? [item] : collapseRemainingBraces(item, inProcCwd, inProcTree, inRootCwd)))
}

const PLAIN_SAFE_WORD_RE = /^[A-Za-z0-9_+][A-Za-z0-9._+-]*$/
const CWD_CLASS_CACHE = new Map<
	string,
	{ readonly inProcCwd: boolean; readonly inProcTree: boolean; readonly inRootCwd: boolean; readonly canSkipPlainWord: boolean }
>()

function classifyCwd(cwd: string): {
	readonly inProcCwd: boolean
	readonly inProcTree: boolean
	readonly inRootCwd: boolean
	readonly canSkipPlainWord: boolean
} {
	const cached = CWD_CLASS_CACHE.get(cwd)
	if (cached !== undefined) return cached
	const norm = normalizeProcPath(cwd)
	const inProcCwd = isProcSearchRoot(norm) || isSensitiveProcPath(norm)
	const folded = fold(norm)
	const inProcTree = inProcCwd || folded === '/proc' || folded.startsWith('/proc/')
	const inRootCwd = norm === '/'
	const canSkipPlainWord = norm.startsWith('/') && !inProcTree && !inRootCwd && !/[*?[\]{}\uE000]/.test(norm)
	const entry = { inProcCwd, inProcTree, inRootCwd, canSkipPlainWord }
	if (CWD_CLASS_CACHE.size < 2048) CWD_CLASS_CACHE.set(cwd, entry)
	return entry
}

function cwdsCanSkipPlainWord(cwds: readonly string[], rules: GuardRules): boolean {
	const bases = cwds.length > 0 ? cwds : [rules.home]
	for (const cwd of bases) {
		if (!classifyCwd(cwd).canSkipPlainWord) return false
	}
	return true
}

function resolveProcTokens(raw: string, cwds: readonly string[], rules: GuardRules): string[] {
	const bases = cwds.length > 0 ? cwds : [rules.home]
	let inProcCwd = false
	let inProcTree = false
	let inRootCwd = false
	let canSkipPlainWord = true
	for (const cwd of bases) {
		const info = classifyCwd(cwd)
		if (info.inProcCwd) inProcCwd = true
		if (info.inProcTree) inProcTree = true
		if (info.inRootCwd) inRootCwd = true
		if (!info.canSkipPlainWord) canSkipPlainWord = false
	}
	if (canSkipPlainWord && PLAIN_SAFE_WORD_RE.test(raw)) return []
	const out: string[] = []
	const pushNorm = (rawPath: string): void => {
		const norm = normalizeProcPath(rawPath)
		out.push(norm)
		if (norm.includes(UNKNOWN)) {
			out.push(normalizeProcPath(norm.replaceAll(UNKNOWN, '')))
		}
	}
	for (const branch of expandBraceSegment(raw, inProcCwd, inProcTree, inRootCwd)) {
		const expanded = expandHome(branch, rules.home)
		const rawCandidates = [expanded]
		if (/^~[^/\s]+\//.test(branch)) {
			const rest = branch.replace(/^~[^/\s]+\//, '')
			rawCandidates.push(posix.resolve('/root', rest), posix.resolve('/home/user', rest))
		}
		if (branch.includes(UNKNOWN)) {
			const emptyVar = branch.replace(/^(?:\/?\uE000)+/, '')
			if (emptyVar !== branch && emptyVar !== '') {
				rawCandidates.push(emptyVar)
				if (emptyVar.startsWith('/')) rawCandidates.push(emptyVar.slice(1))
				else if (branch.startsWith('/')) rawCandidates.push(`/${emptyVar}`)
			}
		}
		for (const candidate of rawCandidates) {
			if (candidate.startsWith('/')) {
				pushNorm(candidate)
			} else {
				for (const cwd of bases) {
					pushNorm(posix.resolve(cwd, candidate))
				}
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

function stripFileUri(raw: string): string | undefined {
	const trimmed = raw.trim().replace(/^["']|["']$/g, '')
	if (!/^file:\//i.test(trimmed)) return undefined
	let pathPart: string
	if (/^file:\/\//i.test(trimmed)) {
		const afterScheme = trimmed.slice('file://'.length)
		if (afterScheme.startsWith('/')) {
			pathPart = afterScheme
		} else {
			const slash = afterScheme.indexOf('/')
			if (slash < 0) return undefined
			pathPart = afterScheme.slice(slash)
		}
	} else {
		pathPart = trimmed.slice('file:'.length)
	}
	const stripped = pathPart.split(/[?#]/, 1)[0] ?? pathPart
	try {
		return decodeURIComponent(stripped)
	} catch {
		return stripped
	}
}

function procCandidates(word: string): string[] {
	const out = [word]
	const eq = word.indexOf('=')
	if (eq >= 0) {
		const afterEq = word.slice(eq + 1)
		out.push(afterEq)
		const trimmedEq = afterEq.trim()
		if (trimmedEq !== afterEq) out.push(trimmedEq)
	}
	if (/file:\//i.test(word) && /\s/.test(word)) {
		for (const tok of word.split(/\s+/)) {
			const uriPath = stripFileUri(tok)
			if (uriPath !== undefined && uriPath !== '') out.push(uriPath)
		}
	}
	if (word.startsWith('-') && !word.startsWith('--') && word.length > 2) {
		if (/^-[A-Za-z]/.test(word)) out.push(word.slice(2))
		const clustered = /^-[A-Za-z0-9]*?[afCD](.+)$/.exec(word)
		if (clustered?.[1] !== undefined && clustered[1] !== '') out.push(clustered[1])
		const slash = word.indexOf('/')
		if (slash > 1 && /^-[A-Za-z0-9]+$/.test(word.slice(0, slash))) {
			out.push(word.slice(slash))
		}
	}
	for (const candidate of [...out]) {
		const uriPath = stripFileUri(candidate)
		if (uriPath !== undefined && uriPath !== '') out.push(uriPath)
	}
	return out
}

const PYTHON_VALUE_FLAGS = new Set(['-W', '-X', '-Q', '--check-hash-based-pycs'])
const PHP_VALUE_FLAGS = new Set(['-c', '-d', '-z'])
const NODE_VALUE_FLAGS = new Set(['-r', '--require', '--import', '-C', '--conditions', '--loader', '--env-file', '--input-type'])
const DENO_VALUE_FLAGS = new Set(['--ext', '--import-map', '--config', '-c'])
const DENO_GLOBAL_VALUE_FLAGS = new Set(['-L', '--log-level', '-c', '--config', '--import-map', '--env-file', '--v8-flags', '--cert'])
const SWIFT_VALUE_FLAGS = new Set([
	'-framework',
	'-I',
	'-F',
	'-L',
	'-l',
	'-sdk',
	'-target',
	'-Xcc',
	'-Xlinker',
	'-Xfrontend',
	'-D',
	'-module-name',
	'-resource-dir',
	'-swift-version',
	'-import-objc-header',
	'-plugin-path',
])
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
		let subIdx = 1
		while (subIdx < argv.length) {
			const arg = argv[subIdx] ?? ''
			if (arg === '--') return bodies
			if (DENO_GLOBAL_VALUE_FLAGS.has(arg)) { subIdx += 2; continue }
			if (arg.startsWith('-')) { subIdx += 1; continue }
			break
		}
		if (argv[subIdx] !== 'eval') return bodies
		for (let i = subIdx + 1; i < argv.length; i += 1) {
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
				continue
			}
			if (SWIFT_VALUE_FLAGS.has(arg)) {
				i += 1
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
		const collapsed = collapseStringConcat(body).replace(/(?:\/\.)+(?=\/)/g, '')
		if (INLINE_PROC_ENVIRON_RE.test(collapsed) || (INLINE_PROC_LITERAL_RE.test(collapsed) && INLINE_ENVIRON_LITERAL_RE.test(collapsed))) {
			return 'a read of /proc process environment data'
		}
	}
	return undefined
}

const FIND_NON_PATH_TOKENS = new Set(['(', ')', '!', ',', ';', '+', '{}'])
const FIND_PRE_FLAG_RE = /^-[EHLPXdsx]+$/
const FIND_PATTERN_PRIMARIES = new Set(['-name', '-iname', '-path', '-ipath', '-wholename', '-iwholename', '-regex', '-iregex', '-lname', '-ilname'])

function resolvesToProcSearchRoot(raw: string, cwds: readonly string[], rules: GuardRules): boolean {
	if (raw === '' || raw.startsWith('-') || FIND_NON_PATH_TOKENS.has(raw)) return false
	return resolveProcTokens(raw, cwds, rules).some((norm) => isProcSearchRoot(norm) || isSensitiveProcPath(norm))
}

function checkFindProcEnviron(argv: readonly string[], cwds: readonly string[], rules: GuardRules): string | undefined {
	let hasExplicitPrePath = false
	let inPrePaths = true
	let inExec = false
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
			if (arg.startsWith('-O') || arg.startsWith('-D') || FIND_PRE_FLAG_RE.test(arg)) continue
			if (arg === '-f') {
				const next = argv[i + 1]
				if (next !== undefined) {
					hasExplicitPrePath = true
					if (resolvesToProcSearchRoot(next, cwds, rules)) return 'a read of /proc process environment data'
					i += 1
				}
				continue
			}
			if (arg.startsWith('-f') && arg.length > 2) {
				hasExplicitPrePath = true
				if (resolvesToProcSearchRoot(arg.slice(2), cwds, rules)) return 'a read of /proc process environment data'
				continue
			}
			if (arg === '--') continue
			if (arg.startsWith('-') || FIND_NON_PATH_TOKENS.has(arg)) {
				inPrePaths = false
				if (arg === '-exec' || arg === '-execdir' || arg === '-ok' || arg === '-okdir') inExec = true
				else if (FIND_PATTERN_PRIMARIES.has(arg)) i += 1
			} else {
				hasExplicitPrePath = true
				if (resolvesToProcSearchRoot(arg, cwds, rules)) return 'a read of /proc process environment data'
			}
		} else if (inExec) {
			if (arg === ';' || arg === '+') inExec = false
		} else if (arg === '-exec' || arg === '-execdir' || arg === '-ok' || arg === '-okdir') {
			inExec = true
		} else if (arg === '-f') {
			const next = argv[i + 1]
			if (next !== undefined) {
				hasExplicitPrePath = true
				if (resolvesToProcSearchRoot(next, cwds, rules)) return 'a read of /proc process environment data'
				i += 1
			}
		} else if (arg.startsWith('-f') && arg.length > 2) {
			hasExplicitPrePath = true
			if (resolvesToProcSearchRoot(arg.slice(2), cwds, rules)) return 'a read of /proc process environment data'
		} else if (FIND_PATTERN_PRIMARIES.has(arg)) {
			i += 1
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
const GREP_VALUE_LONG = new Set([
	'--max-count',
	'--directories',
	'--devices',
	'--after-context',
	'--before-context',
	'--context',
	'--label',
	'--binary-files',
	'--color',
	'--colour',
	'--glob',
	'--type',
	'--type-not',
	'--iglob',
	'--threads',
	'--encoding',
	'--sort',
	'--sortr',
	'--include',
	'--exclude',
	'--exclude-from',
	'--exclude-dir',
	'--pre',
	'--replace',
	'--max-columns',
	'--max-depth',
	'--max-filesize',
	'--path-separator',
	'--context-separator',
	'--field-context-separator',
	'--field-match-separator',
	'--ignore-file',
	'--type-add',
	'--type-clear',
	'--colors',
	'--engine',
])

function isRecursiveSearchCommand(bin: string, argv: readonly string[]): boolean {
	if (PROC_RECURSIVE_SEARCH_BINS.has(bin)) return true
	if (!GREP_BINS.has(bin)) return false
	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
		if (arg === '--') break
		if (arg === '--recursive' || arg === '--dereference-recursive' || arg === '--directories=recurse' || arg === '-drecurse' || /^-[^-]*[rR]/.test(arg)) {
			return true
		}
		if ((arg === '-d' || arg === '--directories') && argv[i + 1] === 'recurse') return true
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
			} else if ((bin === 'rg' || bin === 'ack') && arg === '--files') {
				sawExplicitPattern = true
			} else if (bin === 'ag' && arg === '--file-search-regex') {
				sawExplicitPattern = true
				i += 1
			} else if (bin === 'ag' && arg.startsWith('--file-search-regex=')) {
				sawExplicitPattern = true
			} else if (bin === 'ack' && arg === '--match') {
				sawExplicitPattern = true
				i += 1
			} else if (bin === 'ack' && arg.startsWith('--match=')) {
				sawExplicitPattern = true
			} else if (!arg.includes('=') && GREP_VALUE_LONG.has(arg)) {
				i += 1
			}
			continue
		}
		if (!afterDoubleDash && arg.startsWith('-') && arg.length > 1) {
			for (let j = 1; j < arg.length; j += 1) {
				const ch = arg[j] ?? ''
				if (bin === 'ack' && ch === 'f') {
					sawExplicitPattern = true
					continue
				}
				if (ch === 'e' || ch === 'f') {
					sawExplicitPattern = true
					if (j + 1 === arg.length) i += 1
					break
				}
				if ((bin === 'ag' || bin === 'ack') && ch === 'g') {
					sawExplicitPattern = true
					if (j + 1 === arg.length) i += 1
					break
				}
				if (GREP_VALUE_SHORT.has(ch) || (bin !== 'grep' && bin !== 'egrep' && bin !== 'fgrep' && (ch === 'g' || ch === 't' || ch === 'T' || ch === 'j' || ch === 'r' || ch === 'E' || ch === 'M' || ch === 'G'))) {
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
const GDB_CMD_ATTACH_RE = /\b(?:attach|gcore)\b/i
const DEBUGGER_PROC_LEAF_RE = /\/(?:environ|fd|map_files|mem)(?:\b|\/)/i
const GDB_SHELL_LINE_RE = /^\s*(?:sh(?:e(?:l(?:l)?)?)?\s+|!)(.+)$/i
const LLDB_SHELL_LINE_RE = /^\s*(?:pl(?:a(?:t(?:f(?:o(?:r(?:m)?)?)?)?)?)?\s+)?sh(?:e(?:l(?:l)?)?)?\s+(.+)$/i
const LLDB_ATTACH_RE = /\bprocess\s+attach\b|\battach\b/i
const XARGS_SENSITIVE_LEAF_RE = /(?:^|\/)(?:environ|fd|map_files|mem)(?:$|\/)/i

function hasDebuggerProcRead(text: string): boolean {
	const checkText = (src: string): boolean => {
		if (!DEBUGGER_PROC_LEAF_RE.test(src)) return false
		for (const token of src.split(/[\s"'`(),;]+/)) {
			const lower = token.toLowerCase()
			const procIdx = lower.indexOf('/proc/')
			if (procIdx >= 0 && DEBUGGER_PROC_LEAF_RE.test(lower.slice(procIdx + 6))) return true
		}
		return false
	}
	if (checkText(text)) return true
	if (text.includes('"') || text.includes("'") || text.includes('+')) {
		const collapsed = collapseStringConcat(text).replace(/(?:\/\.)+(?=\/)/g, '')
		if (checkText(collapsed)) return true
		if (INLINE_PROC_LITERAL_RE.test(collapsed) && INLINE_ENVIRON_LITERAL_RE.test(collapsed)) return true
	}
	return false
}

function normalizeShellEscapes(text: string): string {
	return text.replace(/\\r/g, '\r').replace(/\\n/g, '\n').replace(/\\t/g, '\t')
}

const MAX_PIPE_ITEMS = 512
const MAX_PIPE_CHARS = 131_072

interface PipeTextStream {
	readonly texts: readonly string[]
	readonly truncated: boolean
}

const EMPTY_PIPE_TEXTS: PipeTextStream = { texts: [], truncated: false }
const EMPTY_STRINGS: readonly string[] = []
const EMPTY_MENTIONS: { readonly proc: boolean; readonly sensitiveLeaf: boolean } = { proc: false, sensitiveLeaf: false }
const EMPTY_PIPE_STATE: { readonly proc: boolean; readonly leaf: boolean; readonly texts: PipeTextStream } = {
	proc: false,
	leaf: false,
	texts: EMPTY_PIPE_TEXTS,
}

interface TextAccumulator {
	emitted: string[]
	emittedSet: Set<string>
	emittedChars: number
	truncated: boolean
}

interface GroupPipeFrame extends TextAccumulator {
	readonly proc: boolean
	readonly leaf: boolean
	readonly texts: PipeTextStream
	readonly end: SimpleCommand
}

function createAccumulator(): TextAccumulator {
	return { emitted: [], emittedSet: new Set<string>(), emittedChars: 0, truncated: false }
}

function appendStreamToAccumulator(acc: TextAccumulator, stream: PipeTextStream): void {
	if (stream.truncated) acc.truncated = true
	if (acc.truncated) return
	for (const t of stream.texts) {
		if (acc.emittedSet.has(t)) continue
		if (acc.emitted.length >= MAX_PIPE_ITEMS || acc.emittedChars + t.length > MAX_PIPE_CHARS) {
			acc.truncated = true
			return
		}
		acc.emittedSet.add(t)
		acc.emitted.push(t)
		acc.emittedChars += t.length
	}
}

function mergeFrameIntoParent(parent: GroupPipeFrame, child: GroupPipeFrame, canSteal: boolean): boolean {
	if (canSteal && parent.emitted.length === 0 && !parent.truncated) {
		parent.emitted = child.emitted
		parent.emittedSet = child.emittedSet
		parent.emittedChars = child.emittedChars
		parent.truncated = child.truncated
		return true
	}
	appendStreamToAccumulator(parent, { texts: child.emitted, truncated: child.truncated })
	return false
}

function buildBoundedStream(items: readonly string[], initialTruncated = false): PipeTextStream {
	const acc = createAccumulator()
	acc.truncated = initialTruncated
	appendStreamToAccumulator(acc, { texts: items, truncated: initialTruncated })
	return { texts: acc.emitted, truncated: acc.truncated }
}

function unwrapMultiCallArgv(argv: readonly string[]): readonly string[] {
	const head = argv[0]
	if (head === undefined || argv[1] === undefined) return argv
	return MULTI_CALL_BINS.has(fold(posix.basename(head))) ? argv.slice(1) : argv
}

function extractStdinRedirects(cmd: SimpleCommand): string[] {
	const out = [...cmd.stdin]
	for (const redir of cmd.redirects) {
		if (redir.op === '<<<' && (redir.fd === '' || redir.fd === '0')) out.push(redir.target)
	}
	return out
}

function extractCommandStdinStream(grp: SimpleCommand): PipeTextStream {
	const direct = extractStdinRedirects(grp)
	const procSubstCmds: SimpleCommand[] = []
	for (const r of grp.redirects) {
		if ((r.op === '<' || r.op === '<>') && (r.fd === '' || r.fd === '0') && r.procSubstIn !== undefined) {
			procSubstCmds.push(...r.procSubstIn)
		}
	}
	if (direct.length === 0 && procSubstCmds.length === 0) return EMPTY_PIPE_TEXTS
	const acc = createAccumulator()
	if (direct.length > 0) appendStreamToAccumulator(acc, { texts: direct, truncated: false })
	if (procSubstCmds.length > 0) appendStreamToAccumulator(acc, collectInsideTexts(procSubstCmds, new Set<SimpleCommand>()))
	return { texts: acc.emitted, truncated: acc.truncated }
}

function extractCommandDirectTexts(cmd: SimpleCommand): PipeTextStream {
	if (cmd.argv.length <= 1 && cmd.stdin.length === 0 && cmd.redirects.length === 0) return EMPTY_PIPE_TEXTS
	const out: string[] = []
	const argv = unwrapMultiCallArgv(cmd.argv)
	const rawBin = fold(posix.basename(argv[0] ?? ''))
	const args = argv.slice(1)
	let printfTruncated = false
	if (rawBin === 'printf' && args.length >= 2) {
		const fmtIndex = args[0] === '--' ? 1 : 0
		const fmt = args[fmtIndex] ?? ''
		if (args.length > fmtIndex + 1) {
			let argIdx = fmtIndex + 1
			const chunks: string[] = []
			let chunkChars = 0
			while (argIdx < args.length) {
				const startIdx = argIdx
				const piece = fmt.replace(
					/%%|%[-+ #0]*(?:(\*)|[1-9]\d*)?(?:\.(?:(\*)|\d+))?[sdibucoxXfFeEgGaA]/g,
					(spec: string, widthStar: string | undefined, precStar: string | undefined): string => {
						if (spec === '%%') return '%'
						if (widthStar !== undefined) argIdx += 1
						if (precStar !== undefined) argIdx += 1
						return args[argIdx++] ?? ''
					},
				)
				if (chunkChars + piece.length > MAX_PIPE_CHARS) {
					printfTruncated = true
					break
				}
				chunks.push(piece)
				chunkChars += piece.length
				if (argIdx === startIdx) break
			}
			if (chunks.length > 0) out.push(chunks.join(''))
		}
	} else if (rawBin === 'echo' && args.length > 0) {
		let start = 0
		while (start < args.length && /^-[neE]+$/.test(args[start] ?? '')) start += 1
		if (start > 0 && start < args.length) out.push(args.slice(start).join(' '))
	}
	if (args.length === 1) {
		const single = args[0]
		if (single !== undefined) out.push(single)
	} else if (args.length > 1) {
		out.push(args.join(' '))
		out.push(args.join('\n'))
	}
	for (const body of extractStdinRedirects(cmd)) out.push(body)
	return buildBoundedStream(out, printfTruncated)
}

function catReadsStdin(args: readonly string[]): boolean {
	let afterDash = false
	let hasFileOperand = false
	for (const arg of args) {
		if (!afterDash && arg === '--') {
			afterDash = true
			continue
		}
		if (isStdinPath(arg) || arg === UNKNOWN) return true
		if (afterDash || !arg.startsWith('-')) hasFileOperand = true
	}
	return !hasFileOperand
}

function collectInsideTexts(
	commands: readonly SimpleCommand[],
	seen: Set<SimpleCommand>,
	state?: TextAccumulator,
): PipeTextStream {
	const acc = state ?? createAccumulator()
	for (const child of commands) {
		if (seen.has(child)) continue
		seen.add(child)
		if (acc.truncated) break
		appendStreamToAccumulator(acc, extractCommandDirectTexts(child))
		if (!acc.truncated && child.inside.length > 0) collectInsideTexts(child.inside, seen, acc)
		if (!acc.truncated && child.holds.length > 0) collectInsideTexts(child.holds, seen, acc)
	}
	return { texts: acc.emitted, truncated: acc.truncated }
}

function hasDebuggerShellBypass(
	text: string,
	shellRe: RegExp,
	cwds: readonly string[],
	rules: GuardRules,
	debuggerDepth: number,
): boolean {
	if (debuggerDepth >= 2) return false
	for (const line of text.split(/\r?\n/)) {
		const m = shellRe.exec(line)
		const shellCmd = m?.[1]?.trim()
		if (shellCmd === undefined || shellCmd === '') continue
		const sub = readCommands(shellCmd, rules, cwds)
		if (sub === undefined) return true
		const why = visitCommands(
			sub,
			cwds,
			rules,
			new Set<SimpleCommand>(),
			false,
			LEGACY_STANDALONE_ASSIGN_RE.test(shellCmd),
			false,
			false,
			[],
			false,
			debuggerDepth + 1,
		)
		if (why !== undefined) return true
	}
	return false
}

function hasGdbAttach(text: string, cwds: readonly string[], rules: GuardRules, debuggerDepth: number): boolean {
	const norm = normalizeShellEscapes(text)
	if (GDB_CMD_ATTACH_RE.test(norm)) return true
	if (hasDebuggerProcRead(norm)) return true
	return hasDebuggerShellBypass(norm, GDB_SHELL_LINE_RE, cwds, rules, debuggerDepth)
}

function hasLldbAttach(text: string, cwds: readonly string[], rules: GuardRules, debuggerDepth: number): boolean {
	const norm = normalizeShellEscapes(text)
	if (LLDB_ATTACH_RE.test(norm)) return true
	if (hasDebuggerProcRead(norm)) return true
	return hasDebuggerShellBypass(norm, LLDB_SHELL_LINE_RE, cwds, rules, debuggerDepth)
}

function checkProcessDumpCommand(
	bin: string,
	cmd: SimpleCommand,
	cwds: readonly string[],
	rules: GuardRules,
	debuggerDepth = 0,
	pipedStream: PipeTextStream = EMPTY_PIPE_TEXTS,
): string | undefined {
	if (bin !== 'gcore' && !GDB_BINS.has(bin) && bin !== 'lldb') return undefined
	const argv = cmd.argv
	const insideStream = cmd.inside.length > 0 ? collectInsideTexts(cmd.inside, new Set<SimpleCommand>()) : EMPTY_PIPE_TEXTS
	const stdinTruncated = pipedStream.truncated || insideStream.truncated
	const inlineStdin = [...extractStdinRedirects(cmd), ...insideStream.texts, ...pipedStream.texts]
	if (bin === 'gcore') {
		const onlyInfo = argv.slice(1).every((arg) => arg === '--help' || arg === '-h' || arg === '--version' || arg === '-v' || arg === '-V')
		return onlyInfo ? undefined : 'a process-memory dump command (gcore)'
	}
	if (GDB_BINS.has(bin)) {
		const positionals: string[] = []
		let afterDash = false
		let hasArgsFlag = false
		for (let i = 1; i < argv.length; i += 1) {
			const arg = argv[i] ?? ''
			if (!afterDash && arg === '--') { afterDash = true; continue }
			if (!afterDash && arg === '--args') { hasArgsFlag = true; break }
			if (!afterDash && (arg === '-p' || arg === '--pid' || (arg.startsWith('-p') && arg.length > 2) || arg.startsWith('--pid='))) {
				return 'a debugger command attaching to a process or dumping memory'
			}
			if (!afterDash && (arg === '-ex' || arg === '--eval-command' || arg === '-iex' || arg === '--init-eval-command')) {
				const script = argv[i + 1] ?? ''
				if (hasGdbAttach(script, cwds, rules, debuggerDepth)) return 'a debugger command attaching to a process or dumping memory'
				i += 1
				continue
			}
			if (!afterDash && (arg.startsWith('--eval-command=') || arg.startsWith('--init-eval-command=')) && hasGdbAttach(arg.slice(arg.indexOf('=') + 1), cwds, rules, debuggerDepth)) {
				return 'a debugger command attaching to a process or dumping memory'
			}
			if (!afterDash && GDB_VALUE_FLAGS.has(arg)) { i += 1; continue }
			if (!afterDash && arg.startsWith('-')) continue
			positionals.push(arg)
		}
		const second = positionals[1]
		if (!hasArgsFlag && second !== undefined && (/^\d+$/.test(second) || second === UNKNOWN)) {
			return 'a debugger command attaching to a process or dumping memory'
		}
		if (inlineStdin.some((body) => hasGdbAttach(body, cwds, rules, debuggerDepth))) {
			return 'a debugger command attaching to a process or dumping memory'
		}
		if (stdinTruncated) return 'a command too complex or large to check for process-environment reads'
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
				if (hasLldbAttach(script, cwds, rules, debuggerDepth)) return 'a debugger command attaching to a process'
				i += 1
				continue
			}
			if ((arg.startsWith('--one-line=') || arg.startsWith('--one-line-before-file=')) && hasLldbAttach(arg.slice(arg.indexOf('=') + 1), cwds, rules, debuggerDepth)) {
				return 'a debugger command attaching to a process'
			}
		}
		if (inlineStdin.some((body) => hasLldbAttach(body, cwds, rules, debuggerDepth))) {
			return 'a debugger command attaching to a process'
		}
		if (stdinTruncated) return 'a command too complex or large to check for process-environment reads'
	}
	return undefined
}

function commandMentionsProcSearchRoot(
	cmd: SimpleCommand,
	cwds: readonly string[],
	rules: GuardRules,
	visited: Set<SimpleCommand> | undefined,
	memo: Map<SimpleCommand, { readonly proc: boolean; readonly sensitiveLeaf: boolean }>,
	canSkipPlainWord = false,
): { readonly proc: boolean; readonly sensitiveLeaf: boolean } {
	const cached = memo.get(cmd)
	if (cached !== undefined) return cached
	if (visited?.has(cmd) === true) return EMPTY_MENTIONS
	const hasChildren = cmd.inside.length > 0 || cmd.holds.length > 0
	const nextVisited = visited ?? (hasChildren ? new Set<SimpleCommand>() : undefined)
	nextVisited?.add(cmd)
	let proc = false
	let sensitiveLeaf = false
	const scanText = (text: string): void => {
		if (canSkipPlainWord && PLAIN_SAFE_WORD_RE.test(text)) return
		if (!sensitiveLeaf && PROC_ENVIRON_LEAF_RE.test(text) && text.includes('/proc')) sensitiveLeaf = true
		for (const raw of text.replace(/\\n/g, ' ').split(/\s+/)) {
			if (raw !== '' && procCandidates(raw).some((candidate) => resolvesToProcSearchRoot(candidate, cwds, rules))) {
				proc = true
			}
			if (!sensitiveLeaf && PROC_ENVIRON_LEAF_RE.test(raw) && raw.includes('/')) sensitiveLeaf = true
		}
	}
	for (const word of cmd.prefix) scanText(word)
	for (const word of cmd.argv) scanText(word)
	for (const redir of cmd.redirects) scanText(redir.target)
	for (const body of cmd.stdin) scanText(body)
	for (const child of cmd.inside) {
		const res = commandMentionsProcSearchRoot(child, cwds, rules, nextVisited, memo, canSkipPlainWord)
		if (res.proc) proc = true
		if (res.sensitiveLeaf) sensitiveLeaf = true
	}
	for (const child of cmd.holds) {
		const res = commandMentionsProcSearchRoot(child, cwds, rules, nextVisited, memo, canSkipPlainWord)
		if (res.proc) proc = true
		if (res.sensitiveLeaf) sensitiveLeaf = true
	}
	if (!proc && !sensitiveLeaf) {
		if (hasChildren || cmd.argv.length > 1 || cmd.prefix.length > 0 || cmd.redirects.length > 0 || cmd.stdin.length > 0) {
			memo.set(cmd, EMPTY_MENTIONS)
		}
		return EMPTY_MENTIONS
	}
	const result = { proc, sensitiveLeaf }
	memo.set(cmd, result)
	return result
}

function stripQuotes(tok: string): string {
	return tok.replace(/["'`]/g, '')
}

function argMatchesSensitiveLeaf(arg: string): boolean {
	const collapsed = collapseStringConcat(arg)
	if (XARGS_SENSITIVE_LEAF_RE.test(arg) || PROC_ENVIRON_LEAF_RE.test(arg)) return true
	if (collapsed !== arg && (XARGS_SENSITIVE_LEAF_RE.test(collapsed) || PROC_ENVIRON_LEAF_RE.test(collapsed))) return true
	const sources = collapsed === arg ? [arg] : [arg, collapsed]
	for (const source of sources) {
		for (const rawTok of source.split(/[\s;|&()<>]+/)) {
			const tok = stripQuotes(rawTok)
			if (tok === '') continue
			for (const candidate of procCandidates(tok)) {
				for (const branch of expandBraceSegment(candidate)) {
					for (const rawSeg of branch.split('/')) {
						const folded = fold(stripQuotes(rawSeg))
						const cleaned = folded.includes(UNKNOWN) ? folded.replaceAll(UNKNOWN, '') : folded
						if (
							cleaned !== '' &&
							(leafMatches(cleaned, 'environ') || leafMatches(cleaned, 'fd') || leafMatches(cleaned, 'map_files') || leafMatches(cleaned, 'mem'))
						) {
							return true
						}
					}
				}
			}
		}
	}
	return false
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

function checkPsCommand(argv: readonly string[], legacyMode: boolean): string | undefined {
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
	standaloneLegacyPs: boolean,
	inheritedPipeProc: boolean,
	inheritedPipeLeaf: boolean,
	inheritedXargsPlaceholders: readonly string[],
	inheritedInXargs: boolean,
	debuggerDepth = 0,
	deadline = performance.now() + 750,
): string | undefined {
	const unvisited = visited.size === 0 ? commands : commands.filter((cmd) => !visited.has(cmd))
	if (unvisited.length === 0) return undefined
	const ownedHere = new Set<SimpleCommand>()
	let hasGroup = false
	for (const cmd of unvisited) {
		if (cmd.argv[0] === GROUP) hasGroup = true
		for (const child of cmd.inside) ownedHere.add(child)
		if (cmd.argv[0] !== GROUP) {
			for (const child of cmd.holds) ownedHere.add(child)
		}
	}
	let envLegacyPs = legacyPsEnv
	const activeCwds = [...(cwds.length > 0 ? cwds : [rules.home])]
	let activeCwdsCanSkip = cwdsCanSkipPlainWord(activeCwds, rules)
	const mentionsMemo = new Map<SimpleCommand, { readonly proc: boolean; readonly sensitiveLeaf: boolean }>()
	const pipeByDepth = new Map<number, { readonly proc: boolean; readonly leaf: boolean; readonly texts: PipeTextStream }>()
	let nextVisible: (SimpleCommand | undefined)[] | undefined
	let groupsStartingAt: Map<SimpleCommand, SimpleCommand[]> | undefined
	if (hasGroup) {
		const indexInUnvisited = new Map<SimpleCommand, number>()
		for (let i = 0; i < unvisited.length; i += 1) {
			const c = unvisited[i]
			if (c !== undefined) indexInUnvisited.set(c, i)
		}
		nextVisible = new Array<SimpleCommand | undefined>(unvisited.length)
		let lastVis: SimpleCommand | undefined
		for (let i = unvisited.length - 1; i >= 0; i -= 1) {
			const c = unvisited[i]
			if (c !== undefined && !ownedHere.has(c) && !visited.has(c)) lastVis = c
			nextVisible[i] = lastVis
		}
		groupsStartingAt = new Map<SimpleCommand, SimpleCommand[]>()
		for (let k = unvisited.length - 1; k >= 0; k -= 1) {
			const candidate = unvisited[k]
			if (candidate?.argv[0] !== GROUP || ownedHere.has(candidate)) continue
			const rawFirst = candidate.holds[0]
			if (rawFirst === undefined) continue
			const startIdx = indexInUnvisited.get(rawFirst)
			const firstHeld =
				startIdx !== undefined
					? nextVisible[startIdx]
					: candidate.holds.find((c) => !ownedHere.has(c) && !visited.has(c))
			if (firstHeld === undefined || firstHeld === candidate) continue
			const firstIdx = indexInUnvisited.get(firstHeld)
			if (firstIdx !== undefined && firstIdx >= k) continue
			const list = groupsStartingAt.get(firstHeld)
			if (list !== undefined) list.push(candidate)
			else groupsStartingAt.set(firstHeld, [candidate])
		}
	}
	const groupPipeStack: GroupPipeFrame[] = []
	for (let idx = 0; idx < unvisited.length; idx += 1) {
		if ((idx & 63) === 0 && performance.now() > deadline) {
			return 'a command too complex or large to check for process-environment reads'
		}
		const cmd = unvisited[idx]
		if (cmd === undefined || (ownedHere.size > 0 && ownedHere.has(cmd)) || visited.has(cmd)) continue
		visited.add(cmd)
		const prevDepth = pipeByDepth.get(cmd.depth) ?? EMPTY_PIPE_STATE
		const openingGroups = groupsStartingAt?.get(cmd)
		let openedWithStdinOverride = false
		if (openingGroups !== undefined) {
			for (const grp of openingGroups) {
				const top = groupPipeStack[groupPipeStack.length - 1]
				const incomingProc = grp.groupPiped === true ? prevDepth.proc : (top?.proc ?? inheritedPipeProc)
				const incomingLeaf = grp.groupPiped === true ? prevDepth.leaf : (top?.leaf ?? inheritedPipeLeaf)
				const grpStdin = extractCommandStdinStream(grp)
				const hasGrpStdin = grpStdin.texts.length > 0 || grpStdin.truncated
				if (hasGrpStdin) openedWithStdinOverride = true
				const incomingTexts: PipeTextStream = hasGrpStdin
					? grpStdin
					: !openedWithStdinOverride && grp.groupPiped === true
						? prevDepth.texts
						: (top?.texts ?? EMPTY_PIPE_TEXTS)
				groupPipeStack.push({
					proc: incomingProc,
					leaf: incomingLeaf,
					texts: incomingTexts,
					...createAccumulator(),
					end: grp,
				})
			}
		}
		const groupTop = groupPipeStack[groupPipeStack.length - 1]
		const groupPipeProc = groupTop?.proc ?? false
		const groupPipeLeaf = groupTop?.leaf ?? false
		const receivesPipe = cmd.piped || (cmd.argv[0] === GROUP && cmd.groupPiped === true && cmd.holds.length === 0)
		const usePipePrev = receivesPipe && !openedWithStdinOverride
		const pipedFromPrevProc = (usePipePrev ? prevDepth.proc : groupPipeProc) || ((inheritedInXargs || !receivesPipe) && inheritedPipeProc)
		const pipedFromPrevLeaf = (usePipePrev ? prevDepth.leaf : groupPipeLeaf) || ((inheritedInXargs || !receivesPipe) && inheritedPipeLeaf)
		const pipedFromPrevStream = usePipePrev ? prevDepth.texts : (groupTop?.texts ?? EMPTY_PIPE_TEXTS)
		const prefixChdirs = cmd.prefix.length === 0 ? EMPTY_STRINGS : extractPrefixChdirs(cmd.prefix, activeCwds, rules)
		const cmdCwds = prefixChdirs.length > 0 ? [...prefixChdirs, ...activeCwds] : activeCwds
		const cmdCwdsCanSkip = prefixChdirs.length === 0 ? activeCwdsCanSkip : activeCwdsCanSkip && cwdsCanSkipPlainWord(prefixChdirs, rules)
		const cmdMentions = commandMentionsProcSearchRoot(
			cmd,
			cmdCwds,
			rules,
			undefined,
			prefixChdirs.length === 0 ? mentionsMemo : new Map<SimpleCommand, { readonly proc: boolean; readonly sensitiveLeaf: boolean }>(),
			cmdCwdsCanSkip,
		)
		const prefixLegacy = cmd.prefix.length > 0 && cmd.prefix.some((w) => /^(?:command_mode=legacy|ps_personality=bsd)$/i.test(w))
		const cmdLegacyPs = envLegacyPs || prefixLegacy || cmd.legacyPsEnv === true
		const inXargs = inheritedInXargs || (cmd.via.length > 0 && cmd.via.includes('xargs'))
		const placeholders = inXargs
			? [...new Set([...inheritedXargsPlaceholders, ...extractXargsPlaceholders(cmd.prefix)])]
			: inheritedXargsPlaceholders
		const first = cmd.argv[0]
		let effectiveArgv: readonly string[] = cmd.argv
		let effectiveBin = ''
		if (first !== undefined) {
			const rawBin = fold(posix.basename(first))
			const unwrapMultiCall = MULTI_CALL_BINS.has(rawBin) && cmd.argv[1] !== undefined
			if (unwrapMultiCall) {
				effectiveArgv = cmd.argv.slice(1)
				effectiveBin = fold(posix.basename(effectiveArgv[0] ?? ''))
			} else {
				effectiveBin = rawBin
			}
			const effectiveCmd = unwrapMultiCall ? { ...cmd, argv: effectiveArgv } : cmd
			if (inXargs) {
				if (cmdCwds.some((cwd) => isProcSearchRoot(normalizeProcPath(cwd)))) {
					return 'a read of /proc process environment data'
				}
				if (
					(pipedFromPrevProc || cmdMentions.proc) &&
					(pipedFromPrevLeaf ||
						effectiveBin === 'find' ||
						isRecursiveSearchCommand(effectiveBin, effectiveArgv) ||
						effectiveArgv.slice(1).some(argMatchesSensitiveLeaf) ||
						cmd.redirects.some((redir) => argMatchesSensitiveLeaf(redir.target)))
				) {
					return 'a read of /proc process environment data'
				}
			}
			if (effectiveBin === 'export' || effectiveBin === 'declare' || effectiveBin === 'typeset' || effectiveBin === 'readonly' || effectiveBin === 'local') {
				for (const arg of effectiveArgv.slice(1)) {
					if (/^(?:command_mode=legacy|ps_personality=bsd)$/i.test(arg) || (standaloneLegacyPs && /^(?:command_mode|ps_personality)$/i.test(arg))) {
						envLegacyPs = true
					}
				}
			} else if (effectiveBin === 'ps') {
				const why = checkPsCommand(effectiveArgv, cmdLegacyPs)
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
						if (!activeCwds.includes(norm)) {
							activeCwds.push(norm)
							if (activeCwdsCanSkip && !classifyCwd(norm).canSkipPlainWord) activeCwdsCanSkip = false
							mentionsMemo.clear()
						}
					}
				}
			} else {
				const dumpWhy = checkProcessDumpCommand(effectiveBin, effectiveCmd, cmdCwds, rules, debuggerDepth, pipedFromPrevStream)
				if (dumpWhy !== undefined) return dumpWhy
				const searchWhy = checkRecursiveProcSearch(effectiveBin, effectiveArgv, cmdCwds, rules)
				if (searchWhy !== undefined) return searchWhy
			}
			if (SCRIPT_INTERPRETER_RE.test(effectiveBin)) {
				const why = checkInterpreterProcEnviron(effectiveBin, effectiveCmd)
				if (why !== undefined) return why
			}
			if (effectiveBin === 'curl' || effectiveBin === 'wget') {
				const insideStream = cmd.inside.length > 0 ? collectInsideTexts(cmd.inside, new Set<SimpleCommand>()) : EMPTY_PIPE_TEXTS
				const rawSources: string[] = [
					...extractStdinRedirects(cmd),
					...insideStream.texts,
					...pipedFromPrevStream.texts,
				]
				for (const src of rawSources) {
					for (const rawLine of normalizeShellEscapes(src).split(/\r?\n/)) {
						const line = rawLine.trim()
						if (line !== '' && procCandidates(line).some((candidate) => isProcEnvironPath(candidate, cmdCwds, rules))) {
							return 'a read of /proc process environment data'
						}
					}
				}
				if (pipedFromPrevStream.truncated || insideStream.truncated) {
					return 'a command too complex or large to check for process-environment reads'
				}
			}
		}
		const checkRawToken = (raw: string): string | undefined => {
			if (cmdCwdsCanSkip && placeholders.length === 0 && PLAIN_SAFE_WORD_RE.test(raw)) return undefined
			for (const candidate of procCandidates(raw)) {
				if (isProcEnvironPath(candidate, cmdCwds, rules)) return 'a read of /proc process environment data'
			}
			for (const ph of placeholders) {
				if (!raw.includes(ph)) continue
				const sub = raw.replaceAll(ph, UNKNOWN)
				for (const candidate of procCandidates(sub)) {
					if (resolveProcTokens(candidate, cmdCwds, rules).some(isOpaqueProcPath)) {
						return 'a read of /proc process environment data'
					}
				}
			}
			return undefined
		}
		for (const raw of cmd.prefix) {
			const hit = checkRawToken(raw)
			if (hit !== undefined) return hit
		}
		for (const raw of cmd.argv) {
			const hit = checkRawToken(raw)
			if (hit !== undefined) return hit
		}
		for (const redir of cmd.redirects) {
			const hit = checkRawToken(redir.target)
			if (hit !== undefined) return hit
		}
		if (cmd.inside.length > 0 && cmd.inside.some((child) => !visited.has(child))) {
			const inside = visitCommands(
				cmd.inside,
				activeCwds,
				rules,
				visited,
				envLegacyPs,
				standaloneLegacyPs,
				pipedFromPrevProc,
				pipedFromPrevLeaf,
				placeholders,
				inheritedInXargs,
				debuggerDepth,
				deadline,
			)
			if (inside !== undefined) return inside
		}
		if (cmd.holds.length > 0 && cmd.holds.some((child) => !visited.has(child))) {
			const heldPipeProc = pipedFromPrevProc || (inXargs && cmdMentions.proc)
			const heldPipeLeaf = pipedFromPrevLeaf || (inXargs && cmdMentions.sensitiveLeaf)
			const held = visitCommands(
				cmd.holds,
				cmdCwds,
				rules,
				visited,
				cmdLegacyPs,
				standaloneLegacyPs,
				heldPipeProc,
				heldPipeLeaf,
				placeholders,
				inXargs,
				debuggerDepth,
				deadline,
			)
			if (held !== undefined) return held
		}
		let poppedStream: PipeTextStream = EMPTY_PIPE_TEXTS
		if (groupPipeStack[groupPipeStack.length - 1]?.end === cmd) {
			const nextCmd = nextVisible?.[idx + 1]
			const nextConsumesPipe =
				nextCmd !== undefined &&
				(nextCmd.piped || (groupsStartingAt?.get(nextCmd)?.some((g) => g.groupPiped === true) ?? false))
			while (groupPipeStack[groupPipeStack.length - 1]?.end === cmd) {
				const popped = groupPipeStack.pop()
				if (popped !== undefined) {
					const enclosing = groupPipeStack[groupPipeStack.length - 1]
					const stolen = enclosing !== undefined && mergeFrameIntoParent(enclosing, popped, !nextConsumesPipe)
					poppedStream = stolen ? EMPTY_PIPE_TEXTS : { texts: popped.emitted, truncated: popped.truncated }
				}
			}
		}
		let ownStream: PipeTextStream
		if (cmd.argv[0] !== GROUP) {
			const outBin = effectiveBin
			if (outBin === 'tee' || outBin === 'cat') {
				const outArgs = effectiveArgv.slice(1)
				const cmdStdinStream = extractCommandStdinStream(cmd)
				const hasCmdStdin = cmdStdinStream.texts.length > 0 || cmdStdinStream.truncated
				const catArgProcStream =
					outBin === 'cat' && cmd.argProcSubstIn !== undefined && cmd.argProcSubstIn.length > 0
						? collectInsideTexts(cmd.argProcSubstIn, new Set<SimpleCommand>())
						: EMPTY_PIPE_TEXTS
				const hasCatArgProc = catArgProcStream.texts.length > 0 || catArgProcStream.truncated
				const readsStdin = outBin === 'tee' || catReadsStdin(outArgs)
				const hasPipeInput = pipedFromPrevStream.texts.length > 0 || pipedFromPrevStream.truncated
				if ((readsStdin && (hasPipeInput || hasCmdStdin)) || hasCatArgProc) {
					const acc = createAccumulator()
					if (readsStdin) {
						if (hasPipeInput) appendStreamToAccumulator(acc, pipedFromPrevStream)
						if (hasCmdStdin) appendStreamToAccumulator(acc, cmdStdinStream)
					}
					if (hasCatArgProc) appendStreamToAccumulator(acc, catArgProcStream)
					ownStream = { texts: acc.emitted, truncated: acc.truncated }
				} else {
					ownStream = extractCommandDirectTexts(cmd)
				}
			} else {
				ownStream = extractCommandDirectTexts(cmd)
			}
			const enclosing = groupPipeStack[groupPipeStack.length - 1]
			if (enclosing !== undefined && (ownStream.texts.length > 0 || ownStream.truncated)) {
				appendStreamToAccumulator(enclosing, ownStream)
			}
		} else {
			ownStream = poppedStream
		}
		const nextProc = cmdMentions.proc || pipedFromPrevProc
		const nextLeaf = cmdMentions.sensitiveLeaf || pipedFromPrevLeaf
		if (!nextProc && !nextLeaf && ownStream === EMPTY_PIPE_TEXTS) {
			if (prevDepth !== EMPTY_PIPE_STATE) pipeByDepth.set(cmd.depth, EMPTY_PIPE_STATE)
		} else {
			pipeByDepth.set(cmd.depth, { proc: nextProc, leaf: nextLeaf, texts: ownStream })
		}
	}
	return undefined
}

/**
 * Refuse commands that dump another process's environment variables (`ps -E`, BSD `ps e`/`auxe`, or
 * reading `/proc/<pid>/environ`). A text tripwire matching `paths.ts` command parsing.
 */
export function refuseProcessEnvDump(
	command: string,
	rules: GuardRules,
	cwds: readonly string[],
	preparsed?: readonly SimpleCommand[] | null | undefined,
): string | undefined {
	const commands = preparsed === undefined ? readCommands(command, rules, cwds) : (preparsed ?? undefined)
	if (commands === undefined) return 'a command too complex or large to check for process-environment reads'
	return visitCommands(commands, cwds, rules, new Set<SimpleCommand>(), false, LEGACY_STANDALONE_ASSIGN_RE.test(command), false, false, [], false)
}
