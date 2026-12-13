import { posix } from 'node:path'
import { collapseStringConcat, expandHome, fold, globMatch, GROUP, readCommands, resolveCandidates, stripFirmlink, stripOpenPrefixes, UNKNOWN, type GuardRules, type SimpleCommand } from './paths.ts'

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
	readonly depths: readonly number[]
	readonly extraAlts: readonly string[]
}

interface DotMaskFrame {
	union: number
	cur: number
	curHasNormal: boolean
	anyNormal: boolean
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

function collapseToSingleString(item: string, slashReplacement: string): string {
	const spans = findOuterBraceSpans(item)
	if (spans.length === 0) return item
	let out = ''
	let cursor = 0
	for (const span of spans) {
		out += item.slice(cursor, span.start)
		out += span.hasSlash ? slashReplacement : '*'
		cursor = span.end + 1
	}
	out += item.slice(cursor)
	return out
}

function dotMaskCombine(a: number, b: number): number {
	let out = 0
	if ((a & 1) !== 0) out |= b
	if ((a & 2) !== 0) out |= (b << 1) & 7
	if ((a & 4) !== 0) out |= (b << 2) & 7
	return out
}

function scanDotMask(expr: string): { readonly mask: number; readonly hasNormal: boolean } {
	if (!expr.includes(',') && isSequenceBrace(expr)) return { mask: 0, hasNormal: true }
	const stack: DotMaskFrame[] = [{ union: 0, cur: 1, curHasNormal: false, anyNormal: false, hasComma: true, openIdx: -1 }]
	for (let i = 0; i < expr.length; i += 1) {
		const top = stack[stack.length - 1]
		if (top === undefined) break
		const ch = expr[i]
		if (ch === '{') {
			stack.push({ union: 0, cur: 1, curHasNormal: false, anyNormal: false, hasComma: false, openIdx: i })
		} else if (ch === ',') {
			top.hasComma = true
			top.union |= top.cur
			if (top.curHasNormal || top.cur === 0) top.anyNormal = true
			top.cur = 1
			top.curHasNormal = false
		} else if (ch === '}') {
			if (stack.length > 1) {
				const popped = stack.pop()
				const parent = stack[stack.length - 1]
				if (popped !== undefined && parent !== undefined) {
					if (popped.hasComma || isSequenceBrace(expr.slice(popped.openIdx + 1, i))) {
						popped.union |= popped.cur
						if (popped.curHasNormal || popped.cur === 0) popped.anyNormal = true
						const dotOverflow =
							((parent.cur & 4) !== 0 && (popped.union & 6) !== 0) || ((parent.cur & 2) !== 0 && (popped.union & 4) !== 0)
						parent.curHasNormal = parent.curHasNormal || popped.anyNormal || dotOverflow
						parent.cur = dotMaskCombine(parent.cur, popped.union)
					} else {
						parent.cur = 0
						parent.curHasNormal = true
					}
				}
			} else {
				top.cur = 0
				top.curHasNormal = true
			}
		} else if (ch === '.') {
			if ((top.cur & 4) !== 0) top.curHasNormal = true
			top.cur = (top.cur << 1) & 7
		} else {
			top.cur = 0
			top.curHasNormal = true
		}
	}
	while (stack.length > 1) {
		stack.pop()
		const parent = stack[stack.length - 1]
		if (parent !== undefined) {
			parent.cur = 0
			parent.curHasNormal = true
		}
	}
	const root = stack[0]
	if (root === undefined) return { mask: 0, hasNormal: true }
	root.union |= root.cur
	if (root.curHasNormal || root.cur === 0) root.anyNormal = true
	return { mask: root.union, hasNormal: root.anyNormal }
}

function hasSensitiveLeafSeg(pathStr: string): boolean {
	for (const seg of pathStr.split('/')) {
		const f = fold(seg)
		if (f === '' || f === '*' || f === '**') continue
		if (leafMatches(f, 'environ') || leafMatches(f, 'fd') || leafMatches(f, 'map_files') || leafMatches(f, 'mem')) return true
	}
	return false
}

function forEachTopLevelAlt(inner: string, visit: (alt: string) => void): void {
	let depth = 0
	let start = 0
	for (let i = 0; i < inner.length; i += 1) {
		const ch = inner[i]
		if (ch === '{') depth += 1
		else if (ch === '}' && depth > 0) depth -= 1
		else if (ch === ',' && depth === 0) {
			visit(inner.slice(start, i))
			start = i + 1
		}
	}
	visit(inner.slice(start))
}

function clampDepth(d: number): number {
	return Math.max(-16, Math.min(16, d))
}

function splitTopLevelSlashes(expr: string): readonly string[] {
	const out: string[] = []
	let depth = 0
	let start = 0
	for (let i = 0; i < expr.length; i += 1) {
		const ch = expr[i]
		if (ch === '{') depth += 1
		else if (ch === '}' && depth > 0) depth -= 1
		else if (ch === '/' && depth === 0) {
			out.push(expr.slice(start, i))
			start = i + 1
		}
	}
	out.push(expr.slice(start))
	return out
}

function computeExprDepths(expr: string, depthLimit = 8): ReadonlySet<number> {
	if (!expr.includes('/')) {
		if (!expr.includes('{')) {
			if (expr === '' || expr === '.') return new Set([0])
			if (expr === '..') return new Set([-1])
			return new Set([1])
		}
		const out = new Set<number>()
		const { mask, hasNormal } = scanDotMask(expr)
		if ((mask & 3) !== 0) out.add(0)
		if ((mask & 4) !== 0) out.add(-1)
		if (hasNormal || mask === 0) out.add(1)
		return out
	}
	if (!expr.includes('{')) {
		if (!expr.includes('.')) {
			let segs = 0
			for (const seg of expr.split('/')) {
				if (seg !== '') segs += 1
			}
			return new Set([segs === 0 ? 0 : Math.min(16, segs)])
		}
		const norm = posix.normalize(expr)
		if (norm === '.' || norm === '/') return new Set([0])
		const segs = norm.split('/')
		let ups = 0
		let downs = 0
		for (const seg of segs) {
			if (seg === '' || seg === '.') continue
			if (seg === '..' && downs === 0) ups += 1
			else downs += 1
		}
		return new Set([clampDepth(downs - ups)])
	}
	const topSegs = splitTopLevelSlashes(expr)
	if (topSegs.length > 1) {
		let acc = new Set<number>([0])
		for (const seg of topSegs) {
			if (seg === '') continue
			const segDepths = computeExprDepths(seg, depthLimit - 1)
			const next = new Set<number>()
			for (const a of acc) {
				for (const b of segDepths) next.add(clampDepth(a + b))
			}
			acc = next
		}
		return acc
	}
	if (depthLimit <= 0) return new Set([-1, 0, 1, 2])
	const outer = findOuterBraceSpans(expr)
	if (outer.length === 0) {
		const norm = posix.normalize(expr)
		if (norm === '.' || norm === '/') return new Set([0])
		const segs = norm.split('/')
		let ups = 0
		let downs = 0
		for (const seg of segs) {
			if (seg === '' || seg === '.') continue
			if (seg === '..' && downs === 0) ups += 1
			else downs += 1
		}
		return new Set([clampDepth(downs - ups)])
	}
	if (outer.length === 1) {
		const span = outer[0]
		if (span === undefined) return new Set([1])
		const inner = expr.slice(span.start + 1, span.end)
		const pre = expr.slice(0, span.start)
		const suf = expr.slice(span.end + 1)
		const out = new Set<number>()
		if (pre === '' && suf === '') {
			forEachTopLevelAlt(inner, (alt) => {
				for (const d of computeExprDepths(alt, depthLimit - 1)) out.add(d)
			})
			return out.size > 0 ? out : new Set([1])
		}
		const hasPre = pre.length > 0
		const hasSuf = suf.length > 0
		forEachTopLevelAlt(inner, (alt) => {
			if (!alt.includes('/')) {
				if (/^\.*$/.test(pre) && /^\.*$/.test(suf)) {
					for (const d of computeExprDepths(`${pre}${alt}${suf}`, 0)) out.add(d)
				} else {
					out.add(1)
				}
				return
			}
			const addPre = hasPre && alt.startsWith('/') ? 1 : 0
			const addSuf = hasSuf && alt.endsWith('/') ? 1 : 0
			for (const d of computeExprDepths(alt, depthLimit - 1)) {
				out.add(clampDepth(d + addPre + addSuf))
			}
		})
		return out.size > 0 ? out : new Set([1])
	}
	let acc = new Set<number>([expr.startsWith('/') ? 0 : 1])
	for (const span of outer) {
		const sub = computeExprDepths(expr.slice(span.start, span.end + 1), depthLimit - 1)
		const next = new Set<number>()
		for (const a of acc) {
			for (const b of sub) {
				next.add(clampDepth(a + b))
				next.add(clampDepth(a + b - 1))
			}
		}
		acc = next
	}
	return acc
}

function analyzeBraceSpan(item: string, span: OuterBraceSpan): AnalyzedBraceSpan {
	const inner = item.slice(span.start + 1, span.end)
	const foldedInner = fold(inner)
	let hasProc = foldedInner.includes('proc')
	if (!hasProc && /[p*?[]/.test(foldedInner)) {
		forEachTopLevelAlt(inner, (alt) => {
			if (hasProc || alt === '') return
			if (!alt.includes('*') && !alt.includes('?') && !alt.includes('[') && !alt.includes('{')) return
			const probe = alt.includes('{') ? collapseToSingleString(alt, '*') : alt
			for (const seg of probe.split('/')) {
				const f = fold(seg)
				if (f !== '' && f !== '*' && f !== '**' && f.length <= 16 && leafMatches(f, 'proc')) {
					hasProc = true
					break
				}
			}
		})
	}
	const depthSet = new Set<number>()
	const extraAlts: string[] = []
	if (!span.hasSlash) {
		const { mask, hasNormal } = scanDotMask(inner)
		if ((mask & 3) !== 0) depthSet.add(0)
		if ((mask & 4) !== 0) depthSet.add(-1)
		if (hasNormal) depthSet.add(1)
	} else {
		forEachTopLevelAlt(inner, (alt) => {
			for (const d of computeExprDepths(alt, 8)) depthSet.add(d)
			if (extraAlts.length < 4 && alt.includes('/') && alt.includes('..')) {
				const probeAlt = alt.includes('{') ? collapseToSingleString(alt, '*') : alt
				const normAlt = posix.normalize(probeAlt)
				if (normAlt.startsWith('../') && hasSensitiveLeafSeg(normAlt)) {
					extraAlts.push(normAlt)
				}
			}
		})
	}
	if (depthSet.size === 0) depthSet.add(1)
	const depths = [...depthSet].sort((a, b) => a - b)
	return { ...span, hasProc, depths, extraAlts }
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

function depthPath(d: number): string {
	if (d === 0) return '.'
	if (d < 0) return Array.from({ length: -d }, () => '..').join('/')
	return Array.from({ length: d }, () => '*').join('/')
}

function collapseRemainingBraces(item: string): readonly string[] {
	const rawSpans = findOuterBraceSpans(item)
	if (rawSpans.length === 0) return [item]
	const spans = rawSpans.map((span) => analyzeBraceSpan(item, span))
	const out = new Set<string>()
	const hasPlainProc = spans.some((span) => !span.hasSlash && span.hasProc)
	const emitWith = (chooseDepth: (span: AnalyzedBraceSpan, idx: number) => number): void => {
		out.add(renderSpans(item, spans, (span, idx) => depthPath(chooseDepth(span, idx))))
		if (hasPlainProc) {
			out.add(renderSpans(item, spans, (span, idx) => (!span.hasSlash && span.hasProc ? 'proc' : depthPath(chooseDepth(span, idx)))))
		}
	}
	const minDepth = (span: AnalyzedBraceSpan): number => span.depths[0] ?? 1
	const maxDepth = (span: AnalyzedBraceSpan): number => span.depths[span.depths.length - 1] ?? 1
	const minNonNeg = (span: AnalyzedBraceSpan): number => span.depths.find((d) => d >= 0) ?? minDepth(span)
	out.add(renderSpans(item, spans, () => '*'))
	if (spans.some((span) => span.hasSlash)) {
		out.add(renderSpans(item, spans, (span) => (span.hasSlash ? '*/*' : '*')))
	}
	if (spans.some((span) => span.hasSlash && span.hasProc)) {
		out.add('/proc/*/*')
	}
	emitWith(minDepth)
	const multiIndices: number[] = []
	for (let idx = 0; idx < spans.length; idx += 1) {
		const span = spans[idx]
		if (span !== undefined && span.depths.length > 1) multiIndices.push(idx)
	}
	if (multiIndices.length > 0) {
		emitWith(maxDepth)
		if (spans.some((span) => minDepth(span) < 0 && minNonNeg(span) >= 0)) {
			emitWith(minNonNeg)
		}
		const emitDepthDp = (
			activeIndices: readonly number[],
			reverseOrder: boolean,
			baseline: (span: AnalyzedBraceSpan) => number,
		): void => {
			const capped = activeIndices.slice(0, 32)
			const MAX_SUM = 32
			let dp = new Map<number, readonly number[]>([[0, []]])
			for (const spanIdx of capped) {
				const span = spans[spanIdx]
				if (span === undefined) continue
				const choices = reverseOrder ? [...span.depths].reverse() : span.depths
				const next = new Map<number, readonly number[]>()
				for (const [sum, witness] of dp) {
					for (const d of choices) {
						const total = Math.max(-MAX_SUM, Math.min(MAX_SUM, sum + d))
						if (!next.has(total)) next.set(total, [...witness, d])
					}
				}
				dp = next
			}
			const indexPos = new Map<number, number>()
			for (let pos = 0; pos < capped.length; pos += 1) {
				const idx = capped[pos]
				if (idx !== undefined) indexPos.set(idx, pos)
			}
			for (const witness of dp.values()) {
				emitWith((span, idx) => {
					const pos = indexPos.get(idx)
					return pos !== undefined ? (witness[pos] ?? baseline(span)) : baseline(span)
				})
			}
		}
		emitDepthDp(multiIndices, false, minDepth)
		if (multiIndices.length > 1) emitDepthDp(multiIndices, true, maxDepth)
		const literalProcAt = fold(item).indexOf('proc')
		if (literalProcAt >= 0) {
			const postProcMulti = multiIndices.filter((idx) => (spans[idx]?.start ?? -1) > literalProcAt)
			if (postProcMulti.length > 0 && postProcMulti.length < multiIndices.length) {
				emitDepthDp(postProcMulti, false, minDepth)
			}
		}
		if (hasPlainProc) {
			const nonProcMulti = multiIndices.filter((idx) => {
				const s = spans[idx]
				return s !== undefined && !(!s.hasSlash && s.hasProc)
			})
			if (nonProcMulti.length > 0 && nonProcMulti.length < multiIndices.length) {
				emitDepthDp(nonProcMulti, false, minDepth)
			}
		}
	}
	let extraAltCalls = 0
	for (let idx = 0; idx < spans.length && extraAltCalls < 16; idx += 1) {
		const span = spans[idx]
		if (span === undefined) continue
		for (const alt of span.extraAlts) {
			if (extraAltCalls >= 16) break
			out.add(renderSpans(item, spans, (other, otherIdx) => (otherIdx === idx ? alt : depthPath(minDepth(other)))))
			extraAltCalls += 1
		}
	}
	return [...out]
}

function expandBraceSegment(raw: string): readonly string[] {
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
					next.push(...collapseRemainingBraces(item))
				} else {
					const rawAlts = body.split(',')
					if (next.length + rawAlts.length <= 512 && rawAlts.length * (prefix.length + suffix.length) <= 65_536) {
						for (const alt of rawAlts) next.push(`${prefix}${alt}${suffix}`)
					} else {
						next.push(...collapseRemainingBraces(item))
					}
				}
			} else {
				next.push(...collapseRemainingBraces(item))
			}
		}
		variants = next
		if (!expanded) break
	}
	return variants.flatMap((item) => (findInnerBrace(item) === undefined ? [item] : collapseRemainingBraces(item)))
}

function resolveProcTokens(raw: string, cwds: readonly string[], rules: GuardRules): string[] {
	const bases = cwds.length > 0 ? cwds : [rules.home]
	const out: string[] = []
	const pushNorm = (rawPath: string): void => {
		const norm = normalizeProcPath(rawPath)
		out.push(norm)
		if (norm.includes(UNKNOWN)) {
			out.push(normalizeProcPath(norm.replaceAll(UNKNOWN, '')))
		}
	}
	for (const branch of expandBraceSegment(raw)) {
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

function procCandidates(word: string): string[] {
	const out = [word]
	const eq = word.indexOf('=')
	if (eq >= 0) out.push(word.slice(eq + 1))
	if (word.startsWith('-') && !word.startsWith('--') && word.length > 2) {
		if (/^-[A-Za-z]/.test(word)) out.push(word.slice(2))
		const clustered = /^-[A-Za-z0-9]*?[afCD](.+)$/.exec(word)
		if (clustered?.[1] !== undefined && clustered[1] !== '') out.push(clustered[1])
		const slash = word.indexOf('/')
		if (slash > 1 && /^-[A-Za-z0-9]+$/.test(word.slice(0, slash))) {
			out.push(word.slice(slash))
		}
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
		if (!hasArgsFlag && second !== undefined && (/^\d+$/.test(second) || second === UNKNOWN)) {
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

function commandMentionsProcSearchRoot(cmd: SimpleCommand, cwds: readonly string[], rules: GuardRules, visited: Set<SimpleCommand>): { proc: boolean; sensitiveLeaf: boolean } {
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
	for (const word of cmd.prefix) scanText(word)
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
): string | undefined {
	const unvisited = commands.filter((cmd) => !visited.has(cmd))
	if (unvisited.length === 0) return undefined
	const ownedHere = new Set<SimpleCommand>()
	for (const cmd of unvisited) {
		for (const child of cmd.inside) ownedHere.add(child)
		if (cmd.argv[0] !== GROUP) {
			for (const child of cmd.holds) ownedHere.add(child)
		}
	}
	let envLegacyPs = legacyPsEnv
	const activeCwds = [...(cwds.length > 0 ? cwds : [rules.home])]
	const pipeByDepth = new Map<number, { proc: boolean; leaf: boolean }>()
	const groupPipeStack: { readonly proc: boolean; readonly leaf: boolean; readonly end: SimpleCommand }[] = []
	for (let idx = 0; idx < unvisited.length; idx += 1) {
		const cmd = unvisited[idx]
		if (cmd === undefined || ownedHere.has(cmd) || visited.has(cmd)) continue
		visited.add(cmd)
		const prevDepth = pipeByDepth.get(cmd.depth) ?? { proc: false, leaf: false }
		if (cmd.grouped) {
			const top = groupPipeStack[groupPipeStack.length - 1]
			const incomingProc = cmd.piped ? prevDepth.proc : (top?.proc ?? inheritedPipeProc)
			const incomingLeaf = cmd.piped ? prevDepth.leaf : (top?.leaf ?? inheritedPipeLeaf)
			for (let k = unvisited.length - 1; k > idx; k -= 1) {
				const candidate = unvisited[k]
				if (candidate?.argv[0] === GROUP && candidate.holds[0] === cmd) {
					groupPipeStack.push({ proc: incomingProc, leaf: incomingLeaf, end: candidate })
				}
			}
		}
		const groupTop = groupPipeStack[groupPipeStack.length - 1]
		const groupPipeProc = groupTop?.proc ?? false
		const groupPipeLeaf = groupTop?.leaf ?? false
		const pipedFromPrevProc = (cmd.piped ? prevDepth.proc : groupPipeProc) || ((inheritedInXargs || !cmd.piped) && inheritedPipeProc)
		const pipedFromPrevLeaf = (cmd.piped ? prevDepth.leaf : groupPipeLeaf) || ((inheritedInXargs || !cmd.piped) && inheritedPipeLeaf)
		const prefixChdirs = extractPrefixChdirs(cmd.prefix, activeCwds, rules)
		const cmdCwds = prefixChdirs.length > 0 ? [...prefixChdirs, ...activeCwds] : activeCwds
		const cmdMentions = commandMentionsProcSearchRoot(cmd, cmdCwds, rules, new Set<SimpleCommand>())
		const prefixLegacy = cmd.prefix.some((w) => /^(?:command_mode=legacy|ps_personality=bsd)$/i.test(w))
		const cmdLegacyPs = envLegacyPs || prefixLegacy || cmd.legacyPsEnv === true
		const inXargs = inheritedInXargs || cmd.via.includes('xargs')
		const placeholders = inXargs
			? [...new Set([...inheritedXargsPlaceholders, ...extractXargsPlaceholders(cmd.prefix)])]
			: inheritedXargsPlaceholders
		const first = cmd.argv[0]
		if (first !== undefined) {
			const rawBin = fold(posix.basename(first))
			const unwrapMultiCall = MULTI_CALL_BINS.has(rawBin) && cmd.argv[1] !== undefined
			const effectiveArgv = unwrapMultiCall ? cmd.argv.slice(1) : cmd.argv
			const effectiveBin = unwrapMultiCall ? fold(posix.basename(effectiveArgv[0] ?? '')) : rawBin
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
		for (const raw of [...cmd.prefix, ...cmd.argv, ...cmd.redirects.map((redir) => redir.target)]) {
			if (procCandidates(raw).some((candidate) => isProcEnvironPath(candidate, cmdCwds, rules))) return 'a read of /proc process environment data'
			for (const ph of placeholders) {
				if (!raw.includes(ph)) continue
				const sub = raw.replaceAll(ph, UNKNOWN)
				if (procCandidates(sub).some((candidate) => resolveProcTokens(candidate, cmdCwds, rules).some(isOpaqueProcPath))) {
					return 'a read of /proc process environment data'
				}
			}
		}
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
		)
		if (inside !== undefined) return inside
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
		)
		if (held !== undefined) return held
		while (groupPipeStack[groupPipeStack.length - 1]?.end === cmd) {
			groupPipeStack.pop()
		}
		pipeByDepth.set(cmd.depth, {
			proc: cmdMentions.proc || pipedFromPrevProc,
			leaf: cmdMentions.sensitiveLeaf || pipedFromPrevLeaf,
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
	return visitCommands(commands, cwds, rules, new Set<SimpleCommand>(), false, LEGACY_STANDALONE_ASSIGN_RE.test(command), false, false, [], false)
}
