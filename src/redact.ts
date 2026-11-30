/**
 * Secret redaction for tool results, driven by gitleaks' rules (src/gitleaks-rules.generated.ts, MIT, see
 * THIRD_PARTY_NOTICES.md). Matching follows gitleaks' detector: keywords pre-filter, the secret is the rule's
 * `secretGroup` or else the first non-empty capture group, a rule's entropy threshold must be exceeded, and the
 * global and rule allowlists can release a match.
 *
 * gitleaks' patterns are written for Go's RE2, which never backtracks; JavaScript's engine does. `toJsRegex` converts
 * the syntax, and the plugin runs `redactText` in a worker with a deadline (redact-worker.ts), so a pattern that
 * backtracks on hostile input withholds the result instead of hanging DSH or letting it through.
 */

export interface GitleaksAllowlist {
	readonly regexes?: readonly string[]
	readonly stopwords?: readonly string[]
	/** What the allowlist regexes are matched against: the secret (default), the whole match, or the line. */
	readonly regexTarget?: 'secret' | 'match' | 'line'
	/** `OR` (default): any criterion releases the match. `AND`: every present criterion must. */
	readonly condition?: 'OR' | 'AND'
}
export interface GitleaksRule {
	readonly id: string
	readonly regex: string
	readonly keywords: readonly string[]
	readonly entropy?: number
	readonly secretGroup?: number
	readonly allowlists?: readonly GitleaksAllowlist[]
}
interface CompiledAllowlist { readonly regexes: readonly RegExp[]; readonly stopwords: readonly string[]; readonly target: 'secret' | 'match' | 'line'; readonly all: boolean }
export interface CompiledRule { readonly id: string; readonly regex: RegExp; readonly keywords: readonly string[]; readonly entropy: number; readonly secretGroup: number; readonly allowlists: readonly CompiledAllowlist[] }
export interface RuleSet { readonly rules: readonly CompiledRule[]; readonly global: CompiledAllowlist; readonly dropped: readonly string[] }

/** What replaces a secret. `checkCall` refuses writes that contain it, so a redacted read cannot overwrite the real value. */
export const MARKER_PREFIX = '[dsh-hardening-kit redacted '
export const marker = (ruleId: string): string => `${MARKER_PREFIX}${ruleId}]`

const POSIX: Readonly<Record<string, string>> = {
	alnum: 'a-zA-Z0-9', alpha: 'a-zA-Z', digit: '0-9', lower: 'a-z', upper: 'A-Z', space: '\\s', xdigit: '0-9A-Fa-f',
	word: '\\w', punct: '!-\\/:-@\\[-`{-~', blank: ' \\t', cntrl: '\\x00-\\x1f\\x7f', print: '\\x20-\\x7e', graph: '\\x21-\\x7e',
}

/**
 * Convert a Go (RE2) pattern to a JavaScript one: leading `(?flags)` become RegExp flags, a bare `(?flags)` later in
 * the pattern becomes a scoped modifier group to the end of its enclosing group, `(?P<name>` becomes `(?<name>`,
 * `\A` and `\z` become `^` and `$`, and POSIX classes like `[:alnum:]` are spelled out. Throws on what it cannot map.
 */
export function toJsRegex(go: string): { readonly source: string; readonly flags: string } {
	let flags = ''
	let rest = go
	const lead = /^\(\?([imsU]+)\)/.exec(rest)
	if (lead !== null) {
		for (const flag of lead[1] ?? '') {
			if (flag === 'U') throw new Error('ungreedy flag (?U) has no JavaScript equivalent')
			if (!flags.includes(flag)) flags += flag
		}
		rest = rest.slice(lead[0].length)
	}
	let out = ''
	/** Open-group stack: the scoped modifier groups opened inside each group, closed when it ends. */
	const opens: string[][] = [[]]
	const close = (): string => ')'.repeat(opens.at(-1)?.length ?? 0)
	let inClass = false
	for (let i = 0; i < rest.length; i++) {
		const ch = rest[i] ?? ''
		if (ch === '\\') {
			const next = rest[i + 1] ?? ''
			if (next === 'x' && rest[i + 2] === '{') throw new Error('\\x{...} escapes are not supported')
			if (next === 'Q') throw new Error('\\Q...\\E quoting is not supported')
			if (!inClass && next === 'A') { out += '^'; i++; continue }
			if (!inClass && next === 'z') { out += '$'; i++; continue }
			out += ch + next
			i++
			continue
		}
		if (inClass) {
			const posix = /^\[:(\^?)([a-z]+):\]/.exec(rest.slice(i))
			if (posix !== null) {
				const body = POSIX[posix[2] ?? '']
				if (body === undefined || posix[1] === '^') throw new Error(`POSIX class ${posix[0]} is not supported`)
				out += body
				i += posix[0].length - 1
				continue
			}
			if (ch === ']') inClass = false
			out += ch
			continue
		}
		if (ch === '[') {
			inClass = true
			out += ch
			// A `]` right after `[` or `[^` is a literal in RE2.
			if (rest[i + 1] === '^') { out += '^'; i++ }
			if (rest[i + 1] === ']') { out += '\\]'; i++ }
			continue
		}
		if (ch === '(') {
			const bare = /^\(\?([imsU-]+)\)/.exec(rest.slice(i))
			if (bare !== null) {
				if ((bare[1] ?? '').includes('U')) throw new Error('ungreedy flag (?U) has no JavaScript equivalent')
				out += `(?${bare[1]}:`
				opens.at(-1)?.push(bare[1] ?? '')
				i += bare[0].length - 1
				continue
			}
			if (rest.startsWith('(?P<', i)) { out += '(?<'; i += 3; opens.push([]); continue }
			opens.push([])
			out += ch
			continue
		}
		if (ch === ')') {
			out += close() + ')'
			opens.pop()
			if (opens.length === 0) throw new Error('unbalanced parentheses')
			continue
		}
		if (ch === '|' && (opens.at(-1)?.length ?? 0) > 0) {
			// RE2, like Perl, keeps a bare flag in force across `|` to the end of the group: close and reopen it.
			out += close() + '|' + (opens.at(-1) ?? []).map((mods) => `(?${mods}:`).join('')
			continue
		}
		out += ch
	}
	out += close()
	opens.pop()
	if (opens.length !== 0) throw new Error('unbalanced parentheses')
	return { source: out, flags }
}

const OPTIONAL_PREFIX = /^(\(\?[imsU]+\))?(\(\?[a-zA-Z-]+:)?\[\\w\.-\]\{0,\d+\}\?/

/**
 * Drop the lazy `[\w.-]{0,N}?` prefixes gitleaks puts before a keyword. A prefix with a minimum of zero can always
 * match nothing, so the secrets found do not change; only the reported match gets shorter. In a backtracking engine
 * each such prefix multiplies the work at every position (two of them made five rules about 50x slower).
 */
export function trimOptionalPrefix(go: string): string {
	let pattern = go
	for (let found = OPTIONAL_PREFIX.exec(pattern); found !== null; found = OPTIONAL_PREFIX.exec(pattern)) {
		pattern = (found[1] ?? '') + (found[2] ?? '') + pattern.slice(found[0].length)
	}
	return pattern
}

function compileAllowlist(list: GitleaksAllowlist): CompiledAllowlist {
	const regexes = (list.regexes ?? []).map((rx) => { const js = toJsRegex(rx); return new RegExp(js.source, js.flags) })
	return { regexes, stopwords: (list.stopwords ?? []).map((word) => word.toLowerCase()), target: list.regexTarget ?? 'secret', all: list.condition === 'AND' }
}

/** Compile the rules; a rule whose pattern does not convert or compile is dropped and named in `dropped`. */
export function compileRules(rules: readonly GitleaksRule[], global: GitleaksAllowlist): RuleSet {
	const compiled: CompiledRule[] = []
	const dropped: string[] = []
	for (const rule of rules) {
		try {
			const js = toJsRegex(trimOptionalPrefix(rule.regex))
			compiled.push({
				id: rule.id, regex: new RegExp(js.source, `${js.flags}gd`), keywords: rule.keywords, entropy: rule.entropy ?? 0,
				secretGroup: rule.secretGroup ?? 0, allowlists: (rule.allowlists ?? []).map(compileAllowlist),
			})
		} catch (error) {
			dropped.push(`${rule.id}: ${error instanceof Error ? error.message : String(error)}`)
		}
	}
	return { rules: compiled, global: compileAllowlist(global), dropped }
}

/** Shannon entropy in bits per character, as gitleaks computes it. */
export function shannonEntropy(data: string): number {
	if (data === '') return 0
	const counts = new Map<string, number>()
	for (const ch of data) counts.set(ch, (counts.get(ch) ?? 0) + 1)
	const length = [...data].length
	let entropy = 0
	for (const count of counts.values()) {
		const freq = count / length
		entropy -= freq * Math.log2(freq)
	}
	return entropy
}

function lineAround(text: string, start: number, end: number): string {
	const from = text.lastIndexOf('\n', start - 1) + 1
	const to = text.indexOf('\n', end)
	return text.slice(from, to === -1 ? text.length : to)
}

function allowed(list: CompiledAllowlist, secret: string, match: string, line: string): boolean {
	const target = list.target === 'match' ? match : list.target === 'line' ? line : secret
	const checks: boolean[] = []
	if (list.regexes.length > 0) checks.push(list.regexes.some((rx) => rx.test(target)))
	if (list.stopwords.length > 0) checks.push(list.stopwords.some((word) => secret.toLowerCase().includes(word)))
	if (checks.length === 0) return false
	return list.all ? checks.every(Boolean) : checks.some(Boolean)
}

export interface Redaction { readonly text: string; readonly hits: readonly string[] }

/** Replace every secret gitleaks' rules find in `text` with a marker naming the rule. */
export function redactText(text: string, set: RuleSet): Redaction {
	const lower = text.toLowerCase()
	const spans: Array<{ start: number; end: number; id: string }> = []
	for (const rule of set.rules) {
		if (rule.keywords.length > 0 && !rule.keywords.some((word) => lower.includes(word))) continue
		rule.regex.lastIndex = 0
		for (let found = rule.regex.exec(text); found !== null; found = rule.regex.exec(text)) {
			if (found[0] === '') { rule.regex.lastIndex++; continue }
			const indices = found.indices
			let span = indices?.[0]
			if (indices !== undefined && indices.length >= 2) {
				if (rule.secretGroup > 0) span = indices[rule.secretGroup]
				else span = indices.slice(1).find((pair) => pair !== undefined && pair[1] > pair[0]) ?? span
			}
			if (span === undefined) continue
			const [start, end] = span
			const secret = text.slice(start, end)
			if (rule.entropy > 0 && shannonEntropy(secret) <= rule.entropy) continue
			const line = lineAround(text, start, end)
			if (allowed(set.global, secret, found[0], line)) continue
			if (rule.allowlists.some((list) => allowed(list, secret, found[0], line))) continue
			spans.push({ start, end, id: rule.id })
		}
	}
	if (spans.length === 0) return { text, hits: [] }
	spans.sort((a, b) => a.start - b.start || b.end - a.end)
	let out = ''
	let at = 0
	const hits: string[] = []
	for (const span of spans) {
		if (span.end <= at) continue
		out += text.slice(at, Math.max(at, span.start)) + marker(span.id)
		at = span.end
		hits.push(span.id)
	}
	return { text: out + text.slice(at), hits }
}
