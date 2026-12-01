/**
 * `protectWrite`: path patterns DSH's file tools may never write, whatever the session's sandbox allows inside its
 * workspace. A pattern is absolute (or starts with `~/`); `**` matches any number of path segments (none included),
 * `*` any characters inside one segment, `?` one character inside one segment. Matching ignores letter case, because
 * the default macOS volume folds case and the guard compares lower-cased canonical paths. The part of a pattern before
 * its first wildcard is resolved through links, so a pattern names where files really are.
 */
import { realpathSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'

const WILDCARD = /[*?]/

function fail(pattern: string, why: string): never {
	throw new Error(`protectWrite: ${JSON.stringify(pattern)} ${why}`)
}

/** The real location of the longest existing prefix, with the missing rest appended unchanged. */
function realPrefix(prefix: string): string {
	let head = prefix
	let rest = ''
	for (;;) {
		try { return join(realpathSync(head), rest) } catch {
			const parent = dirname(head)
			if (parent === head) return prefix
			rest = rest === '' ? basename(head) : join(basename(head), rest)
			head = parent
		}
	}
}

function escapeRegex(text: string): string {
	return text.replace(/[\\^$.|+()[\]{}]/g, '\\$&')
}

/** Turn validated patterns into anchored, case-insensitive regular expressions; every wildcard also spans line terminators. */
export function compileProtectWrite(patterns: readonly string[], home: string): RegExp[] {
	return patterns.map((raw) => {
		if (typeof raw !== 'string' || raw === '') fail(String(raw), 'must be a non-empty string')
		// The normal-form check reads what the owner wrote: join() below would quietly tidy `~/./a` or `~/../c`.
		const written = raw.startsWith('~/') ? raw.slice(1) : raw
		if (!written.startsWith('/')) fail(raw, 'must be absolute or start with ~/')
		if (/\/\/|\/\.\/|\/\.\.\/|\/\.{1,2}$/.test(written) || (written.length > 1 && written.endsWith('/'))) fail(raw, 'must be a normal path (no //, /./, /../ or trailing /)')
		const pattern = raw.startsWith('~/') ? join(home, raw.slice(2)) : raw
		const segments = pattern.split('/')
		const firstWild = segments.findIndex((segment) => WILDCARD.test(segment))
		const literal = firstWild === -1 ? pattern : segments.slice(0, firstWild).join('/')
		if (literal === '') fail(raw, 'must start with at least one folder before its first wildcard')
		const prefix = realPrefix(literal)
		const tail = firstWild === -1 ? [] : segments.slice(firstWild)
		let source = escapeRegex(prefix)
		for (let i = 0; i < tail.length; i++) {
			const segment = tail[i] ?? ''
			const last = i === tail.length - 1
			if (segment === '**') { source += last ? '(?:/.*)?' : '(?:/[^/]+)*'; continue }
			source += '/' + segment.split('').map((ch) => (ch === '*' ? '[^/]*' : ch === '?' ? '[^/]' : escapeRegex(ch))).join('')
		}
		// `s`: the trailing `.*` must also cross \n, \r, U+2028 and U+2029, which a file name may hold.
		return new RegExp(`^${source}$`, 'is')
	})
}

/** Whether a canonical path matches any compiled pattern. */
export function matchesAny(path: string, compiled: readonly RegExp[]): boolean {
	return compiled.some((re) => re.test(path))
}
