/**
 * `protectWrite`: path patterns DSH's file tools may never write, whatever the session's sandbox allows inside its
 * workspace. A pattern is absolute (or starts with `~/`); `**` matches any number of path segments (none included),
 * `*` any characters inside one segment, `?` one character of the folded name (with any accent that follows it) inside
 * one segment: a letter the fold turns into several (`\u00df` into `ss`, a Hangul syllable into its jamo) counts as several.
 * Matching folds letter case, accent spellings (NFC and NFD) and compatibility letters (`fold` in paths.ts) on both
 * sides, the way the default macOS volume treats names, and the guard compares folded canonical paths. The part of a pattern before its
 * first wildcard is resolved through links, so a pattern names where files really are; a leading `/System/Volumes/Data`
 * (macOS's second spelling of the same files) is dropped from it.
 */
import { realpathSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { fold, stripFirmlink } from './paths.ts'

const WILDCARD = /[*?]/

function fail(pattern: string, why: string): never {
	throw new Error(`protectWrite: ${JSON.stringify(pattern)} ${why}`)
}

/** The real location of the longest existing prefix, with the missing rest appended unchanged. */
function realPrefix(prefix: string): string {
	let head = prefix
	let rest = ''
	for (;;) {
		try { return stripFirmlink(join(realpathSync(head), rest)) } catch {
			const parent = dirname(head)
			if (parent === head) return stripFirmlink(prefix)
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
		// Folded like every path the guard compares: the literal part after links are resolved, and each wildcard segment.
		const prefix = fold(realPrefix(literal))
		// `/System/Volumes/Data` is the root folder under its second name: a pattern that starts there with a wildcard names every file or none.
		if (prefix === '/') fail(raw, 'must start with a folder below the root folder (the Data volume prefix is the root folder: it names every file or none)')
		const tail = (firstWild === -1 ? [] : segments.slice(firstWild)).map((segment) => fold(segment))
		let source = escapeRegex(prefix)
		for (let i = 0; i < tail.length; i++) {
			const segment = tail[i] ?? ''
			const last = i === tail.length - 1
			if (segment === '**') { source += last ? '(?:/.*)?' : '(?:/[^/]+)*'; continue }
			// A folded name is decomposed, so one visible character may be a letter plus accents: `?` takes them with the letter.
			source += '/' + [...segment].map((ch) => (ch === '*' ? '[^/]*' : ch === '?' ? '[^/]\\p{M}*' : escapeRegex(ch))).join('')
		}
		// `s`: the trailing `.*` must also cross \n, \r, U+2028 and U+2029, which a file name may hold. `u`: `?` and `\p{M}` read whole characters.
		return new RegExp(`^${source}$`, 'isu')
	})
}

/** Whether a canonical path matches any compiled pattern. The path is folded here too, so a caller cannot forget to. */
export function matchesAny(path: string, compiled: readonly RegExp[]): boolean {
	const folded = fold(stripFirmlink(path))
	return compiled.some((re) => re.test(folded))
}
