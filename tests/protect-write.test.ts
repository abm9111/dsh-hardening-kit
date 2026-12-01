import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { compileProtectWrite, matchesAny } from '../src/protect-write.ts'

const home = realpathSync(mkdtempSync(join(tmpdir(), 'protect-write-')))
after(() => rmSync(home, { recursive: true, force: true }))
const ws = join(home, 'work')
mkdirSync(join(ws, 'memory'), { recursive: true })

test('protectWrite: ** matches any depth, including none', () => {
	const re = compileProtectWrite([`${ws}/**/AGENTS.md`], home)
	for (const p of [`${ws}/AGENTS.md`, `${ws}/a/AGENTS.md`, `${ws}/a/b/c/AGENTS.md`]) assert.equal(matchesAny(p, re), true, p)
	for (const p of [`${ws}/AGENTS.md.txt`, `${ws}/a/XAGENTS.md`, `${home}/AGENTS.md`]) assert.equal(matchesAny(p, re), false, p)
})

test('protectWrite: a folder pattern covers everything under it, and only that folder name', () => {
	const re = compileProtectWrite([`${ws}/**/.claude/**`], home)
	for (const p of [`${ws}/.claude/settings.json`, `${ws}/x/.claude/hooks/h.sh`]) assert.equal(matchesAny(p, re), true, p)
	for (const p of [`${ws}/my.claude/x`, `${ws}/claude/x`]) assert.equal(matchesAny(p, re), false, p)
})

test('protectWrite: * and ? stay inside one path segment', () => {
	const re = compileProtectWrite([`${ws}/memory/*.md`, `${ws}/n?.txt`], home)
	assert.equal(matchesAny(`${ws}/memory/note.md`, re), true)
	assert.equal(matchesAny(`${ws}/memory/sub/note.md`, re), false)
	assert.equal(matchesAny(`${ws}/n1.txt`, re), true)
	assert.equal(matchesAny(`${ws}/n12.txt`, re), false)
})

test('protectWrite: matching ignores letter case (APFS folds case)', () => {
	const re = compileProtectWrite([`${ws}/**/AGENTS.md`], home)
	assert.equal(matchesAny(`${ws}/sub/agents.md`.toLowerCase(), re), true)
})

test('protectWrite: ~/ expands to the home folder', () => {
	const re = compileProtectWrite(['~/work/memory/**'], home)
	assert.equal(matchesAny(`${ws}/memory/a.md`, re), true)
})

test('protectWrite: the literal prefix is resolved through links (patterns name where files really are)', () => {
	const link = join(home, 'link-to-work')
	symlinkSync(ws, link)
	const re = compileProtectWrite([`${link}/memory/**`], home)
	assert.equal(matchesAny(`${ws}/memory/a.md`, re), true)
})

test('protectWrite: relative and non-normal patterns are refused', () => {
	for (const bad of ['work/**', '', `${ws}//x`, `${ws}/./x`, `${ws}/../x`, `${ws}/x/`, '**/AGENTS.md']) {
		assert.throws(() => compileProtectWrite([bad], home), /protectWrite: /, bad)
	}
})

// `/System/Volumes/Data` is the root folder under its second name, so a pattern whose folder part is only that prefix
// names every file (`/System/Volumes/Data/**`) or none (`/System/Volumes/Data/*`), and it must not mount as one that protects nothing.
test('protectWrite: a pattern whose folder part is only the root folder or its Data volume spelling is refused', () => {
	for (const bad of ['/System/Volumes/Data/**', '/System/Volumes/Data/**/AGENTS.md', '/System/Volumes/Data/*', '/System/Volumes/Data', '/system/volumes/data/**', '/SYSTEM/Volumes/DATA/**', '/System/Volumes/Data/System/Volumes/Data/**', '/']) {
		assert.throws(() => compileProtectWrite([bad], home), /protectWrite: .*root folder/, bad)
		assert.throws(() => compileProtectWrite([`${ws}/**`, bad], home), /protectWrite: .*root folder/, `with a good pattern: ${bad}`)
	}
	// Controls: a real folder after the prefix, a folder that merely starts with the same words, and the plain spelling.
	const re = compileProtectWrite([`/System/Volumes/Data${ws}/**`, '/System/Volumes/Data-old/**', '/System/Volumes/Datax/x/**', '/System/Volumes/**/x', `${ws}/**`], home)
	assert.equal(matchesAny(`${ws}/a`, re), true)
	assert.equal(matchesAny('/System/Volumes/Data-old/a', re), true)
	assert.equal(matchesAny('/System/Volumes/Datax/x/a', re), true)
	assert.equal(matchesAny('/Users/x/other', re), false)
})

test('protectWrite: a pattern under a top-level folder that does not exist keeps its whole name', () => {
	const re = compileProtectWrite(['/protect-write-no-such-root/**/AGENTS.md', '/protect-write-no-such-root/deep/er/**'], home)
	for (const p of ['/protect-write-no-such-root/AGENTS.md', '/protect-write-no-such-root/a/AGENTS.md', '/protect-write-no-such-root/deep/er/x']) assert.equal(matchesAny(p, re), true, p)
	for (const p of ['/oot/AGENTS.md', '/protect-write-no-such-root/xAGENTS.md', '/protect-write-no-such-root-2/AGENTS.md', '/protect-write-no-such-root/deep/x']) assert.equal(matchesAny(p, re), false, p)
})

test('protectWrite: both ends are anchored and ** never matches part of a segment name', () => {
	const re = compileProtectWrite([`${ws}/**/AGENTS.md`], home)
	for (const p of [`${ws}/xAGENTS.md`, `${ws}-other/AGENTS.md`, `${ws}x/a/AGENTS.md`, `/x${ws}/AGENTS.md`, `${ws}/a/AGENTS.md\n`]) assert.equal(matchesAny(p, re), false, JSON.stringify(p))
})

test('protectWrite: a name holding a line terminator still matches under **, *, and ?', () => {
	// \n, \r, U+2028 and U+2029 are the characters a bare `.` refuses to match.
	const odd = ['a\nb', 'a\rb', 'a b', 'a b']
	const folders = compileProtectWrite([`${ws}/**/.claude/**`, `${ws}/memory/**`], home)
	const named = compileProtectWrite([`${ws}/**/AGENTS.md`, `${ws}/memory/*.md`, `${ws}/n?.txt`], home)
	for (const name of odd) {
		const label = JSON.stringify(name)
		for (const p of [`${ws}/.claude/${name}`, `${ws}/.claude/${name}/y`, `${ws}/memory/${name}`, `${ws}/memory/${name}/y`, `${ws}/x/.claude/${name}/y`, `${ws}/${name}/.claude/z`]) {
			assert.equal(matchesAny(p, folders), true, `trailing **: ${JSON.stringify(p)}`)
		}
		for (const p of [`${ws}/${name}/AGENTS.md`, `${ws}/x/${name}/y/AGENTS.md`, `${ws}/memory/${name}.md`, `${ws}/n${name.slice(0, 1)}.txt`]) {
			assert.equal(matchesAny(p, named), true, `middle **, * and ?: ${JSON.stringify(p)} (${label})`)
		}
		// Control: a different folder still does not match, odd name or not.
		assert.equal(matchesAny(`${ws}/other/${name}`, folders), false, `control: ${label}`)
		assert.equal(matchesAny(`${ws}/my.claude/${name}`, folders), false, `control: ${label}`)
	}
})

test('protectWrite: ~/ patterns are held to the same normal form as absolute ones', () => {
	for (const bad of ['~/./a/**', '~//b/**', '~/../c/**', '~/..', '~/x/']) {
		assert.throws(() => compileProtectWrite([bad], home), /protectWrite: /, bad)
	}
	assert.doesNotThrow(() => compileProtectWrite(['~/work/memory/**', '~/.claude/**'], home))
})

const LONG_S = 'ſ'
const SHARP_S = '\u{df}'
const E_NFC = 'é'
const E_NFD = 'é'

test('protectWrite: letters the volume treats as the same name match, whichever side spells them', () => {
	const re = compileProtectWrite([`${ws}/**/AGENTS.md`, `${ws}/skills/**`, `${ws}/caf${E_NFC}/**`, `${ws}/n?.txt`], home)
	for (const p of [`${ws}/AGENT${LONG_S}.md`, `${ws}/a/agent${LONG_S}.MD`, `${ws}/${LONG_S}kills/x`, `${ws}/caf${E_NFD}/x`, `${ws}/caf${E_NFC}/x`, `${ws}/n${E_NFC}.txt`, `${ws}/n${E_NFD}.txt`, `${ws}/ne.txt`]) {
		assert.equal(matchesAny(p, re), true, JSON.stringify(p))
	}
	for (const p of [`${ws}/AGENTS.md.txt`, `${ws}/xskills/x`, `${ws}/cafe-2/x`, `${ws}/n${E_NFD}${E_NFD}.txt`]) assert.equal(matchesAny(p, re), false, JSON.stringify(p))
	// A pattern spelled with the folded letter matches the plain spelling too.
	const reverse = compileProtectWrite([`${ws}/${LONG_S}kills/**`, `${ws}/caf${E_NFD}/**`], home)
	for (const p of [`${ws}/skills/x`, `${ws}/SKILLS/x`, `${ws}/caf${E_NFC}/x`]) assert.equal(matchesAny(p, reverse), true, JSON.stringify(p))
})

test('protectWrite: a pattern spelled through the Data volume prefix names the same files as the plain pattern', () => {
	const re = compileProtectWrite([`/System/Volumes/Data${ws}/**/AGENTS.md`], home)
	for (const p of [`${ws}/AGENTS.md`, `${ws}/a/AGENTS.md`, `/System/Volumes/Data${ws}/a/AGENTS.md`]) assert.equal(matchesAny(p, re), true, p)
	assert.equal(matchesAny(`${ws}/AGENTS.md.txt`, re), false)
	const plain = compileProtectWrite([`${ws}/**/AGENTS.md`], home)
	assert.equal(matchesAny(`/System/Volumes/Data${ws}/a/AGENTS.md`, plain), true, 'a candidate spelled through the prefix')
})

// `?` is read on the folded name, where the volume's own spelling of a letter may be several letters: the sharp s is
// `ss`, and a Hangul syllable is two or three jamo. The README says so and names `*` and `??` as the way to cover them.
test('protectWrite: ? stands for one character of the folded name; a letter that folds to several counts as several', () => {
	const matches = (pattern: string, name: string): boolean => matchesAny(`${ws}/${name}`, compileProtectWrite([`${ws}/${pattern}`], home))
	// A letter and its accents are one character, in either spelling.
	assert.equal(matches('n?.txt', `n${E_NFC}.txt`), true)
	assert.equal(matches('n?.txt', `n${E_NFD}.txt`), true)
	// The sharp s is `ss` to the volume: one `?` does not reach it, `??` and `*` do, whichever spelling the file has.
	for (const name of [`Stra${SHARP_S}e.md`, 'strasse.md', `STRA${'\u{1e9e}'}E.md`]) {
		assert.equal(matches('Stra?e.md', name), false, `Stra?e.md vs ${JSON.stringify(name)}`)
		assert.equal(matches('Stra??e.md', name), true, `Stra??e.md vs ${JSON.stringify(name)}`)
		assert.equal(matches('Stra*e.md', name), true, `Stra*e.md vs ${JSON.stringify(name)}`)
	}
	assert.equal(matches('Stra??e.md', 'Strae.md'), false)
	// A Hangul syllable is two jamo (or three, with a final consonant).
	assert.equal(matches('n?.txt', 'n\u{ac00}.txt'), false)
	assert.equal(matches('n??.txt', 'n\u{ac00}.txt'), true)
	assert.equal(matches('n???.txt', 'n\u{ac01}.txt'), true)
	assert.equal(matches('n*.txt', 'n\u{ac01}.txt'), true)
	// `?` still stays inside one name.
	assert.equal(matches('n?.txt', 'n12.txt'), false)
	assert.equal(matches('Stra??e.md', 'sub/strasse.md'), false)
})
