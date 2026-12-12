import { posix } from 'node:path'
import { fold, readCommands, type GuardRules, type SimpleCommand } from './paths.ts'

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
const PROC_ENVIRON_RE = /^\/proc\/[^/\s]+(?:\/task\/[^/\s]+)?\/environ$/

function isProcEnvironPath(word: string): boolean {
	const normalized = posix.normalize(fold(word).replace(/\/+/g, '/'))
	return PROC_ENVIRON_RE.test(normalized)
}

function procCandidates(word: string): string[] {
	const out = [word]
	const eq = word.indexOf('=')
	if (eq >= 0) out.push(word.slice(eq + 1))
	if (/^-[A-Za-z]\//.test(word)) out.push(word.slice(2))
	return out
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

function visitCommands(commands: readonly SimpleCommand[]): string | undefined {
	for (const cmd of commands) {
		const first = cmd.argv[0]
		if (first !== undefined && fold(posix.basename(first)) === 'ps') {
			const why = checkPsCommand(cmd.argv)
			if (why !== undefined) return why
		}
		for (const word of cmd.argv) {
			if (procCandidates(word).some(isProcEnvironPath)) return 'a read of /proc process environment data'
		}
		for (const redir of cmd.redirects) {
			if (procCandidates(redir.target).some(isProcEnvironPath)) return 'a read of /proc process environment data'
		}
		const inside = visitCommands(cmd.inside)
		if (inside !== undefined) return inside
		const held = visitCommands(cmd.holds)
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
	return visitCommands(commands)
}
