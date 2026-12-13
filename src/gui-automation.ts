import { posix } from 'node:path'
import { collapseStringConcat, fold, readCommands, type GuardRules, type SimpleCommand } from './paths.ts'

const GUI_INJECTION_BINS = new Set(['cliclick', 'xdotool', 'ydotool', 'wtype', 'dotool', 'xte'])
const SCRIPT_INTERPRETER_RE = /^(?:python(?:\d+(?:\.\d+)*)?|swift|ruby|perl|node|bun|deno)$/

const OSASCRIPT_UI_RE =
	/\b(?:system\s+events|keystroke|key\s+code|keycode|click|axpress|axuielement|perform\s+action|performaction|ui\s+element|press\s+button|display\s+(?:dialog|alert)|displaydialog|displayalert|choose\s+from\s+list|choosefromlist|with\s+administrator\s+privileges|administratorprivileges|cgevent|coregraphics|run\s+script|load\s+script)\b|com\.apple\.systemevents\b|objc\.import\b|objc\s*\[\s*['"]import['"]\s*\]/i

const SYNTHETIC_INPUT_API_RE =
	/\b(?:cgeventcreatekeyboardevent|cgeventcreatemouseevent|cgeventpost(?:topid)?|cgeventkeyboardsetunicodestring|axuielementperformaction|axpress|pyautogui|pynput|robotjs|nut-js)\b|@nut-tree/i

function inlineInputs(cmd: SimpleCommand): readonly string[] {
	const hereStrings = cmd.redirects.filter((redir) => redir.op === '<<<').map((redir) => redir.target)
	return [...hereStrings, ...cmd.stdin]
}

function checkOsascript(cmd: SimpleCommand): string | undefined {
	const inlineScripts: string[] = []
	let hasInline = false
	let hasScriptFile = false
	let readsStdin = false
	let interactive = false
	let afterDoubleDash = false

	for (let i = 1; i < cmd.argv.length; i += 1) {
		const arg = cmd.argv[i] ?? ''
		if (!afterDoubleDash && arg === '--') {
			afterDoubleDash = true
			continue
		}
		if (!afterDoubleDash && arg.startsWith('-') && arg.length > 1) {
			for (let j = 1; j < arg.length; j += 1) {
				const ch = arg[j] ?? ''
				if (ch === 'i') {
					interactive = true
					continue
				}
				if (ch === 'e') {
					hasInline = true
					const tail = arg.slice(j + 1)
					if (tail !== '') {
						inlineScripts.push(tail)
					} else {
						const body = cmd.argv[i + 1]
						if (body !== undefined) {
							inlineScripts.push(body)
							i += 1
						}
					}
					break
				}
				if (ch === 'l' || ch === 's') {
					if (j + 1 === arg.length) i += 1
					break
				}
			}
			continue
		}
		afterDoubleDash = true
		if (!hasInline) {
			if (arg === '-') readsStdin = true
			else hasScriptFile = true
		}
	}

	const inputs = inlineInputs(cmd)
	for (const body of [...inlineScripts, ...inputs]) {
		if (OSASCRIPT_UI_RE.test(collapseStringConcat(body))) {
			return 'an osascript command that automates OS GUI or approval dialogs'
		}
	}

	const readsInputRedirect = cmd.redirects.some((redir) => redir.op === '<')
	if (hasScriptFile || readsStdin) {
		return 'an osascript command reading a script from a file, pipe, or stdin (cannot verify it does not automate GUI dialogs)'
	}
	if (interactive && (cmd.piped || cmd.procSubst || readsInputRedirect)) {
		return 'an osascript command reading a script from a file, pipe, or stdin (cannot verify it does not automate GUI dialogs)'
	}
	if (!hasInline) {
		if (cmd.piped || cmd.procSubst || readsInputRedirect || inputs.length === 0) {
			return 'an osascript command reading a script from a file, pipe, or stdin (cannot verify it does not automate GUI dialogs)'
		}
	}
	return undefined
}

const PYTHON_VALUE_FLAGS = new Set(['-W', '-X', '-Q', '--check-hash-based-pycs'])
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

function checkInterpreter(bin: string, cmd: SimpleCommand): string | undefined {
	const bodies = [...extractInterpreterInlineBodies(bin, cmd.argv), ...inlineInputs(cmd)]
	for (const body of bodies) {
		if (SYNTHETIC_INPUT_API_RE.test(collapseStringConcat(body))) {
			return 'a command that invokes OS synthetic keyboard/mouse or Accessibility APIs'
		}
	}
	return undefined
}

function visitCommands(commands: readonly SimpleCommand[], visited: Set<SimpleCommand>): string | undefined {
	for (const cmd of commands) {
		if (visited.has(cmd)) continue
		visited.add(cmd)
		const first = cmd.argv[0]
		if (first !== undefined) {
			const bin = fold(posix.basename(first))
			if (GUI_INJECTION_BINS.has(bin)) {
				return 'a GUI input-injection command that can spoof user approval dialogs'
			}
			if (bin === 'osascript') {
				const why = checkOsascript(cmd)
				if (why !== undefined) return why
			}
			if (SCRIPT_INTERPRETER_RE.test(bin)) {
				const why = checkInterpreter(bin, cmd)
				if (why !== undefined) return why
			}
		}
		if (cmd.inside.length > 0) {
			const inside = visitCommands(cmd.inside, visited)
			if (inside !== undefined) return inside
		}
		if (cmd.holds.length > 0) {
			const held = visitCommands(cmd.holds, visited)
			if (held !== undefined) return held
		}
	}
	return undefined
}

/**
 * Refuse commands that drive OS GUI/Accessibility input (`osascript`, `cliclick`, `xdotool`,
 * `ydotool`, `wtype`, `dotool`, `xte`, or inline `CGEvent`/`AXUIElement`/`pyautogui`/`pynput` calls).
 * A text tripwire matching `paths.ts` command parsing.
 */
export function refuseGuiAutomation(
	command: string,
	rules: GuardRules,
	cwds: readonly string[],
	preparsed?: readonly SimpleCommand[] | null | undefined,
): string | undefined {
	const commands = preparsed === undefined ? readCommands(command, rules, cwds) : (preparsed ?? undefined)
	if (commands === undefined) return 'a command too complex or large to check for OS GUI automation'
	return visitCommands(commands, new Set<SimpleCommand>())
}
