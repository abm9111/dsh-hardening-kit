import { posix } from 'node:path'
import { fold, readCommands, type GuardRules, type SimpleCommand } from './paths.ts'

const GUI_INJECTION_BINS = new Set(['cliclick', 'xdotool', 'ydotool', 'wtype', 'dotool', 'xte'])
const SCRIPT_INTERPRETER_RE = /^(?:python(?:\d+(?:\.\d+)*)?|swift|ruby|perl|node|bun|deno)$/

const OSASCRIPT_UI_RE =
	/\b(?:system\s+events|keystroke|key\s+code|keycode|click|axpress|axuielement|perform\s+action|ui\s+element|press\s+button|display\s+(?:dialog|alert)|choose\s+from\s+list|with\s+administrator\s+privileges|cgevent|coregraphics|run\s+script|load\s+script)\b|objc\.import\b/i

const SYNTHETIC_INPUT_API_RE =
	/\b(?:cgeventcreatekeyboardevent|cgeventcreatemouseevent|cgeventpost(?:topid)?|cgeventkeyboardsetunicodestring|axuielementperformaction|axpress|pyautogui|pynput|robotjs|nut-js)\b|@nut-tree/i

/** Collapse simple adjacent string-literal concatenations (`"Sys" & "tem"`, `'Sys' + 'tem'`, or Python `"pyn" "put"`). */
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

function inlineInputs(cmd: SimpleCommand): readonly string[] {
	const hereStrings = cmd.redirects.filter((redir) => redir.op === '<<<').map((redir) => redir.target)
	return [...hereStrings, ...cmd.stdin]
}

function checkOsascript(cmd: SimpleCommand): string | undefined {
	const inlineScripts: string[] = []
	let hasInline = false
	let hasScriptFile = false
	let readsStdin = false
	let afterDoubleDash = false

	for (let i = 1; i < cmd.argv.length; i += 1) {
		const arg = cmd.argv[i] ?? ''
		if (!afterDoubleDash && arg === '--') {
			afterDoubleDash = true
			continue
		}
		if (!afterDoubleDash && (arg === '-e' || arg.startsWith('-e'))) {
			hasInline = true
			if (arg === '-e') {
				const body = cmd.argv[i + 1]
				if (body !== undefined) {
					inlineScripts.push(body)
					i += 1
				}
			} else {
				inlineScripts.push(arg.slice(2))
			}
			continue
		}
		if (!afterDoubleDash && (arg === '-l' || arg === '-s')) {
			i += 1
			continue
		}
		if (!afterDoubleDash && (arg.startsWith('-l') || arg.startsWith('-s') || arg === '-i')) {
			continue
		}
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

	if (!hasInline) {
		const readsInputRedirect = cmd.redirects.some((redir) => redir.op === '<')
		if (cmd.piped || cmd.procSubst || hasScriptFile || readsStdin || readsInputRedirect || inputs.length === 0) {
			return 'an osascript command reading a script from a file, pipe, or stdin (cannot verify it does not automate GUI dialogs)'
		}
	}
	return undefined
}

const PYTHON_VALUE_FLAGS = new Set(['-W', '-X', '-Q', '--check-hash-based-pycs'])
const NODE_VALUE_FLAGS = new Set(['-r', '--require', '--import', '-C', '--conditions', '--loader', '--env-file'])

function extractInterpreterInlineBodies(bin: string, argv: readonly string[]): readonly string[] {
	const bodies: string[] = []
	const isPython = bin.startsWith('python')
	const isPerl = bin === 'perl'
	const inlineFlag = isPython ? '-c' : '-e'
	const valueFlags = isPython ? PYTHON_VALUE_FLAGS : NODE_VALUE_FLAGS

	for (let i = 1; i < argv.length; i += 1) {
		const arg = argv[i] ?? ''
		if (arg === '--' || arg === '-') break
		if (isPython && (arg === '-m' || arg.startsWith('-m'))) break
		if (!arg.startsWith('-')) break

		if (arg === inlineFlag || (isPerl && arg === '-E') || (!isPython && (arg === '-p' || arg === '--eval' || arg === '--print'))) {
			const body = argv[i + 1]
			if (body !== undefined) {
				bodies.push(body)
				i += 1
			}
			continue
		}
		if (arg.startsWith(`${inlineFlag}`) && arg.length > 2) {
			bodies.push(arg.slice(2))
			continue
		}
		if (!isPython && (arg.startsWith('--eval=') || arg.startsWith('--print='))) {
			const eq = arg.indexOf('=')
			bodies.push(arg.slice(eq + 1))
			continue
		}
		if (valueFlags.has(arg)) {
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

function visitCommands(commands: readonly SimpleCommand[]): string | undefined {
	for (const cmd of commands) {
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
		const inside = visitCommands(cmd.inside)
		if (inside !== undefined) return inside
		const held = visitCommands(cmd.holds)
		if (held !== undefined) return held
	}
	return undefined
}

/**
 * Refuse commands that drive OS GUI/Accessibility input (`osascript`, `cliclick`, `xdotool`,
 * `ydotool`, `wtype`, `dotool`, `xte`, or inline `CGEvent`/`AXUIElement`/`pyautogui`/`pynput` calls).
 * A text tripwire matching `paths.ts` command parsing.
 */
export function refuseGuiAutomation(command: string, rules: GuardRules, cwds: readonly string[]): string | undefined {
	const commands = readCommands(command, rules, cwds)
	if (commands === undefined) return 'a command too complex or large to check for OS GUI automation'
	return visitCommands(commands)
}
