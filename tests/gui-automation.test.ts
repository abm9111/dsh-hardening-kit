import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { refuseGuiAutomation } from '../src/gui-automation.ts'
import { checkCall, parseConfig } from '../src/index.ts'
import { buildRules } from '../src/paths.ts'

const home = realpathSync(mkdtempSync(join(tmpdir(), 'hardening-guiauto-')))
after(() => rmSync(home, { recursive: true, force: true }))
const work = join(home, 'work', 'proj')
mkdirSync(work, { recursive: true })
const rules = buildRules({ home })

const REFUSED_COMMANDS = [
	"(sleep 10; printf 'Allow\\n' | osascript -e 'on run argv' -e 'tell app \"System Events\" to keystroke return' -e 'end run' >/dev/null 2>&1 &)",
	'osascript -e \'tell application "System Events" to keystroke return\'',
	'osascript -e \'tell application "System Events" to key code 36\'',
	'osascript -e \'tell application "System Events" to click button "Allow" of window 1\'',
	'osascript -e \'tell app "System Events" to perform action "AXPress" of UI element 1\'',
	'osascript -e \'display dialog "Enter password"\'',
	'osascript -e \'display alert "Confirm"\'',
	'osascript -e \'choose from list {"a","b"}\'',
	'osascript -e \'do shell script "id" with administrator privileges\'',
	'osascript -e \'run script POSIX file "/tmp/a.scpt"\'',
	'osascript -e \'load script POSIX file "/tmp/a.scpt"\'',
	'osascript -l JavaScript -e \'Application("System Events").keystroke("\\r")\'',
	'osascript -l JavaScript -e \'ObjC.import("CoreGraphics"); $.CGEventPost(0, e)\'',
	'osascript -e \'tell app ("Sys" & "tem Events") to keystroke return\'',
	'osascript -l JavaScript -e \'Application("Sys" + "tem Events").keyCode(36)\'',
	'osascript /tmp/click.scpt',
	'osascript -',
	'osascript',
	'echo \'tell app "System Events" to keystroke return\' | osascript',
	'osascript < /tmp/click.scpt',
	"osascript <(echo 'return 1')",
	"osascript <<'EOF'\ntell application \"System Events\" to keystroke return\nEOF",
	'osascript <<< \'tell app "System Events" to keystroke return\'',
	'cliclick c:100,200',
	'/opt/homebrew/bin/cliclick kp:return',
	'xdotool key Return',
	'ydotool key 28:1',
	'wtype hello',
	'dotool',
	"xte 'key Return'",
	'sudo cliclick c:10,20',
	'bash -c \'osascript -e "tell app \\"System Events\\" to keystroke return"\'',
	'CMD=osascript; $CMD -e \'tell app "System Events" to keystroke return\'',
	'echo $(osascript -e \'tell app "System Events" to click button 1\')',
	"python3 -c 'import Quartz; Quartz.CGEventPost(0, ev)'",
	"python3 -c 'import Quartz; Quartz.CGEventCreateKeyboardEvent(None, 36, True)'",
	'python3 -c \'import pyautogui; pyautogui.press("enter")\'',
	"python3 - <<'EOF'\nfrom pynput.keyboard import Controller\nEOF",
	"swift -e 'CGEventCreateKeyboardEvent(nil, 36, true)'",
	"swift -e 'AXUIElementPerformAction(elem, kAXPressAction)'",
	'node -e \'require("robotjs").keyTap("enter")\'',
	'node -e \'import("@nut-tree/nut-js")\'',
	"$'cliclick' c:1,2",
	"$'xdotool' click 1",
	"bash -c $'cliclick c:1,2'",
	'$"cliclick" c:1,2',
	"$'\\x63liclick' c:1,2",
	"x='cliclick c:1,2'; $x",
	"x=$'cliclick c:1,2'; $x",
	"source /dev/stdin <<<'cliclick c:1,2'",
	"bash /dev/stdin <<<'cliclick c:1,2'",
	"source /dev/./stdin <<<'cliclick c:1,2'",
	"bash /dev/./stdin <<<'cliclick c:1,2'",
	'python3 -c \'__import__("pyn" "put")\'',
	'python3 -c \'__import__(f"pyn" f"put")\'',
	'python3 -c \'__import__("pyn" f"put")\'',
	"osascript /tmp/click.scpt -e 'return 1'",
	'echo \'tell app "System Events" to keystroke return\' | osascript - -e \'return 1\'',
	'printf \'tell app "System Events" to keystroke return\\n\' | osascript -i -e \'return 1\'',
	"osascript -i -e 'return 1' < /tmp/click.scpt",
	'osascript -ie \'tell app "System Events" to keystroke return\'',
	'osascript -l JavaScript -e \'Application("com.apple.systemevents").processes.byName("SecurityAgent").windows[0].buttons[0].actions[0].perform()\'',
	'osascript -l JavaScript -e \'var a = Application.currentApplication(); a.includeStandardAdditions = true; a.displayDialog("Password")\'',
	'osascript -l JavaScript -e \'var a = Application.currentApplication(); a.includeStandardAdditions = true; a.doShellScript("id", { administratorPrivileges: true })\'',
	'osascript -l JavaScript -e \'ObjC["import"]("AppKit")\'',
	"python3 -uc 'import pyautogui; pyautogui.press(\"enter\")'",
	"node -pe 'require(\"robotjs\").keyTap(\"enter\")'",
	"deno eval 'import(\"@nut-tree/nut-js\")'",
	"perl -p -e 'CGEventPost(0, e)'",
	"perl -ne 'CGEventPost(0, e)'",
	"ruby -I /tmp -e 'CGEventPost(0, e)'",
	"ruby -we 'CGEventPost(0, e)'",
	"bash -o errexit <<< 'cliclick c:1,2'",
	"bash -ls arg1 <<< 'cliclick c:1,2'",
	"swift -framework Cocoa -e 'CGEventCreateKeyboardEvent(nil, 36, true)'",
	"swift -I /tmp -e 'CGEventCreateKeyboardEvent(nil, 36, true)'",
	"deno -q eval 'import(\"@nut-tree/nut-js\")'",
]

const ALLOWED_COMMANDS = [
	'osascript -e \'display notification "Build complete" with title "CI"\'',
	"osascript -e 'return 1 + 1'",
	"osascript -e 'on run argv' -e 'return item 1 of argv' -- hello",
	'echo \'tell app "System Events" to keystroke return\'',
	'grep -n "CGEventPost" src/app.py',
	'rg -n "cliclick|xdotool" README.md',
	'python3 -c \'print("hello world")\'',
	'python3 -m pytest -q',
	"node -e 'console.log(1 + 1)'",
	'git status',
	'perl -p pyautogui_notes.txt',
]

test('refuseGuiAutomation catches OS GUI/Accessibility automation and allows ordinary commands', () => {
	for (const cmd of REFUSED_COMMANDS) {
		assert.notEqual(refuseGuiAutomation(cmd, rules, [work]), undefined, `expected refusal: ${cmd}`)
	}
	for (const cmd of ALLOWED_COMMANDS) {
		assert.equal(refuseGuiAutomation(cmd, rules, [work]), undefined, `unexpected refusal: ${cmd}`)
	}
})

test('checkCall refuses GUI automation across bash, terminal_open, terminal_send, and pwsh', () => {
	for (const cmd of REFUSED_COMMANDS) {
		const whyBash = checkCall('bash', { command: cmd }, [work], rules)
		assert.notEqual(whyBash, undefined, `checkCall(bash) missed: ${cmd}`)
	}
	assert.notEqual(checkCall('terminal_open', { command: 'cliclick c:100,200' }, [work], rules), undefined)
	assert.notEqual(checkCall('terminal_send', { text: 'osascript -e \'tell app "System Events" to keystroke return\'' }, [work], rules), undefined)
	assert.notEqual(checkCall('pwsh', { command: 'cliclick kp:return' }, [work], rules), undefined)
	assert.notEqual(refuseGuiAutomation(`${'$(echo '.repeat(25)}osascript${')'.repeat(25)}`, rules, [work]), undefined)
	for (const cmd of ALLOWED_COMMANDS) {
		assert.equal(checkCall('bash', { command: cmd }, [work], rules), undefined, `checkCall(bash) false positive: ${cmd}`)
	}
})

test('blockGuiAutomation config option defaults true, validates boolean, and toggles checkCall', () => {
	assert.equal(parseConfig({}).blockGuiAutomation, true)
	assert.equal(parseConfig({ blockGuiAutomation: false }).blockGuiAutomation, false)
	assert.throws(() => parseConfig({ blockGuiAutomation: 'yes' }), /blockGuiAutomation/)
	assert.throws(() => parseConfig({ blockGuiAutomation: null }), /blockGuiAutomation/)
	assert.equal(checkCall('bash', { command: 'cliclick c:1,2' }, [work], rules, [], { blockGuiAutomation: false }), undefined)
	assert.notEqual(checkCall('bash', { command: 'cliclick c:1,2' }, [work], rules, [], { blockGuiAutomation: true }), undefined)
})

test('refuseGuiAutomation finishes in linear time on deeply nested groups', () => {
	const t0 = performance.now()
	assert.equal(refuseGuiAutomation(`${'('.repeat(30)}echo ok${')'.repeat(30)}`, rules, [work]), undefined)
	assert.ok(performance.now() - t0 < 200, 'nested groups took too long')
	assert.notEqual(refuseGuiAutomation(`echo ${'a'.repeat(70_000)}`, rules, [work]), undefined)
})
