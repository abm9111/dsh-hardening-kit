import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { checkCall } from '../src/index.ts'
import { buildRules } from '../src/paths.ts'
import { refuseProcessEnvDump } from '../src/process-env.ts'

const home = realpathSync(mkdtempSync(join(tmpdir(), 'hardening-procenv-')))
after(() => rmSync(home, { recursive: true, force: true }))
const work = join(home, 'work', 'proj')
mkdirSync(work, { recursive: true })
const rules = buildRules({ home })

const REFUSED_COMMANDS = [
	'ps -E',
	'ps -Eww -p 1234',
	'ps -wwE',
	'ps -aE',
	'ps -p 1234 -E',
	'ps -ME',
	'ps -CE',
	'ps -LE',
	'ps -NE',
	'ps -M -E',
	'ps -C -E',
	'ps -L -E',
	'ps -N -E',
	'/bin/ps -Eww',
	'ps e',
	'ps eww',
	'ps auxe',
	'ps aux e',
	'ps ax e',
	'ps -p 1 e',
	'ps -o pid,comm e',
	'ps o pid,comm e',
	'ps p 1 e',
	'ps ep1',
	'ps e1234',
	'ps E',
	'ps wwE',
	'sudo ps -Eww',
	"bash -c 'ps -Eww -p 1'",
	'P=ps; $P -E',
	'echo $(ps -Eww)',
	'cat /proc/self/environ',
	'cat /proc/self/./environ',
	'cat /proc/1234/task/1234/environ',
	'dd if=/proc/self/environ',
	'grep -f/proc/self/environ foo',
	'grep --file=/proc/self/environ foo',
	"tr '\\0' '\\n' < /proc/1234/environ",
]

const ALLOWED_COMMANDS = [
	'ps -o pid,etime,comm',
	'ps -p 1234 -o pid,comm',
	'ps -ef',
	'ps -e -o pid,comm',
	'ps aux',
	'ps -o pid,etime,command -p 1234',
	'ps o pid,etime,comm',
	'ps -o etime',
	'ps -C sleep',
	'ps -C grep',
	'echo "ps -Eww"',
	'grep "ps -E" notes.md',
	'env -u NO_PROXY python3 app.py',
]

test('refuseProcessEnvDump catches ps environment flags and /proc/*/environ reads', () => {
	for (const cmd of REFUSED_COMMANDS) {
		assert.notEqual(refuseProcessEnvDump(cmd, rules, [work]), undefined, `expected refusal: ${cmd}`)
	}
	for (const cmd of ALLOWED_COMMANDS) {
		assert.equal(refuseProcessEnvDump(cmd, rules, [work]), undefined, `unexpected refusal: ${cmd}`)
	}
})

test('checkCall refuses ps -E / BSD ps e / /proc/*/environ across bash, terminal_open, and terminal_send', () => {
	for (const cmd of REFUSED_COMMANDS) {
		const whyBash = checkCall('bash', { command: cmd }, [work], rules)
		assert.notEqual(whyBash, undefined, `checkCall(bash) missed: ${cmd}`)
	}
	assert.notEqual(checkCall('terminal_open', { command: 'ps -Eww' }, [work], rules), undefined)
	assert.notEqual(checkCall('terminal_send', { text: 'cat /proc/self/environ' }, [work], rules), undefined)
	assert.notEqual(refuseProcessEnvDump(`${'$(echo '.repeat(25)}ps${')'.repeat(25)}`, rules, [work]), undefined)
	for (const cmd of ALLOWED_COMMANDS) {
		assert.equal(checkCall('bash', { command: cmd }, [work], rules), undefined, `checkCall(bash) false positive: ${cmd}`)
	}
})
