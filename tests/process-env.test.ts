import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { checkCall } from '../src/index.ts'
import { buildRules } from '../src/paths.ts'
import { refuseProcEnvironSearchRoot, refuseProcessEnvDump } from '../src/process-env.ts'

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
	'cat /proc/self/root/proc/1/environ',
	'cat /proc/1/root/proc/1/environ',
	'dd if=/proc/self/environ',
	'grep -f/proc/self/environ foo',
	'grep --file=/proc/self/environ foo',
	"tr '\\0' '\\n' < /proc/1234/environ",
	'busybox ps -E',
	'/bin/busybox ps e',
	'toybox ps auxe',
	'cd /proc/1 && cat environ',
	'cd /proc && cat 1/environ',
	'find /proc -name environ -exec cat {} \\;',
	"find /proc -path '*environ*'",
	'find -name environ /proc',
	'find -name environ /proc -exec cat {} \\;',
	'busybox find /proc -name environ -exec cat {} \\;',
	'toybox find /proc -name environ',
	'find /proc -name env*ron',
	'find /proc/1 -type f -exec cat {} +',
	'cd /proc && find -name env*ron',
	'find -D /proc -name environ -exec cat {} \\;',
	'find -O /proc -name environ -exec cat {} \\;',
	'find -H -D /proc -name env*ron -exec cat {} +',
	'busybox find -D /proc -name environ -exec cat {} \\;',
	'echo /proc | xargs find -name environ -exec cat {} \\;',
	'echo /proc | xargs -I{} find {} -name environ -exec cat {} \\;',
	'(echo /proc) | xargs find -name environ',
	'xargs find -name environ <<< /proc',
	'echo /proc/1 | xargs -I{} cat {}/environ',
	'echo /proc | xargs grep -r API',
	'grep -r KEY /proc/*/root/proc',
	'grep -aR . /proc/1/fd',
	'grep -r API /proc/1',
	'rg API /proc',
	'cat /proc/1/fd/3',
	'ls /proc/1/map_files',
	'cd /proc/1/fd && cat 3',
	'cat /proc/1/mem',
	'dd if=/proc/1/mem bs=1 count=16',
	'python3 -c \'open("/proc/1/mem","rb").read()\'',
	'gdb -p 1',
	'gdb --pid=1',
	"gdb -batch -ex 'attach 1'",
	'gcore 1',
	'lldb -p 1',
	"cat $'/proc/1/environ'",
	"cat $'/proc/1/environ\\x00ignored'",
	"cat $'\\x2fproc/1/environ'",
	"cat $'\\057proc\\0571\\057environ'",
	"cat $'\\u002fproc/1/environ'",
	"$'ps' -E",
	"ps $'-E'",
	"$'\\x70\\x73' -E",
	'$"ps" -E',
	'cat $"/proc/1/environ"',
	"find $'/proc' -name environ",
	"$'gdb' -p 1",
	"gdb $'-p' 1",
	"echo $(echo $'\\')'; cat /proc/1/environ)",
	'cat /proc/$$/environ',
	'cat /proc/$PPID/environ',
	'cat /proc/$BASHPID/environ',
	'dd if=/proc/$$/mem',
	'find /proc/$$ -name environ',
	'cat /proc/$(echo 1)/environ',
	"x='cat /proc/1/environ'; $x",
	"x='ps -E'; $x",
	"x=$'cat /proc/1/environ'; $x",
	"IFS=:; x='ps:-E'; $x",
	"x='cat /proc/1/environ'; y=$x; $y",
	"python3 -c 'open(\"/pro\" \"c/1/environ\").read()'",
	"python3 -c 'open(\"/proc/\" \"self/environ\").read()'",
	"python3 -c 'open(\"/proc\" \"/self/environ\").read()'",
	"python3 -c 'open(b\"/pro\" b\"c/1/environ\").read()'",
	'python3 -c \'open(f"/pro" f"c/1/environ").read()\'',
	'python3 -c \'open(fr"/pro" rf"c/1/environ").read()\'',
	'python3 -c \'open("/pro" F"c/1/environ").read()\'',
	". /dev/stdin <<<'cat /proc/1/environ'",
	". /dev/./stdin <<<'cat /proc/1/environ'",
	"bash /dev/./stdin <<<'cat /proc/1/environ'",
	". /dev/fd/./0 <<<'cat /proc/1/environ'",
	"source /dev/stdin <<<'cat /proc/1/environ'",
	". /dev/fd/0 <<'EOF'\ncat /proc/1/environ\nEOF",
	"bash /dev/stdin <<<'cat /proc/1/environ'",
	"sh /proc/self/fd/0 <<<'ps -E'",
	'python3 -c \'print(open("/proc/1/environ","rb").read())\'',
	'python3 -c \'open("/proc/" + "self" + "/environ").read()\'',
	'python3 -c \'import os; open(f"/proc/{os.getpid()}/environ","rb").read()\'',
	'python3 -c \'import os; open(f"/proc/{os.getppid()}/mem","rb").read()\'',
	'python3 -c \'import os; open(os.path.join("/proc", "1", "environ")).read()\'',
	'node -e \'console.log(require("fs").readFileSync("/proc/self/environ","utf8"))\'',
	'node -e \'fs.readFileSync(`/proc/${process.pid}/environ`)\'',
	'node -e \'require("fs").readFileSync(["/proc","1","environ"].join("/"))\'',
	"ruby -e 'puts File.read(\"/proc/1/environ\")'",
	"perl -e 'open F, \"/proc/1/environ\"; print <F>'",
	'php -r \'echo file_get_contents("/proc/1/environ");\'',
	'php -r \'echo file_get_contents("/proc/".getmypid()."/environ");\'',
	'lua -e \'print(io.open([[/proc/1/environ]]):read([[*a]]))\'',
	'luajit -e \'print(io.open("/proc/" .. "1" .. "/environ"):read("*a"))\'',
	"python3 - <<'PY'\nopen('/proc/1/environ').read()\nPY",
	// Trailing-slash /proc/ bypasses
	'find /proc/ -name environ -exec cat {} \\;',
	'find /proc/1/ -type f -exec cat {} +',
	'grep -r API /proc/1/',
	'rg API /proc/',
	'cd /proc/ && find -name environ',
	'echo /proc/ | xargs find -name environ',
	'find /proc/1/root/ -name environ',
	// Legacy ps env bypasses
	'COMMAND_MODE=legacy ps -eww',
	'env COMMAND_MODE=legacy ps -e',
	'COMMAND_MODE=legacy ps -g -E',
	'PS_PERSONALITY=bsd ps -e',
	// Clustered interpreter flags & gawk
	"python3 -uc 'open(\"/proc/1/environ\").read()'",
	"node -pe 'require(\"fs\").readFileSync(\"/proc/1/environ\")'",
	"node --input-type module -e 'import fs from \"node:fs\"; fs.readFileSync(\"/proc/1/environ\")'",
	"perl -ne 'BEGIN { open F, \"/proc/1/environ\"; print <F> }'",
	"ruby -we 'File.read(\"/proc/1/environ\")'",
	"php -nr 'echo file_get_contents(\"/proc/1/environ\");'",
	"gawk -e 'BEGIN { getline x < \"/proc/1/environ\"; print x }'",
	"gawk --source='BEGIN { getline x < \"/proc/1/environ\"; print x }'",
	// Implicit-cwd /proc, wrapper chdir, grep -d recurse, xargs formatted leaf, debugger stdin/attached/positional
	'cd /proc && rg API',
	'cd /proc/1 && grep -r KEY',
	'grep -d recurse KEY /proc',
	'grep --directories=recurse KEY /proc',
	'env -C /proc/1 cat environ',
	'env --chdir=/proc/1 cat environ',
	'sudo -D /proc/1 cat environ',
	"printf '%s/environ\\n' /proc/1 | xargs cat",
	"echo /proc/1 | xargs -I{} sh -c 'cat \"$1/environ\"' _ {}",
	'lldb -p1',
	'gdb -p$PID',
	'gdb ./prog 1234',
	"gdb -batch <<< 'attach 1'",
	"lldb <<< 'process attach -p 1'",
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
	'busybox ps aux',
	'busybox ps -ef',
	'toybox ps -o pid,comm',
	"python3 -c 'print(1 + 1)'",
	'python3 -c \'import os; print(os.environ.get("HOME"), open("/proc/cpuinfo").read())\'',
	'python3 -m pytest -c pyproject.toml',
	"node -e 'console.log(\"ok\")'",
	"php -r 'echo 1;'",
	"lua -e 'print(1 + 1)'",
	'find /proc/sys -name ip_forward',
	'find -D tree /proc/sys -name ip_forward',
	'find . -name environ',
	"echo ok | xargs find src -name '*.ts'",
	'echo /proc/sys | xargs find -name ip_forward',
	'cd /proc/sys && cat environ',
	'gdb --version',
	"gdb --batch -ex 'disassemble main' ./a.out",
	'lldb --version',
	'gcore --help',
	'grep -r ipv4 /proc/sys/net',
	'cat /proc/1/status',
	'cat /proc/$$/status',
	'source ./env.sh',
	'. ./setup.sh',
	'x=\'ps -E\'; echo "$x"',
	'echo "$\'ps\' -E"',
	'python3 -c \'import os; print(open("/proc/cpuinfo").read(), os.environ.get("HOME"))\'',
	'python3 -c \'print("/proc/cpuinfo", "foo/environ")\'',
	'echo "ps -Eww"',
	'grep "ps -E" notes.md',
	'env -u NO_PROXY python3 app.py',
	'python3 -c \'import json; print(json.dumps({"mem": open("/proc/meminfo").read()}))\'',
	'node -e \'console.log("mem", require("fs").readFileSync("/proc/meminfo", "utf8"))\'',
	"rg '/proc' src/",
	"grep -rn '/proc' README.md",
	'echo "see /proc docs" && ls src | xargs grep -r TODO',
	"cd /proc && find /tmp -name '*.log'",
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
	for (const tail of ['cat /proc/1/environ', 'ps -Eww', 'cliclick c:1,2']) {
		assert.notEqual(checkCall('bash', { command: `#${'A'.repeat(65_536)}\n${tail}` }, [work], rules), undefined, `64 KiB pad bypassed ${tail}`)
	}
	for (const cmd of ALLOWED_COMMANDS) {
		assert.equal(checkCall('bash', { command: cmd }, [work], rules), undefined, `checkCall(bash) false positive: ${cmd}`)
	}
})

test('refuseProcessEnvDump catches ~/../../proc and relative traversal variants plus workdir /proc', () => {
	const twoSegRules = buildRules({ home: '/opt/alice' })
	assert.notEqual(refuseProcessEnvDump('cat ~/../../proc/1/environ', twoSegRules, ['/opt/alice/work']), undefined)
	assert.notEqual(refuseProcessEnvDump('cat ~root/../proc/1/environ', twoSegRules, ['/opt/alice/work']), undefined)
	assert.notEqual(refuseProcessEnvDump(`cat ${'../'.repeat(12)}proc/1/environ`, rules, [work]), undefined)
	assert.notEqual(checkCall('bash', { command: 'cat environ', workdir: '/proc/1' }, [work], rules), undefined)
	assert.notEqual(checkCall('bash', { command: 'rg API', workdir: '/proc/1' }, [work], rules), undefined)
	assert.notEqual(checkCall('bash', { command: 'cat ../../../opt/alice/../../proc/1/environ' }, ['/opt/alice/work'], twoSegRules), undefined)
})

test('refuseProcessEnvDump finishes in linear time on nested groups and wildcard /proc segments', () => {
	const tGroup0 = performance.now()
	assert.equal(refuseProcessEnvDump(`${'('.repeat(30)}echo ok${')'.repeat(30)}`, rules, [work]), undefined)
	assert.ok(performance.now() - tGroup0 < 200, 'nested groups took too long')

	const redos = `cat /proc/${'*'.repeat(400)}/root/proc/${'*'.repeat(400)}/task/${'*'.repeat(400)}/x`
	const tRedos0 = performance.now()
	refuseProcessEnvDump(redos, rules, [work])
	assert.ok(performance.now() - tRedos0 < 200, 'wildcard /proc segment took too long')
})

test('checkCall refuses /proc/*/environ across file tools, grep, glob, and working_directory', () => {
	const twoSegRules = buildRules({ home: '/opt/alice' })
	for (const p of ['/proc/1/environ', '/proc/self/environ', '/proc/self/root/proc/1/environ']) {
		assert.notEqual(checkCall('read', { file_path: p }, [work], rules), undefined, `read ${p}`)
		assert.notEqual(checkCall('read_image', { file_path: p }, [work], rules), undefined, `read_image ${p}`)
		assert.notEqual(checkCall('write', { file_path: p, content: 'x' }, [work], rules), undefined, `write ${p}`)
		assert.notEqual(checkCall('edit', { file_path: p, old_string: 'a', new_string: 'b' }, [work], rules), undefined, `edit ${p}`)
		assert.notEqual(checkCall('str_replace_editor', { command: 'view', path: p }, [work], rules), undefined, `str_replace_editor view ${p}`)
		assert.notEqual(checkCall('str_replace_editor', { command: 'create', path: p, file_text: 'x' }, [work], rules), undefined, `str_replace_editor create ${p}`)
		assert.notEqual(checkCall('working_directory', { path: p }, [work], rules), undefined, `working_directory ${p}`)
		assert.notEqual(checkCall('grep', { path: p, pattern: 'KEY' }, [work], rules), undefined, `grep ${p}`)
	}
	assert.notEqual(checkCall('read', { file_path: '~/../../proc/1/environ' }, ['/opt/alice/work'], twoSegRules), undefined)
	assert.notEqual(checkCall('read', { file_path: 'environ' }, ['/proc/1'], rules), undefined)
	for (const root of ['/proc/1', '/proc/self', '/proc']) {
		assert.notEqual(checkCall('grep', { path: root, pattern: 'KEY' }, [work], rules), undefined, `grep root ${root}`)
	}
	assert.notEqual(checkCall('glob', { path: '/proc/1', pattern: '*' }, [work], rules), undefined)
	assert.notEqual(checkCall('glob', { pattern: '/proc/*/environ' }, [work], rules), undefined)
	assert.notEqual(checkCall('read', { file_path: '/proc/1/fd/3' }, [work], rules), undefined)
	assert.notEqual(checkCall('read', { file_path: '/proc/1/map_files/5555-5556' }, [work], rules), undefined)
	assert.notEqual(checkCall('read', { file_path: '/proc/1/mem' }, [work], rules), undefined)
	assert.notEqual(refuseProcEnvironSearchRoot('/proc/1/root', [work], rules), undefined)
	assert.notEqual(refuseProcEnvironSearchRoot('/proc/self/root', [work], rules), undefined)
	assert.notEqual(checkCall('grep', { path: '/proc/1/fd', pattern: 'API' }, [work], rules), undefined)
	assert.notEqual(checkCall('glob', { path: '/proc/1/map_files', pattern: '*' }, [work], rules), undefined)
	assert.equal(checkCall('read', { file_path: '/proc/cpuinfo' }, [work], rules), undefined)
	assert.equal(checkCall('read', { file_path: '/proc/1/status' }, [work], rules), undefined)
	assert.equal(checkCall('read', { file_path: 'environ' }, [work], rules), undefined)
	assert.equal(checkCall('grep', { path: '/proc/sys/net', pattern: 'ipv4' }, [work], rules), undefined)
	assert.equal(checkCall('grep', { path: work, pattern: 'KEY' }, [work], rules), undefined)
	assert.equal(checkCall('glob', { path: work, pattern: '**/*.ts' }, [work], rules), undefined)
})
