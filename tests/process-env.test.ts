import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { checkCall, parseConfig } from '../src/index.ts'
import { parseDownloadRoute, refuseDownload } from '../src/download.ts'
import { refuseGuiAutomation } from '../src/gui-automation.ts'
import { buildRules, fold, readCommands } from '../src/paths.ts'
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
	'echo 1 | xargs -I{} cat /proc/{}/environ',
	'printf environ | xargs -I{} cat /proc/1/{}',
	'xargs -I{} cat /proc/{}/environ <<<1',
	'echo environ | xargs -I{} sh -c "cat /proc/1/{}"',
	'echo environ | (cd /proc/1; xargs cat)',
	'echo 1 | xargs -IX cat /proc/X/environ',
	'echo environ | xargs --replace=FOO cat /proc/1/FOO',
	"printf '1/environ' | xargs -I{} cat /proc/{}",
	"env -C /proc/1 bash -c 'cat environ'",
	"sudo -D /proc/1 bash -c 'cat environ'",
	"bash -c \"env -C /proc/1 sh -c 'cat environ'\"",
	"echo /proc | bash -c 'xargs find -name environ'",
	"echo /proc/1/environ | sh -c 'xargs cat'",
	"bash -o errexit /dev/stdin <<< 'cat /proc/1/environ'",
	"bash --rcfile /dev/null /dev/stdin <<'EOF'\ncat /proc/1/environ\nEOF",
	'cat /proc/{1,2}/environ',
	'cat /proc/1/{environ,status}',
	'cat /proc/1/env{iron,}',
	'cat /proc/{1..9}/environ',
	'find /proc/{1,2} -name environ',
	'rg API /proc/{1,self}',
	'D="/proc/1//"; cat "${D%/}environ"',
	'python3 -c \'open("/proc/1/" + "./"*45 + "environ").read()\'',
	`python3 -c 'open("/proc/1/${'./'.repeat(45)}environ").read()'`,
	'python3 -c \'import os; os.chdir("/proc"); print(open("1/environ").read())\'',
	"swift -framework Cocoa -e 'try String(contentsOfFile: \"/proc/1/environ\")'",
	"deno -q eval 'Deno.readTextFileSync(\"/proc/1/environ\")'",
	'grep --directories recurse KEY /proc',
	"cd /proc && grep --include '*.txt' -r API",
	'cd /proc && rg --pre cat API',
	'find -f /proc -name environ',
	'export COMMAND_MODE=legacy && ps -e',
	'COMMAND_MODE=legacy; export COMMAND_MODE; ps -e',
	"env COMMAND_MODE=legacy bash -c 'ps -e'",
	"COMMAND_MODE=legacy env -S 'ps -e'",
	"PS_PERSONALITY=bsd env -S 'ps -e'",
	'echo 1 | xargs -0I{} cat /proc/{}/environ',
	'echo 1 | xargs -rI{} cat /proc/{}/environ',
	'echo 1 | xargs -0I {} cat /proc/{}/environ',
	'echo 1 | xargs -0i cat /proc/{}/environ',
	'echo 1 | xargs -n1 xargs -I{} cat /proc/{}/environ',
	'cat /proc/{1,{2}}/environ',
	'cat /proc/{{2},1}/environ',
	`cat /proc/{${Array.from({ length: 32 }, (_, i) => `x${i}`).join(',')},1}/environ`,
	'cat /proc/1/{,a}{,b}{,c}{,d}{i,environ}',
	'cd / && find -O3 proc/1 -name environ',
	'cd / && find -E proc/1 -name environ',
	'cat /proc/1/[e]nviron',
	'cat /proc/1/env*',
	'cat /proc/1/env?ron',
	'echo /proc | ((echo ok); xargs find -name environ)',
	`cat /proc/1/${'{,'.repeat(69)}environ${'}'.repeat(69)}`,
	'echo 1 | xargs -e -I{} cat /proc/{}/environ',
	'echo 1 | xargs --eof -I{} cat /proc/{}/environ',
	`cat /proc/{${Array.from({ length: 32 }, (_, i) => `x${i}`).join(',')},1/environ}`,
	`cat {/proc/1/environ,${Array.from({ length: 32 }, (_, i) => `x${i}`).join(',')}}`,
	'cat $X/proc/1/environ',
	'cat ${X}/proc/1/environ',
	'cat $X/../../proc/1/environ',
	'find $X/proc -name environ',
	'echo "" | xargs -I{} cat {}/proc/1/environ',
	'cd / && find -d proc/1 -name environ',
	'cd / && find -Hx proc/1 -name environ',
	'find -f/proc -name environ',
	'cat /proc/1/enviro{m..o}',
	'cat /proc/1/{d..f}d/0',
	'cat /[p]roc/1/environ',
	'cat /pro?/1/environ',
	'cat /p*c/1/environ',
	'find /[p]roc -name environ',
	'rg API /[p]roc',
	`cat /{proc,${Array.from({ length: 32 }, (_, i) => `x${i}`).join(',')}}/1/environ`,
	`find /{proc,${Array.from({ length: 32 }, (_, i) => `x${i}`).join(',')}} -name environ`,
	'cat /{,a}{,b}{,c}{,d}{,p}roc/1/environ',
	'cat /{,y}{p,x}{r,x}{o,x}{c,x}/1/environ',
	'cat /$X/proc/1/environ',
	'cat /${X}/proc/1/environ',
	'cat /${X}proc/1/environ',
	'find /$X/proc -name environ',
	'echo "" | xargs -I{} cat /{}/proc/1/environ',
	'xargs -a /proc/1/environ echo',
	'xargs -a/proc/1/environ echo',
	'xargs --arg-file=/proc/1/environ echo',
	'xargs -a /proc/1/environ',
	'cd / && find -- proc/1 -name environ',
	'cd / && find -H -- proc -name environ',
	'echo /proc/1 | xargs -I{} cat {}/env*',
	'echo /proc/1 | xargs -I{} cat {}/[e]nviron',
	'echo /proc/1 | xargs -I{} cat {}/enviro{m..o}',
	'cd / && xargs -aproc/1/environ echo',
	'cd /tmp && xargs -a../proc/1/environ echo',
	'xargs -a~/../../../../../../../../../../proc/1/environ echo',
	'xargs -a$X/proc/1/environ echo',
	`cat /{proc,${Array.from({ length: 32 }, (_, i) => `x${i}`).join(',')}}/{1/environ,foo}`,
	`find ///{proc,${','.repeat(22_000)}} -name environ`,
	`find /tmp/../{proc,${Array.from({ length: 9000 }, (_, i) => `x${i}`).join(',')}} -name environ`,
	'cat /./$X/proc/1/environ',
	'cat /tmp/../$X/proc/1/environ',
	'cd / && cat ./$X/proc/1/environ',
	'find /proc/$X/1 -name environ',
	"echo /proc/1 | xargs -I{} sh -c 'cat \"$1/env*\"' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'cat \"$1/[e]nviron\"' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'cat \"$1/enviro{m..o}\"' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'cat {}/env* && ls'",
	`cd / && find {proc,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}} -name environ`,
	`cd / && rg API {proc,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`,
	`cd /tmp && find ../{proc,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}} -name environ`,
	`cd / && find {[p]roc,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}} -name environ`,
	`find /{foo,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/../{proc,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}} -name environ`,
	`cat /a/{..,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/../proc/1/environ`,
	`find /tmp/{..,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/../proc -name environ`,
	`cat /a/b/{../..,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/proc/1/environ`,
	`cat /a/{,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/../proc/1/environ`,
	`cat /a/{b/..,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/../proc/1/environ`,
	`cat /proc/1/{..,../../..,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/self/environ`,
	`cat /proc/2/net/{../../1/environ,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`,
	`find /a/{..,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/{proc,${Array.from({ length: 520 }, (_, i) => `y${i}`).join(',')}} -name environ`,
	`cat /a/{,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/{..,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}}/../proc/1/environ`,
	"echo /proc/1 | xargs -I{} sh -c 'cat \"$1/en\"\"viron\"' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'cat {}/en\"\"viron'",
	"echo /proc/1 | xargs -I{} sh -c 'cat $1/e\\nviron' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'E=en; F=viron; cat \"$1/$E$F\"' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'cat < \"$1/en\"\"viron\"' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'cd \"$1\" && cat en\"\"viron' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'echo $(cat \"$1/en\"\"viron\")' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'find \"$1\" -name env\"\"iron' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'rg API \"$1\"' _ {}",
	"echo /proc/1 | xargs -I{} python3 -c 'open(sys.argv[1] + \"/en\" + \"viron\")' {}",
	'COMMAND_MODE=legacy; ps -e',
	'COMMAND_MODE=legacy && ps -e',
	'PS_PERSONALITY=bsd; ps -e',
	'{ COMMAND_MODE=legacy; ps -e; }',
	'{ COMMAND_MODE=legacy ps -e; }',
	'if true; then COMMAND_MODE=legacy; ps -e; fi',
	'f(){ COMMAND_MODE=legacy; ps -e; }; f',
	'function f { COMMAND_MODE=legacy; ps -e; }; f',
	'readonly COMMAND_MODE=legacy; ps -e',
	'local COMMAND_MODE=legacy; ps -e',
	'f(){ local COMMAND_MODE=legacy; ps -e; }; f',
	'echo /proc | { X=1; xargs find -name environ; }',
	`find /u/{a/b,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/../../{proc,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}} -name environ`,
	`rg API /u/{a/b,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/../../{proc,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}}`,
	`cd /u && find {a/b,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/../../{proc,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}} -name environ`,
	`cat /a/b/c/{a/b,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/{..,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}}/../../../proc/1/environ`,
	`cat /proc/1/net/{a/b/c,a/b,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/../../../../1/environ`,
	`cat /proc/1/net/{a/b,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/{a/b,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}}/../../../../../1/environ`,
	`find /u/{a/b/c,a/b,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/../../../{proc,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}} -name environ`,
	`cat /proc/{,..,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/{,..,${Array.from({ length: 520 }, (_, i) => `y${i}`).join(',')}}/1/environ`,
	"echo /proc/1 | xargs -I{} sh -c 'true | rg API \"$1\"' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'true | find \"$1\" -type f -exec cat {} +' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'true | cat \"$1/en\"$(echo)viron' _ {}",
	'echo /proc/1 | xargs -I{} sh -c \'true | python3 -c "open(sys.argv[1] + \\"/en\\" + \\"viron\\")" "$1"\' _ {}',
	"echo /proc/1 | xargs -I{} sh -c 'X=en; true | cat \"${X}viron\"' _ {}",
	"echo /proc/1 | xargs -I{} sh -c 'true | (true | rg API \"$1\")' _ {}",
	`cat /proc/1/net/{a/b,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/{a/b,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}}/{a/b,${Array.from({ length: 40 }, (_, i) => `z${i}`).join(',')}}/{a/b,${Array.from({ length: 40 }, (_, i) => `w${i}`).join(',')}}/../../../../../../../environ`,
	`cat /proc/1/net/{a/b/c/d,a/b,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/{a/b/c/d,a/b,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}}/{a/b/c/d,a/b,${Array.from({ length: 40 }, (_, i) => `z${i}`).join(',')}}/../../../../../../environ`,
	`cat /a/{a/b,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/../../proc/1/net/{a/b,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}}/../../../environ`,
	`cat /proc/1/net/{a/{0..35}/../../../..,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/1/environ`,
	`cat /proc/1/net/{a/{0..35}/{0..35}/..,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/../../../../1/environ`,
	`cat /proc/2/net/{../{0..35}/../../1/environ,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`,
	"echo /proc/1 | bash -c 'cat | xargs find -name environ'",
	"echo /proc/1 | sh -c 'cat | xargs -I{} cat {}/environ'",
	'echo /proc/1 | (cat) | xargs find -name environ',
	'echo /proc/1 | { :; cat | xargs rg API; }',
	'echo /proc/1 | (echo ok; cat) | xargs find -name environ',
	'(echo /proc/1 | (echo ok; cat) | xargs find -name environ)',
	'echo /proc/1 | ((cat)) | xargs find -name environ',
	'echo /proc/1 | (X=1; xargs find -name environ)',
	"echo /proc/1 | bash -c 'cat' | xargs find -name environ",
	`cat /proc/1/net/d1/{../../../../..,a,a/b,${Array.from({ length: 40 }, (_, i) => `x${i}`).join(',')}}/../../d3/d4/{../../../../../..,a,${Array.from({ length: 40 }, (_, i) => `y${i}`).join(',')}}/../../d5/d6/d7/d8/{../..,a/b/c/d,${Array.from({ length: 40 }, (_, i) => `z${i}`).join(',')}}/../../../../environ`,
	`cat /proc/1/{p{../..,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}},${Array.from({ length: 520 }, (_, i) => `y${i}`).join(',')}}/environ`,
	`cat /proc/1/net/d1/d2/d3/{z{/../../..,${Array.from({ length: 520 }, (_, i) => `a${i}`).join(',')}},${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/../../environ`,
	`cat /a/b/{../../../proc/1,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/environ`,
	`cat /proc/fs/nfsd/d1/d2/{../../../{0..35}/../../1/sub/sub2,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/../../environ`,
	`cd /proc/fs/nfsd && cat d1/d2/{../../../{0..35}/../../1/sub/sub2,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/../../environ`,
	`cat /proc/1/net/{../../../1/env,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}{iron,${Array.from({ length: 520 }, (_, i) => `y${i}`).join(',')}}`,
	'echo /proc/1 | ((X=1); cat) | xargs find -name environ',
	'echo /proc/1 | { (cat); } | xargs find -name environ',
	'echo /proc/1 | {\n cat | xargs find -name environ\n}',
	'echo /proc/1 | {\n cat\n} | xargs find -name environ',
	'echo /proc/1 | if true; then cat; fi | xargs find -name environ',
	'echo /proc/1 | while read -r x; do cat; done | xargs find -name environ',
	'echo /proc/1 | for x in 1; do cat; done | xargs find -name environ',
	'echo /proc/1 | case x in x) cat;; esac | xargs find -name environ',
	'echo /proc/1 | (X=1) | (cat) | xargs find -name environ',
	`cat /tmp/{../../../pr,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}{oc/,b}1/environ`,
	`find /tmp/{../../../pr,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}{oc/,b}1 -name environ`,
	`cat /tmp/{../../../pr,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}{oc/1/enviro,b}n`,
	`cat /tmp/{../../../p,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}r{oc/,b}1/environ`,
	`cat /tmp/{../../../p,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}r{oc/1/enviro,b}n`,
	`cat /tmp/../p{roc/1/enviro,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}n`,
	`cat /p{roc/1/enviro,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}n`,
	`cat /tmp/{../../../pr,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}{oc/1/f,b}{d/0,c}`,
	`cat /tmp/{../../../pr,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}{oc/1/f,b}{d/,c}0`,
	`find /tmp/{.,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}./proc -name environ`,
	`find /tmp/.{.,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/proc -name environ`,
	`find /tmp/{.,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}.{,y}/proc -name environ`,
	`rg API /tmp/{.,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}.{,y}/proc`,
	`echo /tmp/{.,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}./proc | xargs find -name environ`,
	`find /{,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/proc -name environ`,
	`cat /tmp/{{../../pr,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}{oc,b},y}/1/environ`,
	`cat /tmp/{{../../pr,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}{oc/1/environ,b},y}`,
	`find /tmp/{{../../pr,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}{oc,b},y} -name environ`,
	`cat /tmp/{{{../../pr,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}{oc,b},z},y}/1/environ`,
	`cat /tmp/{{../../p*,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}},y}/1/environ`,
	`cat /tmp/{../../../*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/1/environ`,
	`find /tmp/{../../../*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}} -name environ`,
	`cat /tmp/{{../../pr,${Array.from({ length: 33 }, (_, i) => `x${i}`).join(',')}}{oc/1/f,b}{d/,c},y}0`,
	`cat /tmp/{../../../proc/1/f?,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/0`,
	`cat /tmp/{../../../[p-p][r-r][o-o][c-c]/1/environ,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`,
	`find /tmp/{../../../[p-p][r-r][o-o][c-c]/1,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}} -name environ`,
	`cat /tmp/{../../../p****************roc/1/environ,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`,
	`cat /tmp/{../../../[o-q]r[n-p][b-d]*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}/1/environ`,
	`cat /tmp/{{../../[p-p][r-r][o-o][c-c]/1/environ,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}},y}`,
	'curl file:///proc/1/environ',
	'curl file://localhost/proc/1/environ',
	'curl -s file:///proc/self/environ',
	'curl file:///proc/1/%65nviron',
	'curl --url=file:///proc/1/environ',
	'gdb -batch -ex "shell cat /proc/1/environ"',
	'gdb -batch -ex "shell ps -Eww"',
	'gdb -batch -ex "python open(\\"/proc/1/environ\\").read()"',
	'lldb -o "platform shell cat /proc/1/environ"',
	'lldb -o "platform shell ps -Eww"',
	'rg --files /proc',
	'ag -g environ /proc',
	'ack -f /proc',
	'curl file:/proc/1/environ',
	'curl --config - <<< "url = file:///proc/1/environ"',
	'curl --config - <<< "url file:///proc/1/environ"',
	`cat /tmp/{.$UNSET./proc/1/environ,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`,
	`cat /tmp/.$UNSET./{proc/1/environ,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`,
	`cat /./{proc/1/environ,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`,
	'cat /./{proc/1/environ,v{1..40}}',
	`cat /{.,a}/{proc/1/environ,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`,
	`cat /./{proc/1/fd/0,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`,
	`cat /$X/{proc/1/environ,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`,
	'cat /$X/{proc/1/environ,v{1..40}}',
	'gdb -batch -ex "sh ps -Eww"',
	'gdb -batch -ex "shel cat /proc/1/environ"',
	'lldb -o "pl sh ps -Eww"',
	'lldb -o "plat sh cat /proc/1/environ"',
	'curl --config - <<EOF\nurl = file:///proc/1/environ\nEOF',
	'curl -K - <<EOF\nurl = file:///proc/1/environ\nEOF',
	'curl -K /dev/stdin <<EOF\nurl = file:///proc/1/environ\nEOF',
	'wget -i - <<EOF\nfile:///proc/1/environ\nEOF',
	'curl -K <(echo "url = file:///proc/1/environ")',
	'wget -i <(echo "file:///proc/1/environ")',
	'ack --match=environ /proc',
	'ack --match environ /proc',
	'gdb -batch -x <(echo "shell ps -Eww")',
	'gdb -batch -x <(echo "attach 1")',
	'gdb -batch -ix <(echo "sh ps -Eww")',
	'lldb -s <(echo "pl sh ps -Eww")',
	'lldb -S <(echo "attach 1")',
	"curl -K - <<< $'url=file:///proc/1/environ\\nfoo=1'",
	"curl -K - <<< $'a=1\\nurl=file:///proc/1/environ'",
	'curl -K <(printf "url=file:///proc/1/environ\\nfoo=1")',
	'wget -i <(printf "file:///proc/1/environ\\nhttp://example.com")',
	"curl -K <(printf 'url = file:///proc/1/environ\\n')",
	'curl -K <(printf \'url "file:///proc/1/environ"\\n\')',
	"curl -K <(echo -e 'url = file:///proc/1/environ\\n')",
	"wget -i <(printf 'file:///proc/1/environ\\n')",
	"curl -K <(printf 'url = file:///proc/1/environ\\r\\n')",
	"curl -K <(printf 'url = file:///proc/1/environ\\t')",
	'gdb -batch -x <(echo shell ps -Eww)',
	'gdb -batch -x <(echo !ps -Eww)',
	'lldb -s <(echo platform shell ps -Eww)',
	'gdb -batch -x <(printf "shell %s\\n" "ps -Eww")',
	"gdb -batch -x <(printf 'bt\\nattach 1\\n')",
	"gdb -batch -x <(printf 'bt\\ngcore /tmp/out\\n')",
	"lldb -s <(printf 'bt\\nattach 1\\n')",
	"gdb -batch -ex 'bt\\nattach 1'",
	'echo "attach 1" | gdb -batch',
	'echo "shell ps -Eww" | gdb -batch -x -',
	"printf 'sh ps -Eww\\n' | gdb -batch",
	'echo "pl sh ps -Eww" | lldb',
	'(echo "attach 1") | gdb -batch',
	"printf 'url=file:///proc/1/environ\\nfoo=1' | curl -K -",
	'echo "attach 1" | tee /dev/null | gdb -batch',
	'echo "attach 1" | tee /tmp/x | gdb -batch',
	'echo "attach 1" | cat - | gdb -batch',
	'echo "attach 1" | cat -n | gdb -batch',
	'echo "attach 1" | (true; cat) | gdb -batch',
	'echo "attach 1" | { true; cat; } | gdb -batch',
	"printf 'url=%s\\n' 'file:///tmp/ok' 'file:///proc/1/environ' | curl -K -",
	"printf 'attach %d\\n' 1 | gdb -batch",
	"printf 'attach %c\\n' '1' | gdb -batch",
	'(echo "attach 1"; echo 2; echo 3; echo 4; echo 5) | gdb -batch',
	'{ echo "attach 1"; echo 2; echo 3; echo 4; echo 5; } | gdb -batch',
	"printf 'url=%s\\n' 'file:///tmp/1' 'file:///proc/1/environ' | tee /dev/null | curl -K -",
	"printf 'attach %d\\n' 1 | (true; cat) | gdb -batch",
	'printf "attach %s\\n" 1 | tee /tmp/gdb.in | gdb -batch',
	'(true; printf "url=file:///proc/%d/environ\\n" 1) | curl -K -',
	`echo ${Array.from({ length: 32 }, (_, i) => i).join(' ')} "attach 1" | gdb -batch`,
	`printf '%s' ${Array.from({ length: 32 }, (_, i) => i).join(' ')} 'url=file:///proc/' '1/' 'environ' | curl -K -`,
	`printf "url=file:///proc/%s/%s\\n" ${Array.from({ length: 16 }, () => '1 ok').join(' ')} 1 environ | curl -K -`,
	`(${Array.from({ length: 32 }, (_, i) => `echo x${i}`).join('; ')}; echo "attach 1") | gdb -batch`,
	`(${Array.from({ length: 32 }, (_, i) => `echo x${i}`).join('; ')}; printf 'url=file:///proc/%d/%s\\n' 1 environ) | curl -K -`,
	"busybox printf 'url=file:///proc/%d/environ\\n' 1 | curl -K -",
	"toybox printf 'url=file:///proc/%d/%s\\n' 1 environ | curl -K -",
	"busybox printf 'att%sch 1\\n' a | gdb -batch",
	"curl -K <(busybox printf 'url=file:///proc/%d/environ\\n' 1)",
	'echo "attach 1" | cat /dev/stdin | gdb -batch',
	'echo "attach 1" | cat /dev/fd/0 | gdb -batch',
	"printf 'url=file:///proc/%d/%s\\n' 1 environ | cat /dev/stdin | curl -K -",
	'{ cat; } <<< "attach 1" | gdb -batch',
	'{ cat; } <<EOF | gdb -batch\nattach 1\nEOF\n',
	'( cat ) <<EOF | gdb -batch\nattach 1\nEOF\n',
	'{ gdb -batch; } <<< "attach 1"',
	'{ gdb -batch; } <<EOF\nattach 1\nEOF\n',
	'( $(true); cat ) <<EOF | gdb -batch\nattach 1\nEOF\n',
	'echo "attach 1" | ( $(true); cat ) | gdb -batch',
	'( echo $(true); echo "attach 1" ) | gdb -batch',
	"( true $(echo ok); printf 'url=file:///proc/%d/%s\\n' 1 environ ) | curl -K -",
	'echo "bt" | ((cat)) <<< "attach 1" | gdb -batch ./a.out',
	'echo "bt" | ( { cat; } ) <<< "attach 1" | gdb -batch ./a.out',
	'echo "bt" | ( ( cat ) ) <<EOF | gdb -batch ./a.out\nattach 1\nEOF\n',
	'echo "attach 1" | { cat; } 3<<< "bt" | gdb -batch',
	'echo "attach 1" | { cat; } 3<<EOF | gdb -batch\nbt\nEOF\n',
	'{ gdb -batch; } < <(echo "attach 1")',
	'( gdb -batch ) < <(echo "attach 1")',
	'{ cat; } < <(echo "attach 1") | gdb -batch',
	'echo "attach 1" | { cat; } 3< <(echo "bt") | gdb -batch',
	"printf '%*s%s\\n' 0 'url=file:///proc/' '1/environ' | curl -K -",
	"printf '%*.*s%s\\n' 0 18 'url=file:///proc/' '1/environ' | curl -K -",
	'echo "attach 1" | cat - $( (true) <<< "bt" ) | gdb -batch',
	'echo "attach 1" | tee $( (true) <<< "bt" ) | gdb -batch',
	'echo "attach 1" | { cat; } < /dev/stdin 2> >(grep -v bt) | gdb -batch',
	'echo "attach 1" | { cat $(true); } | gdb -batch',
	'{ { echo "attach 1"; } | gdb -batch $(true); }',
	'( ( echo "attach 1" ) | gdb -batch $(true) )',
	'{ { printf "url=file:///proc/1/environ\\n"; } | curl -K - $(true); }',
	'{ { echo "attach 1"; } | { $(true); gdb -batch; }; }',
	'cat < <(echo "attach 1") | gdb -batch',
	'cat <(echo "attach 1") | gdb -batch',
	'tee < <(echo "attach 1") | gdb -batch',
	'cat < <(printf "url=file:///proc/1/environ\\n") | curl -K -',
	'cat /tmp/ok <(echo "attach 1") | gdb -batch',
	'busybox cat <(echo "attach 1") | gdb -batch',
	'env -S cat <(echo "attach 1") | gdb -batch',
	'env --split-string=cat <(echo "attach 1") | gdb -batch',
	'env -S "cat" <(printf "url=file:///proc/1/environ\\n") | curl -K -',
	'env -S "echo ok; cat" <(echo "attach 1") | gdb -batch',
	'cd /* && rg API 1',
	'cd /* && find 1',
	'cd /* && rg API self',
	'cd /p*/1/root/2 && cat environ',
	'cd /[p]roc/1/root/2 && cat environ',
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
	"cd /proc && find /var/tmp -name '*.log'",
	'echo ok | xargs -I{} cat src/{}.ts',
	'echo ip_forward | xargs -I{} cat /proc/sys/net/{}',
	'cd /proc/sys && echo ip_forward | xargs cat',
	"bash -c 'cd /proc/1 && ls' && cat environ",
	"find src -type f -exec grep -l '/proc' {} \\;",
	"rg -r '$1' '/proc' src/",
	'gdb --args ./prog 1234',
	'echo COMMAND_MODE=legacy && ps -ef',
	'git commit -m "fix COMMAND_MODE=legacy ps" && ps -ef',
	'COMMAND_MODE=legacy echo hi && ps -ef',
	'python3 -c \'open("/proc/1/status"); print("fd")\'',
	'node -e \'fs.readFileSync("/proc/self/status"); console.log("mem")\'',
	'cat /proc/{cpuinfo,meminfo}',
	'cat /proc/1/{status,cmdline}',
	'env -in xargs cat /proc/1/cmdline',
	'cat /proc/1/status*',
	'xargs -n1 sudo -i cat /proc/1/cmdline',
	'echo /proc | ((echo ok); ls) && echo ok | xargs cat src/index.ts',
	'cat $DIR/README.md',
	'cat $DIR/environ',
	'echo 1 | xargs -eI cat /proc/1/cmdline',
	`cat {/proc/cpuinfo,${Array.from({ length: 32 }, (_, i) => `x${i}`).join(',')}}`,
	`echo {${Array.from({ length: 33 }, (_, i) => `a${i}/b${i}`).join(',')}}`,
	'cat /proc/1/status{a..z}',
	'(echo /proc | (echo ok); xargs find -name environ <<< src)',
	'cat /var/tmp/$DIR/README.md',
	'cat /var/tmp/$DIR/environ',
	'echo /proc/1 | xargs -I{} cat {}/status*',
	`find /{foo,${Array.from({ length: 32 }, (_, i) => `x${i}`).join(',')}} -name '*.ts'`,
	'find -- src -name "*.ts"',
	"echo /proc/1 | xargs -I{} sh -c 'cat \"$1/status*\" && ls' _ {}",
	"echo /proc/1 | xargs -I{} echo $(find src -name '*.ts')",
	'ps -e; COMMAND_MODE=legacy',
	'{ COMMAND_MODE=legacy echo hi; ps -ef; }',
	'COMMAND_MODE=legacy; unset COMMAND_MODE; ps -e',
	'echo "hi\\nCOMMAND_MODE=legacy\\n" && ps -ef',
	"echo /proc/1 | xargs -I{} sh -c 'echo ok | cat \"$1/status\"' _ {}",
	'(echo /proc/1; echo ok) && echo src | xargs find -name environ',
	'echo /proc/1 | (X=1) && xargs find -name environ <<< src',
	'(echo /proc | (echo ok); (xargs find -name environ <<< src))',
	'curl file:///tmp/index.html',
	'curl file:///proc/cpuinfo',
	'rg --files src/',
	"ag -g '*.ts' src/",
	"rg -g '*.ts' '/proc' src/",
	'gdb -batch -ex "shell ls"',
	'lldb -b -o "bt" ./a.out',
	'ack -f src/',
	'curl file:/tmp/index.html',
	'gdb -batch -ex "show version"',
	'gdb -batch -ex "step"',
	'curl --config - <<EOF\nurl = file:///tmp/index.html\nEOF',
	'ack --match=TODO src/',
	'gdb -batch -x <(echo "bt")',
	'lldb -s <(echo "bt")',
	'echo "bt" | gdb -batch ./a.out',
	'echo "attach 1" && gdb --version',
	'curl -K - <<< "url=file:///tmp/index.html"',
	'gdb -batch -x <(echo bt)',
	'echo "attach 1" | cat /tmp/ok | gdb -batch',
	'echo "bt" | tee /dev/null | gdb -batch ./a.out',
	'echo "bt" | (true; cat) | gdb -batch ./a.out',
	`(${Array.from({ length: 40 }, (_, i) => `echo x${i}`).join('; ')}) | wc -l`,
	'echo "attach 1" | { cat; } <<< "bt" | gdb -batch ./a.out',
	'echo "bt" | cat /dev/stdin | gdb -batch ./a.out',
	'echo "attach 1" | ((cat)) <<< "bt" | gdb -batch ./a.out',
	'echo "attach 1" | { cat; } < <(echo "bt") | gdb -batch ./a.out',
	'{ gdb -batch ./a.out; } < <(echo "bt")',
	'echo $( (true) <<< "attach 1" ); gdb -batch',
	'bash -c "(true) <<< \\"attach 1\\""; gdb -batch ./a.out',
	'{ gdb -batch ./a.out; } < /dev/null 2> >(grep -v "attach 1")',
	'{ gdb -batch ./a.out; } < <(echo "bt") 2> >(grep -v "attach 1")',
	'cat <(echo "bt") | gdb -batch ./a.out',
	'cat /tmp/ok 2> >(grep -v "attach 1") | gdb -batch',
	'echo "bt" | tee /dev/null 2> >(grep -v "attach 1") | gdb -batch ./a.out',
	'env -S cat <(echo "bt") | gdb -batch ./a.out',
]

test('refuseProcessEnvDump catches ps environment flags and /proc/*/environ reads', () => {
	for (const cmd of REFUSED_COMMANDS) {
		assert.notEqual(refuseProcessEnvDump(cmd, rules, [work]), undefined, `expected refusal: ${cmd}`)
	}
	for (const cmd of ALLOWED_COMMANDS) {
		assert.equal(refuseProcessEnvDump(cmd, rules, [work]), undefined, `unexpected refusal: ${cmd}`)
	}
	assert.equal(refuseProcessEnvDump('cat /$DIR/README.md', rules, [work]), undefined)
	assert.equal(refuseProcessEnvDump('cat /$DIR/environ', rules, [work]), undefined)
	assert.equal(
		refuseProcessEnvDump(`find /tmp/../{foo,${Array.from({ length: 600 }, (_, i) => `x${i}`).join(',')}} -name '*.ts'`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(
			`cat /tmp/../{proc,${Array.from({ length: 600 }, (_, i) => `x${i}`).join(',')}}/cpuinfo`,
			rules,
			[work],
		),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`cd /work && find {proc,${Array.from({ length: 600 }, (_, i) => `x${i}`).join(',')}} -name '*.ts'`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`find /tmp/{..,${Array.from({ length: 600 }, (_, i) => `x${i}`).join(',')}} -name '*.ts'`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`find /tmp/{a/b,${Array.from({ length: 600 }, (_, i) => `x${i}`).join(',')}} -name '*.ts'`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(
			`find /tmp/a/{../../foo/bar,${Array.from({ length: 600 }, (_, i) => `x${i}`).join(',')}} -name '*.ts'`,
			rules,
			[work],
		),
		undefined,
	)
	assert.equal(refuseProcessEnvDump("echo /proc/1 | xargs -I{} sh -c 'cat \"$1/$FILE\"' _ {}", rules, [work]), undefined)
	assert.equal(refuseProcessEnvDump("echo src | xargs -I{} sh -c 'true | rg TODO \"$1\"' _ {}", rules, [work]), undefined)
	assert.equal(
		refuseProcessEnvDump(`cat /a/b/{proc,${Array.from({ length: 600 }, (_, i) => `x${i}`).join(',')}}/1/environ`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`cat /tmp/../{proc,${Array.from({ length: 600 }, (_, i) => `x${i}`).join(',')}}/1/status`, rules, [work]),
		undefined,
	)
	assert.equal(refuseProcessEnvDump('cat /tmp/{src/a,v{1..40}}', rules, [work]), undefined)
	assert.equal(refuseProcessEnvDump("find /tmp/{src/a,v{1..40}} -name '*.ts'", rules, [work]), undefined)
	assert.equal(refuseProcessEnvDump("find /tmp/{.,v{1..40}} -name '*.ts'", rules, [work]), undefined)
	assert.equal(
		refuseProcessEnvDump(`cat /tmp/{a/b,*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`cat /tmp/{.,*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`find /tmp/{a/b,*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}} -name '*.ts'`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`find /proc/sys/{,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}} -name ip_forward`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`rg ipv4 /proc/sys/{,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`, rules, [work]),
		undefined,
	)
	assert.equal(refuseProcessEnvDump("find /tmp/process{,{1..40}} -name '*.ts'", rules, [work]), undefined)
	assert.equal(
		refuseProcessEnvDump(`cd /proc/sys && find {.,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}} -name ip_forward`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`cat {.,*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`find {.,*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}} -name '*.ts'`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`cd /tmp && cat {.,*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`cat foo/{.,*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`cat /{.,*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`, rules, [work]),
		undefined,
	)
	assert.equal(
		refuseProcessEnvDump(`cd / && cat {.,*,${Array.from({ length: 520 }, (_, i) => `x${i}`).join(',')}}`, rules, [work]),
		undefined,
	)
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
	assert.notEqual(refuseProcessEnvDump(`echo ${'a'.repeat(70_000)}`, rules, [work]), undefined)
	for (const cmd of ALLOWED_COMMANDS) {
		assert.equal(checkCall('bash', { command: cmd }, [work], rules), undefined, `checkCall(bash) false positive: ${cmd}`)
	}
})

test('refuseProcessEnvDump catches ~/../../proc and relative traversal variants plus workdir /proc', () => {
	const twoSegRules = buildRules({ home: '/opt/alice' })
	assert.notEqual(refuseProcessEnvDump('cat ~/../../proc/1/environ', twoSegRules, ['/opt/alice/work']), undefined)
	assert.notEqual(refuseProcessEnvDump('xargs -a~/../../proc/1/environ echo', twoSegRules, ['/opt/alice/work']), undefined)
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

	const tDeepGroup0 = performance.now()
	assert.equal(refuseProcessEnvDump(`${'('.repeat(1000)}echo ok${')'.repeat(1000)}`, rules, [work]), undefined)
	assert.ok(performance.now() - tDeepGroup0 < 150, 'deeply nested groups took too long')

	const redos = `cat /proc/${'*'.repeat(400)}/root/proc/${'*'.repeat(400)}/task/${'*'.repeat(400)}/x`
	const tRedos0 = performance.now()
	refuseProcessEnvDump(redos, rules, [work])
	assert.ok(performance.now() - tRedos0 < 200, 'wildcard /proc segment took too long')

	const braceRedos = `cat /proc/${'{'.concat(','.repeat(10_000))}/environ`
	const tBrace0 = performance.now()
	refuseProcessEnvDump(braceRedos, rules, [work])
	assert.ok(performance.now() - tBrace0 < 200, 'unclosed brace /proc segment took too long')

	const emptyBraces = `cat /proc/${'{}'.repeat(20_000)},/environ`
	const tEmpty0 = performance.now()
	refuseProcessEnvDump(emptyBraces, rules, [work])
	assert.ok(performance.now() - tEmpty0 < 200, 'repeated empty braces took too long')

	const slashBraces = `cat /proc/${'{'.repeat(10_000)}${'/'.repeat(10_000)}${'}'.repeat(10_000)}/environ`
	const tSlash0 = performance.now()
	refuseProcessEnvDump(slashBraces, rules, [work])
	assert.ok(performance.now() - tSlash0 < 200, 'nested slash braces took too long')

	const nestedCommaBlowup = `cat /{${','.repeat(31)}}{${','.repeat(32_700)}}`
	const tBlowup0 = performance.now()
	refuseProcessEnvDump(nestedCommaBlowup, rules, [work])
	assert.ok(performance.now() - tBlowup0 < 200, 'nested comma brace expansion took too long')

	const traversalCommaBlowup = `cat /a/{..,${','.repeat(22_000)}}/../proc/1/environ`
	const tTraversal0 = performance.now()
	assert.notEqual(refuseProcessEnvDump(traversalCommaBlowup, rules, [work]), undefined)
	assert.ok(performance.now() - tTraversal0 < 200, 'traversal comma brace expansion took too long')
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
	for (const wd of ['/proc', '/proc/1', '/proc/self', '/proc/1/root']) {
		assert.notEqual(checkCall('working_directory', { path: wd }, [work], rules), undefined, `working_directory ${wd}`)
	}
	assert.equal(checkCall('working_directory', { path: '/proc/sys/net' }, [work], rules), undefined)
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

test('blockProcessEnv config option defaults true, validates boolean, and toggles checkCall', () => {
	assert.equal(parseConfig({}).blockProcessEnv, true)
	assert.equal(parseConfig({ blockProcessEnv: false }).blockProcessEnv, false)
	assert.throws(() => parseConfig({ blockProcessEnv: 'yes' }), /blockProcessEnv/)
	assert.throws(() => parseConfig({ blockProcessEnv: null }), /blockProcessEnv/)
	const off = { blockProcessEnv: false }
	assert.equal(checkCall('bash', { command: 'lldb -p 1' }, [work], rules, [], off), undefined)
	assert.equal(checkCall('bash', { command: 'ps -Eww' }, [work], rules, [], off), undefined)
	assert.equal(checkCall('bash', { command: 'cat /proc/1/environ' }, [work], rules, [], off), undefined)
	assert.equal(checkCall('read', { file_path: '/proc/1/environ' }, [work], rules, [], off), undefined)
	assert.equal(checkCall('grep', { path: '/proc/1', pattern: 'KEY' }, [work], rules, [], off), undefined)
	assert.equal(checkCall('working_directory', { path: '/proc/1' }, [work], rules, [], off), undefined)
	assert.equal(checkCall('bash', { command: 'echo ok', workdir: '/proc/1' }, [work], rules, [], off), undefined)
	assert.notEqual(checkCall('read', { file_path: '~/.secrets/x' }, [work], rules, [], off), undefined)
	assert.notEqual(checkCall('bash', { command: 'lldb -p 1' }, [work], rules, [], { blockProcessEnv: true }), undefined)
})

test('hasGdbAttach handles repeated /proc/ prefixes in linear time without backtracking', () => {
	const t0 = performance.now()
	assert.equal(refuseProcessEnvDump(`gdb -batch -ex '${'/proc/'.repeat(10_000)}'`, rules, [work]), undefined)
	assert.ok(performance.now() - t0 < 100, 'gdb repeated /proc/ scan took too long')
	assert.notEqual(refuseProcessEnvDump("gdb -batch -ex 'dump memory out /proc/1/mem 0 1'", rules, [work]), undefined)
	assert.equal(refuseProcessEnvDump("gdb -batch -ex 'echo /proc/mem'", rules, [work]), undefined)
})

test('preparsed commands fail closed on null and match direct parse parity across guards', () => {
	const route = parseDownloadRoute({ message: 'fetch it with `scanned-fetch get <url>`' })
	assert.ok(route !== undefined)
	assert.match(refuseProcessEnvDump('echo ok', rules, [work], null) ?? '', /too complex or large/)
	assert.match(refuseGuiAutomation('echo ok', rules, [work], null) ?? '', /too complex or large/)
	assert.match(refuseDownload('echo ok', route, rules, [work], undefined, [work], null)?.what ?? '', /too complex to read/)

	for (const cmd of [
		'echo ok',
		'{ echo /proc/1/environ; } | xargs cat',
		'osascript -e "tell application \\"System Events\\" to keystroke \\"x\\""',
		'curl -O https://example.com/file.tar.gz',
	]) {
		const preparsed = readCommands(cmd, rules, [work])
		assert.ok(preparsed !== undefined)
		assert.equal(refuseProcessEnvDump(cmd, rules, [work], preparsed), refuseProcessEnvDump(cmd, rules, [work]))
		assert.equal(refuseGuiAutomation(cmd, rules, [work], preparsed), refuseGuiAutomation(cmd, rules, [work]))
		assert.deepEqual(
			refuseDownload(cmd, route, rules, [work], undefined, [work], preparsed),
			refuseDownload(cmd, route, rules, [work], undefined, [work]),
		)
	}
})

test('fold ASCII fast path matches NFD case folding exhaustively', () => {
	for (let code = 0; code <= 127; code += 1) {
		const ch = String.fromCharCode(code)
		assert.equal(fold(ch), ch.normalize('NFD').toLowerCase().toUpperCase().toLowerCase())
	}
	assert.equal(fold('AbC_123/XyZ'), 'abc_123/xyz')
	assert.equal(fold('\u1e9e'), 'ss')
	assert.equal(fold('\u00df'), 'ss')
	assert.equal(fold('\u017f'), 's')
	assert.equal(fold('e\u0301'), fold('\u00e9'))
})
