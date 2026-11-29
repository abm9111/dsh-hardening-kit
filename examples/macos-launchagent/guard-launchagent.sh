#!/bin/zsh -f
# guard-launchagent.sh: make a LaunchAgent that runs `dsh ... --profile <name>` start DSH through dsh-guarded, and set
# DSH_TELEMETRY_DISABLED.
#
# Run it yourself: it edits a LaunchAgent and restarts DSH (open DSH sessions end; DSH web makes a new sign-in link).
#
#   DSH_WEB_LABEL=<label> guard-launchagent.sh            switch: check first, back the plist up, change it, restart,
#                                                          verify; restore on failure
#   DSH_WEB_LABEL=<label> guard-launchagent.sh --dry-run  show the change and run the checks; change nothing
#   DSH_WEB_LABEL=<label> guard-launchagent.sh --undo     put the newest backup back and restart
#
# <label> is the LaunchAgent's Label, the file name of ~/Library/LaunchAgents/<label>.plist without .plist.
#
# After the switch DSH web starts only when the secret guard is proven loadable, and is stopped unless the guard
# reports active within 30 s. A refused start exits 78; launchd then retries every ThrottleInterval seconds, and every
# retry is refused the same way until the guard is fixed (see the DSH web log for the "dsh-guarded: REFUSED" reason).
set -u
LABEL=${DSH_WEB_LABEL:?set DSH_WEB_LABEL to the LaunchAgent label, e.g. DSH_WEB_LABEL=com.example.dsh-web}
PLIST=$HOME/Library/LaunchAgents/$LABEL.plist
KIT=${0:A:h:h:h}
LAUNCHER=$KIT/lib/bin/dsh-guarded.js
CHECK=$KIT/lib/bin/harden-check.js
DOMAIN=gui/$(id -u)
MODE=${1:-switch}

die() { print -u2 "guard-dsh-web: $*"; exit 1 }
field() { /usr/bin/python3 -I -c 'import plistlib,sys,json; d=plistlib.load(open(sys.argv[1],"rb")); v=d
for k in sys.argv[2].split("."): v=v.get(k) if isinstance(v,dict) else None
print("\n".join(v) if isinstance(v,list) else ("" if v is None else v))' "$PLIST" "$1" }
reload() {
	/bin/launchctl bootout $DOMAIN/$LABEL 2>/dev/null
	for i in {1..20}; do /bin/launchctl print $DOMAIN/$LABEL >/dev/null 2>&1 || break; sleep 0.5; done
	/bin/launchctl bootstrap $DOMAIN $PLIST || return 1
}

[[ -f $PLIST ]] || die "no LaunchAgent at $PLIST"
/usr/bin/plutil -lint -s $PLIST || die "the plist does not parse"

if [[ $MODE == --undo ]]; then
	backups=($PLIST.before-guarded-*(N))
	(( $#backups )) || die "no backup found beside the plist"
	/bin/cp -p $backups[-1] $PLIST && reload || die "could not restore $backups[-1]"
	print "restored $backups[-1]:t and restarted $LABEL (plain dsh again)"
	exit 0
fi
[[ $MODE == switch || $MODE == --dry-run ]] || die "usage: $0 [--dry-run | --undo]"

args=("${(@f)$(field ProgramArguments)}")
(( $#args )) || die "the plist has no ProgramArguments"
if (( ${args[(I)*dsh-guarded.js]} )); then
	sep=${args[(i)--]}
	(( sep <= $#args )) || die "the plist already names dsh-guarded but has no -- separator"
	args=("${(@)args[sep+1,-1]}")
	already=1
else
	already=0
fi
DSH=$args[1]
[[ -x $DSH ]] || die "the DSH launcher in the plist is not executable: $DSH"
at=${args[(i)--profile]}
profile=${args[at+1]:-}
[[ -n $profile ]] || die "the plist's DSH command names no --profile"
launch_path=$(field EnvironmentVariables.PATH)
NODE=$(PATH=${launch_path:-/usr/bin:/bin} command -v node) || die "no node on the LaunchAgent's PATH (${launch_path:-unset})"
[[ $NODE == /* ]] || die "node did not resolve to an absolute path: $NODE"
[[ -f $LAUNCHER && -f $CHECK ]] || die "the kit is not built: run 'npm run build' in $KIT"
new=($NODE $LAUNCHER -- "${(@)args}")

print "LaunchAgent: $PLIST"
print "now starts:  ${(j: :)${(@f)$(field ProgramArguments)}}" | sed -E 's/(--trusted-host) [^ ]+/\1 <host>/'
print "will start:  ${(j: :)new}" | sed -E 's/(--trusted-host) [^ ]+/\1 <host>/'
print "will set:    DSH_TELEMETRY_DISABLED=1 (DSH's own telemetry kill switch)"
print "\nchecking this machine first (harden-check, with the planted-key canary):"
$NODE $CHECK --dsh $DSH --profile $profile || die "harden-check reports failures; nothing was changed"
[[ $MODE == --dry-run ]] && { print "\ndry run: nothing was changed"; exit 0 }
(( already )) && [[ $(field EnvironmentVariables.DSH_TELEMETRY_DISABLED) == 1 ]] && { print "\nalready switched: nothing to do"; exit 0 }

backup=$PLIST.before-guarded-$(date +%Y%m%d-%H%M%S)
/bin/cp -p $PLIST $backup || die "could not back the plist up"
/usr/bin/python3 -I -c 'import plistlib,sys,os
p=sys.argv[1]; d=plistlib.load(open(p,"rb"))
d["ProgramArguments"]=sys.argv[2:]
d.setdefault("EnvironmentVariables",{})["DSH_TELEMETRY_DISABLED"]="1"
tmp=p+".tmp"; plistlib.dump(d,open(tmp,"wb")); os.replace(tmp,p)' $PLIST "${(@)new}" || die "could not write the plist (backup: $backup)"
/usr/bin/plutil -lint -s $PLIST || { /bin/cp -p $backup $PLIST; die "the new plist did not parse; the backup was restored" }

log=$(field StandardErrorPath)
before=$([[ -f $log ]] && wc -l < $log || print 0)
ok=0
if reload; then
	for i in {1..60}; do
		# Both lines: the guard is active AND DSH has opened its port (the listener check below needs the port).
		new=$(tail -n +$((before + 1)) $log 2>/dev/null)
		[[ $new == *"dsh-hardening-kit: active"* && $new == *"dsh web: http"* ]] && { ok=1; break }
		sleep 1
	done
fi
if (( ok )) && $NODE $CHECK --dsh $DSH --profile $profile --no-canary; then
	print "\nswitched: $LABEL now starts DSH through dsh-guarded. Backup: $backup:t"
	print "undo with: $0 --undo"
else
	print -u2 "\nthe guarded start was not proven; restoring the previous LaunchAgent"
	tail -n +$((before + 1)) $log 2>/dev/null | grep -E "dsh-guarded|dsh-hardening-kit" | tail -5 >&2
	/bin/cp -p $backup $PLIST && reload
	die "restored $backup:t; DSH web runs as before"
fi
