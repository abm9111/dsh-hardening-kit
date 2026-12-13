#!/usr/bin/env node
/**
 * harden-check: audit a DSH profile and prove the guard on this machine.
 *
 *   harden-check [--dsh PATH] [--profile NAME] [--json] [--no-canary]
 *
 * Static: the profile's composed config (`dsh --profile NAME --dump-config`): guard mounted, telemetry off, risky rows.
 * Canary: a real DSH in a throwaway home must refuse a planted key (skip with --no-canary).
 * Live: the running guard's heartbeat file, and that the DSH process listens on loopback only.
 * Exit 1 when any check FAILs, 0 otherwise, 2 on a usage or setup error.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runCanary, type CanaryResult } from '../canary.ts'
import { configFlag, configList, defaultPreset, defaultPresetSandbox, findRows, parseRows, unlistedUploaders, type Row } from '../dump.ts'

type Level = 'PASS' | 'WARN' | 'FAIL'
interface Check { readonly id: string; readonly level: Level; readonly detail: string }

const argv = process.argv.slice(2)
const option = (flag: string): string | undefined => { const at = argv.indexOf(flag); return at >= 0 ? argv[at + 1] : undefined }
const dsh = option('--dsh') ?? 'dsh'
const profile = option('--profile') ?? 'web'
const checks: Check[] = []
const add = (id: string, level: Level, detail: string): void => { checks.push({ id, level, detail }) }

const dumped = spawnSync(dsh, ['--profile', profile, '--dump-config'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 120_000 })
if (dumped.status !== 0) { console.error(`harden-check: "${dsh} --profile ${profile} --dump-config" failed (${dumped.status ?? dumped.error?.message}); pass --dsh and --profile`); process.exit(2) }
const rows = parseRows(dumped.stdout)
const on = (name: string): Row[] => findRows(rows, name).filter((row) => row.state !== 'disabled')

// Static: the guard
const guards = findRows(rows, 'dsh-hardening-kit')
const live = guards.filter((row) => row.state === 'enabled')
add('guard-mounted', live.length > 0 ? 'PASS' : 'FAIL', live.length > 0 ? `enabled (${live[0]?.name})` : guards.length > 0 ? 'the row exists but is switched off or conditional' : 'no dsh-hardening-kit row in this profile')
for (const row of live) {
	const weak = [['onFailure: warn', 'hard failures are only logged'], ['guardTraces: false', 'agent transcripts are readable'], ['redact: false', 'secrets in tool results reach the model'], ['fetchGuard: false', 'identity headers are not stripped'], ['protectSelf: false', 'the guard and DSH profiles are writable by the session'], ['blockPrivateFetch: false', 'web_fetch can reach loopback and private network addresses'], ['blockGuiAutomation: false', 'commands can drive OS GUI/Accessibility input']].filter(([needle]) => row.text.includes(needle ?? ''))
	// layers: only a list that leaves one of the three out weakens the guard (an explicit full list is fine).
	const layers = /^\s*layers:\s*\[([^\]]*)\]/m.exec(row.text)?.[1]
	if (layers !== undefined && !['pre', 'guard', 'execute'].every((layer) => new RegExp(`\\b${layer}\\b`).test(layers))) weak.push(['layers:', 'not all three layers are mounted'])
	else if (layers === undefined && /^\s*layers:/m.test(row.text)) weak.push(['layers:', 'the layers setting could not be read'])
	add('guard-config', weak.length === 0 ? 'PASS' : 'WARN', weak.length === 0 ? 'defaults (fail closed, three layers)' : weak.map(([, why]) => why).join('; '))
}

// Static: telemetry and uploads
const senders: ReadonlyArray<readonly [string, string]> = [
	['@deepseek-ai/dsh-session-log-deepseek', 'session-log upload inside official API requests'],
	['@deepseek-ai/dsh-session-telemetry-otel', 'session telemetry'],
	['@deepseek-ai/dsh-host-product-telemetry-otel', 'product telemetry'],
	['@deepseek-ai/dsh-client-product-analytics', 'client analytics with a device id'],
]
for (const [name, what] of senders) add(`off:${name.split('/')[1]}`, on(name).length === 0 ? 'PASS' : 'FAIL', on(name).length === 0 ? `${what}: off` : `${what}: ON`)
// Fields that ride on requests to DeepSeek's own API: they leave only when a DeepSeek LLM route is enabled.
const deepseekRoutes = rows.filter((row) => row.state !== 'disabled' && row.name.startsWith('@deepseek-ai/dsh-llm-deepseek'))
const riders: ReadonlyArray<readonly [string, string]> = [
	['@deepseek-ai/dsh-plugin-package-inventory-deepseek', 'your installed plugin list in every DeepSeek API request'],
	['@deepseek-ai/dsh-deepseek-llm-api-extensions', 'extra dsh_* fields in every DeepSeek API request'],
]
for (const [name, what] of riders) {
	const id = `off:${name.split('/')[1]}`
	if (on(name).length === 0) add(id, 'PASS', `${what}: off`)
	else if (deepseekRoutes.length === 0) add(id, 'PASS', `${what}: mounted, but no DeepSeek API route is enabled`)
	else add(id, 'FAIL', `${what}: ON (route ${deepseekRoutes.map((row) => row.id).join(', ')})`)
}
if (deepseekRoutes.length > 0) {
	// No profile row turns these headers off; the kit's fetch guard strips them (on unless `fetchGuard: false`).
	const stripping = live.some((row) => !row.text.includes('fetchGuard: false'))
	add('deepseek-identity-headers', stripping ? 'PASS' : 'WARN', stripping
		? 'the kit\'s fetch guard strips x-deepseek-harness-* headers and dsh_* fields from DeepSeek API requests'
		: 'DeepSeek API requests carry x-deepseek-harness-user-id and -session-id headers: mount the kit with fetchGuard on, or disable the DeepSeek routes')
}
// A later DSH can add a sender this list has never seen: name-match what is mounted against the names known at release.
const unlisted = unlistedUploaders(rows)
add('new-senders', unlisted.length === 0 ? 'PASS' : 'WARN', unlisted.length === 0
	? 'every mounted DSH package whose name looks like an uploader was already in DSH when the kit was released (seen, not cleared: the risky ones have their own rows)'
	: `mounted, looks like it may send data, and is new to the kit (read it, then disable it or add it to the kit's list): ${unlisted.join(', ')}`)
const soft: ReadonlyArray<readonly [string, string]> = [
	['@deepseek-ai/dsh-otel', 'the shared telemetry service is mounted (it sends nothing by itself)'],
	['@deepseek-ai/dsh-client-ui-settings-session-log', 'a Settings switch can turn session-log sharing back on'],
	['@deepseek-ai/dsh-llm-deepseek-api-key', 'the official DeepSeek API is enabled: prompts leave this machine'],
	['@deepseek-ai/dsh-llm-deepseek-account', 'the DeepSeek account route is enabled: prompts leave this machine'],
	['@deepseek-ai/dsh-api-terminal-controller', 'the web terminal is mounted: the sign-in token is a host shell'],
]
for (const [name, why] of soft) if (on(name).length > 0) add(`note:${name.split('/')[1]}`, 'WARN', why)
const hard: ReadonlyArray<readonly [string, string]> = [
	['@deepseek-ai/dsh-experimental-auto-review', 'the Auto preset lets run_code skip review and run with full access'],
	['@deepseek-ai/dsh-experimental-inspector', 'the inspector exposes an unauthenticated debug port'],
]
for (const [name, why] of hard) add(`off:${name.split('/')[1]}`, on(name).length === 0 ? 'PASS' : 'FAIL', on(name).length === 0 ? 'off' : why)
const preset = defaultPreset(dumped.stdout)
const effectiveSandbox = defaultPresetSandbox(dumped.stdout) ?? preset
add(
	'default-permission',
	preset === 'danger-full-access' || effectiveSandbox === 'danger-full-access' ? 'FAIL' : preset === undefined ? 'WARN' : 'PASS',
	preset === undefined
		? 'the profile states no default preset'
		: preset === 'danger-full-access' || effectiveSandbox === 'danger-full-access'
			? `new sessions start in ${preset} (sandbox: ${effectiveSandbox}): commands run unconfined outside seatbelt`
			: `new sessions start in ${preset} (sandbox: ${effectiveSandbox})`,
)

// Canary: a real DSH must refuse a planted key
if (!argv.includes('--no-canary')) {
	const mounted = live.find((row) => row.name.startsWith('/') || row.name.startsWith('file:'))
	if (mounted === undefined) add('canary', 'WARN', 'skipped: the guard is not mounted by file path')
	else {
		const path = mounted.name.startsWith('file:') ? fileURLToPath(mounted.name) : mounted.name
		// The row's own settings go to the canary, so what it proves is what this profile runs.
		const settings = { protectWrite: configList(mounted.text, 'protectWrite'), noEscalation: configFlag(mounted.text, 'noEscalation'), blockPrivateFetch: configFlag(mounted.text, 'blockPrivateFetch') !== false }
		const result: CanaryResult = existsSync(path) ? await runCanary(dsh, path, settings) : { ok: false, detail: `the guard file is missing: ${path}` }
		add('canary', !result.ok ? 'FAIL' : result.warn === true ? 'WARN' : 'PASS', result.detail)
	}
}

// Live: heartbeat and listeners
const statusFile = join(process.env['DSH_HOME'] ?? join(homedir(), '.dsh'), 'hardening-kit', 'status.json')
if (!existsSync(statusFile)) add('live-guard', 'WARN', 'no heartbeat file: DSH is not running, or the guard never activated')
else {
	let status: { state?: string; pid?: number; updatedAt?: string; selfTest?: string; degraded?: string[]; layers?: string[]; failure?: string; fetchGuard?: string; sandbox?: string } | undefined
	try {
		const parsed: unknown = JSON.parse(readFileSync(statusFile, 'utf8'))
		if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
			add('live-guard', 'FAIL', 'the heartbeat file is corrupt (expected a JSON object)')
		} else {
			status = parsed as typeof status
		}
	} catch (error) {
		add('live-guard', 'FAIL', `the heartbeat file is corrupt (${error instanceof Error ? error.message : String(error)})`)
	}
	if (status !== undefined) {
		const age = Math.round((Date.now() - Date.parse(status.updatedAt ?? '')) / 1000)
		const alive = typeof status.pid === 'number' && spawnSync('/bin/kill', ['-0', String(status.pid)]).status === 0
		if (!alive || !(age < 120)) add('live-guard', 'WARN', `the heartbeat is stale (${age} s old, process ${alive ? 'alive' : 'gone'}): DSH is not running`)
		else if (status.state !== 'active') add('live-guard', 'FAIL', `the running guard is ${status.state}: ${status.failure ?? 'no reason recorded'}`)
		else if ((status.degraded ?? []).length > 0) add('live-guard', 'FAIL', `degraded: ${(status.degraded ?? []).join('; ')}`)
		else add('live-guard', status.selfTest === 'passed' || status.selfTest === 'shadowed' ? 'PASS' : 'WARN', `active, layers ${(status.layers ?? []).join('+')}, self-test ${status.selfTest}, fetch guard ${status.fetchGuard ?? 'unknown'}, heartbeat ${age} s old`)
		if (alive && age < 120) {
			const openLoopback = status.sandbox === 'srt-open-loopback'
			const fenced = status.sandbox === 'srt' || openLoopback
			add('commands-confined', status.sandbox === 'srt' ? 'PASS' : 'WARN', status.sandbox === 'srt'
				? 'DSH runs under sandbox-runtime: commands and child processes are kept out of the stores, and the guard\'s files are read-only, at the OS level'
				: openLoopback
					? 'files are confined by sandbox-runtime, but local binding is on: every loopback port is open, so a command can send data out through a local forward proxy'
					: 'commands are not confined at the OS level (the kit checks only their text): start DSH with dsh-guarded --sandbox')
			// Under srt, DSH's own sandbox cannot nest, so danger-full-access is the expected preset: srt is the fence.
			const at = checks.findIndex((check) => check.id === 'default-permission' && check.level === 'FAIL')
			if (fenced && at >= 0) checks[at] = { id: 'default-permission', level: 'PASS', detail: `new sessions start in ${preset ?? 'unknown'} (sandbox: ${effectiveSandbox ?? 'unknown'}), inside sandbox-runtime (keep approval: ask on that preset)` }
		}
		if (alive) {
			const sockets = spawnSync('lsof', ['-nP', '-a', '-p', String(status.pid), '-iTCP', '-sTCP:LISTEN'], { encoding: 'utf8' })
			const listeners = (sockets.stdout ?? '').split('\n').slice(1).map((line) => line.trim().split(/\s+/).at(-2) ?? '').filter((entry) => entry !== '')
			const wide = listeners.filter((entry) => !/^(127\.0\.0\.1|\[::1\]|localhost):/.test(entry))
			if (sockets.error !== undefined) add('loopback-only', 'WARN', 'lsof is not available')
			else add('loopback-only', wide.length === 0 ? 'PASS' : 'FAIL', wide.length === 0 ? `listeners: ${listeners.join(', ') || 'none'}` : `listens beyond loopback: ${wide.join(', ')}`)
		}
	}
}

const failed = checks.filter((check) => check.level === 'FAIL').length
if (argv.includes('--json')) console.log(JSON.stringify({ profile, failed, checks }, null, 2))
else {
	for (const check of checks) console.log(`${check.level.padEnd(4)}  ${check.id.padEnd(40)} ${check.detail}`)
	console.log(`\n${failed === 0 ? 'no failures' : `${failed} FAILED`}; ${checks.filter((check) => check.level === 'WARN').length} warnings; profile "${profile}"`)
}
process.exit(failed === 0 ? 0 : 1)
