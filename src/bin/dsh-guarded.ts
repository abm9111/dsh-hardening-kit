#!/usr/bin/env node
/**
 * dsh-guarded: start DSH only when the guard is proven loadable, and stop it unless the guard reports active.
 *
 *   dsh-guarded [--timeout MS] [--sandbox [--srt PATH] [--allow-write DIR]... [--allow-domain HOST]... [--allow-local-binding]] -- <dsh> <args...>
 *   dsh-guarded -- dsh --profile web --no-open
 *   dsh-guarded --sandbox --allow-write ~/code --allow-domain api.deepseek.com -- dsh --profile headless "task"
 *   dsh-guarded --sandbox --allow-local-binding --allow-write ~/code -- dsh --profile web --no-open
 *
 * 1. Preflight, before anything runs: the profile's composed config must hold an enabled dsh-hardening-kit row, and a
 *    guard mounted by path must exist and import. A missing, disabled or broken guard never reaches a model call.
 * 2. Boot watch: DSH's output must show "dsh-hardening-kit: active" within the timeout (default 30 s). A "did not
 *    activate" notice for the guard, a "FAILED CLOSED" line or the deadline stops DSH.
 * 3. With --sandbox, DSH runs under Anthropic's sandbox-runtime (`srt`, installed separately), with settings built from
 *    the kit's deny lists (src/sandbox.ts): commands and every child process are then kept out of the stores at the OS
 *    level, writes are limited to DSH's home, temp folders and --allow-write folders, the guard's own files and DSH's
 *    profiles are read-only, and the network reaches only --allow-domain hosts. Use a preset with
 *    `sandbox: danger-full-access` and `approval: ask`: macOS refuses DSH's own nested sandbox.
 *    --allow-local-binding lets DSH listen (the web profile) and reach a model server on loopback, but opens every
 *    loopback port to every process, including any local forward proxy, so commands can send data out through one.
 * Exit code 78 means the guard was not proven; otherwise DSH's own exit code.
 */
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { findRows, parseRows, profileOf } from '../dump.ts'
import { buildSrtSettings } from '../sandbox.ts'

const REFUSED = 78

function refuse(reason: string): never {
	console.error(`dsh-guarded: REFUSED: ${reason}`)
	process.exit(REFUSED)
}

const USAGE = 'usage: dsh-guarded [--timeout MS] [--sandbox [--srt PATH] [--allow-write DIR]... [--allow-domain HOST]... [--allow-local-binding]] -- <dsh> <args...>'
const argv = process.argv.slice(2)
const split = argv.indexOf('--')
if (split < 0 || split === argv.length - 1) refuse(USAGE)
const own = argv.slice(0, split)
const [dsh, ...dshArgs] = argv.slice(split + 1) as [string, ...string[]]
let timeoutMs = 30_000
let sandbox = false
let srt = 'srt'
const allowWrite: string[] = []
const allowDomains: string[] = []
let allowLocalBinding = false
for (let i = 0; i < own.length; i++) {
	const flag = own[i]
	const value = (): string => { const next = own[++i]; if (next === undefined || next.startsWith('--')) refuse(`${flag} needs a value`); return next }
	if (flag === '--timeout') timeoutMs = Number(value())
	else if (flag === '--sandbox') sandbox = true
	else if (flag === '--srt') srt = value()
	else if (flag === '--allow-write') allowWrite.push(value().replace(/^~(?=\/|$)/, homedir()))
	else if (flag === '--allow-domain') allowDomains.push(value())
	else if (flag === '--allow-local-binding') allowLocalBinding = true
	else refuse(`unknown option ${flag}; ${USAGE}`)
}
if (!Number.isInteger(timeoutMs) || timeoutMs < 1) refuse('--timeout needs a positive number of milliseconds')
if (!sandbox && (allowWrite.length > 0 || allowDomains.length > 0 || allowLocalBinding || srt !== 'srt')) {
	refuse('--srt, --allow-write, --allow-domain and --allow-local-binding need --sandbox')
}

// 1. Preflight
const profile = profileOf(dshArgs)
if (profile === undefined) refuse('the DSH command names no profile')
const dump = spawnSync(dsh, ['--profile', profile, '--dump-config'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 120_000 })
if (dump.status !== 0) refuse(`"${dsh} --profile ${profile} --dump-config" failed (${dump.status ?? dump.signal ?? dump.error?.message})`)
const guards = findRows(parseRows(dump.stdout), 'dsh-hardening-kit')
const enabled = guards.filter((row) => row.state === 'enabled')
if (guards.length === 0) refuse(`profile "${profile}" has no dsh-hardening-kit row`)
if (enabled.length === 0) refuse(`profile "${profile}" has dsh-hardening-kit switched off or conditional`)
for (const row of enabled) {
	if (!row.name.startsWith('/') && !row.name.startsWith('file:')) continue // installed as a package: DSH resolves it
	const path = row.name.startsWith('file:') ? fileURLToPath(row.name) : row.name
	if (!existsSync(path)) refuse(`the guard file is missing: ${path}`)
	// A path that merely contains the kit's name proves nothing: the mounted file must be the one beside this launcher.
	const own = realpathSync(fileURLToPath(new URL('../index.js', import.meta.url)))
	if (realpathSync(path) !== own) refuse(`the profile mounts ${path}, which is not this launcher's kit (${own})`)
	try {
		const loaded = (await import(pathToFileURL(path).href)) as { apply?: unknown }
		if (typeof loaded.apply !== 'function') refuse(`the guard file exports no apply function: ${path}`)
	} catch (error) {
		refuse(`the guard file does not load: ${path} (${error instanceof Error ? error.message : String(error)})`)
	}
}

// 3. The OS sandbox (optional): settings from the kit's deny lists, then DSH runs as srt's child.
let command = dsh
let commandArgs = dshArgs
// Only this launcher may say DSH is sandboxed: an inherited value would make the guard and harden-check report a fence
// that is not there.
let env: NodeJS.ProcessEnv = { ...process.env }
delete env['DSH_HARDENING_SANDBOX']
if (sandbox) {
	const version = spawnSync(srt, ['--version'], { encoding: 'utf8', timeout: 30_000 })
	if (version.status !== 0) refuse(`--sandbox needs sandbox-runtime: "${srt} --version" failed (${version.status ?? version.error?.message}); install it with "npm install -g @anthropic-ai/sandbox-runtime" or pass --srt`)
	const dshHome = process.env['DSH_HOME'] ?? join(homedir(), '.dsh')
	// On Linux srt cannot mark a file that does not exist read-only without also making it unreadable, and DSH reads
	// $DSH_HOME/cordis.patch.yml at boot (EACCES there stops DSH). An empty list there means "no patches", as before.
	const homePatch = join(dshHome, 'cordis.patch.yml')
	if (process.platform === 'linux' && !existsSync(homePatch)) {
		try {
			writeFileSync(homePatch, '[]\n', { mode: 0o600, flag: 'wx' })
			console.error(`dsh-guarded: sandbox: created ${homePatch} (an empty list) so the sandbox can make it read-only`)
		} catch (error) {
			refuse(`--sandbox on Linux needs ${homePatch} to exist and could not create it (${error instanceof Error ? error.message : String(error)})`)
		}
	}
	const settings = buildSrtSettings({
		home: homedir(), dshHome, kitRoot: fileURLToPath(new URL('../..', import.meta.url)), cwd: process.cwd(),
		guardTraces: !enabled.some((row) => row.text.includes('guardTraces: false')), extraRoots: [], allow: [], allowWrite, allowDomains,
		allowLocalBinding,
	})
	const settingsDir = mkdtempSync(join(tmpdir(), 'dsh-guarded-'))
	process.on('exit', () => rmSync(settingsDir, { recursive: true, force: true }))
	const file = join(settingsDir, 'srt-settings.json')
	writeFileSync(file, JSON.stringify(settings, null, 2) + '\n', { mode: 0o600 })
	command = srt
	commandArgs = ['--settings', file, '--', dsh, ...dshArgs]
	// Node's fetch uses srt's proxy only when asked; DSH_HARDENING_SANDBOX tells the guard (and harden-check) it is fenced.
	env = { ...process.env, NODE_USE_ENV_PROXY: '1', DSH_HARDENING_SANDBOX: allowLocalBinding ? 'srt-open-loopback' : 'srt' }
	console.error(`dsh-guarded: sandbox: srt ${version.stdout.trim()}, ${settings.filesystem.denyRead.length} read-denied paths, writes to ${settings.filesystem.allowWrite.length} folders, ${allowDomains.length} allowed domains, local binding ${allowLocalBinding ? 'ON' : 'off'} (settings ${file})`)
	if (allowLocalBinding) console.error('dsh-guarded: sandbox: WARNING: local binding opens every loopback port, so commands can send data out through any local forward proxy; the network is not fenced')
}

// 2. Boot watch
const child = spawn(command, commandArgs, { stdio: ['inherit', 'pipe', 'pipe'], env })
let seen = ''
let active = false
let stopped: string | undefined
const stop = (reason: string): void => {
	if (stopped !== undefined) return
	stopped = reason
	console.error(`dsh-guarded: STOPPING DSH: ${reason}`)
	child.kill('SIGTERM')
	setTimeout(() => child.kill('SIGKILL'), 3000).unref()
}
const deadline = setTimeout(() => { if (!active) stop(`the guard did not report active within ${timeoutMs} ms`) }, timeoutMs)
const watch = (chunk: Buffer, out: NodeJS.WriteStream): void => {
	out.write(chunk)
	if (active || stopped !== undefined) return
	seen = (seen + chunk.toString('utf8')).slice(-16_384)
	if (seen.includes('dsh-hardening-kit: FAILED CLOSED')) stop('the guard failed closed')
	else if (/did not activate[\s\S]{0,4000}dsh-hardening-kit/.test(seen)) stop('DSH reported that the guard did not activate')
	else if (seen.includes('dsh-hardening-kit: active')) { active = true; clearTimeout(deadline); seen = '' }
}
child.stdout.on('data', (chunk: Buffer) => watch(chunk, process.stdout))
child.stderr.on('data', (chunk: Buffer) => watch(chunk, process.stderr))
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(signal, () => child.kill(signal))
child.on('error', (error) => refuse(`DSH could not be started (${error.message})`))
child.on('exit', (code, signal) => {
	clearTimeout(deadline)
	if (stopped !== undefined) process.exit(REFUSED)
	if (!active) { console.error('dsh-guarded: DSH ended without the guard ever reporting active'); process.exit(REFUSED) }
	process.exit(code ?? (signal === null ? 0 : 1))
})
