#!/usr/bin/env node
/**
 * dsh-guarded: start DSH only when the guard is proven loadable, and stop it unless the guard reports active.
 *
 *   dsh-guarded [--timeout MS] -- <dsh> <dsh arguments...>
 *   dsh-guarded -- dsh --profile web --no-open
 *
 * 1. Preflight, before anything runs: the profile's composed config must hold an enabled dsh-hardening-kit row, and a
 *    guard mounted by path must exist and import. A missing, disabled or broken guard never reaches a model call.
 * 2. Boot watch: DSH's output must show "dsh-hardening-kit: active" within the timeout (default 30 s). A "did not
 *    activate" notice for the guard, a "FAILED CLOSED" line or the deadline stops DSH.
 * Exit code 78 means the guard was not proven; otherwise DSH's own exit code.
 */
import { spawn, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { findRows, parseRows, profileOf } from '../dump.ts'

const REFUSED = 78

function refuse(reason: string): never {
	console.error(`dsh-guarded: REFUSED: ${reason}`)
	process.exit(REFUSED)
}

const argv = process.argv.slice(2)
const split = argv.indexOf('--')
if (split < 0 || split === argv.length - 1) refuse('usage: dsh-guarded [--timeout MS] -- <dsh> <dsh arguments...>')
const own = argv.slice(0, split)
const [dsh, ...dshArgs] = argv.slice(split + 1) as [string, ...string[]]
const timeoutFlag = own.indexOf('--timeout')
const timeoutMs = timeoutFlag >= 0 ? Number(own[timeoutFlag + 1]) : 30_000
if (!Number.isInteger(timeoutMs) || timeoutMs < 1) refuse('--timeout needs a positive number of milliseconds')

// 1. Preflight
const profile = profileOf(dshArgs)
if (profile === undefined) refuse('the DSH command names no profile')
const dump = spawnSync(dsh, ['--profile', profile, '--dump-config'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
if (dump.status !== 0) refuse(`"${dsh} --profile ${profile} --dump-config" failed (${dump.status ?? dump.signal ?? dump.error?.message})`)
const guards = findRows(parseRows(dump.stdout), 'dsh-hardening-kit')
const enabled = guards.filter((row) => row.state === 'enabled')
if (guards.length === 0) refuse(`profile "${profile}" has no dsh-hardening-kit row`)
if (enabled.length === 0) refuse(`profile "${profile}" has dsh-hardening-kit switched off or conditional`)
for (const row of enabled) {
	if (!row.name.startsWith('/') && !row.name.startsWith('file:')) continue // installed as a package: DSH resolves it
	const path = row.name.startsWith('file:') ? fileURLToPath(row.name) : row.name
	if (!existsSync(path)) refuse(`the guard file is missing: ${path}`)
	try {
		const loaded = (await import(pathToFileURL(path).href)) as { apply?: unknown }
		if (typeof loaded.apply !== 'function') refuse(`the guard file exports no apply function: ${path}`)
	} catch (error) {
		refuse(`the guard file does not load: ${path} (${error instanceof Error ? error.message : String(error)})`)
	}
}

// 2. Boot watch
const child = spawn(dsh, dshArgs, { stdio: ['inherit', 'pipe', 'pipe'] })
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
