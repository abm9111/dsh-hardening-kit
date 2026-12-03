import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
	apply,
	installNetfence,
	parseConfig,
	resolveNetfence,
	type GuardContext,
	type GuardStatus,
	type SubprocessServiceLike,
	type SubprocessSpawnSpec,
	type ToolGuard,
} from '../src/index.ts'

const REAL_NETFENCE_RUNNER = join(import.meta.dirname, '..', '..', 'dsh-estate-memory', 'deploy', 'dsh-netfence-runner')

function makeFakeRunner(dir: string, name = 'fake-runner'): string {
	const path = join(dir, name)
	writeFileSync(path, '#!/bin/sh\nexit 0\n', { mode: 0o755 })
	return path
}

function makeFakeContext(
	opts: { withSubprocess?: boolean } = {},
): {
	ctx: GuardContext
	spawned: SubprocessSpawnSpec[]
	terminals: SubprocessSpawnSpec[]
	cleanups: Array<() => void>
} {
	const spawned: SubprocessSpawnSpec[] = []
	const terminals: SubprocessSpawnSpec[] = []
	const cleanups: Array<() => void> = []
	const subprocess: SubprocessServiceLike = {
		spawn(spec: SubprocessSpawnSpec): unknown {
			spawned.push(spec)
			return { ok: true, argv: spec.argv }
		},
		async spawnTerminal(spec: SubprocessSpawnSpec): Promise<unknown> {
			terminals.push(spec)
			return { terminal: true, argv: spec.argv }
		},
	}
	const tools = {
		guard(): void {},
		checkGuards(): undefined {
			return undefined
		},
	}
	const workingDirectory = {
		async ensure(): Promise<string> {
			return '/tmp'
		},
	}
	const ctx: GuardContext = {
		inject(services: readonly string[], callback: (inner: GuardContext) => void): void {
			if (services.includes('tools')) callback({ ...ctx, tools })
			if (services.includes('workingDirectory')) callback({ ...ctx, workingDirectory })
			if (services.includes('subprocess') && opts.withSubprocess !== false) callback({ ...ctx, subprocess })
		},
		effect(setup: () => () => void): void {
			cleanups.push(setup())
		},
		on(): void {},
	}
	return { ctx, spawned, terminals, cleanups }
}

test('netfence: parseConfig validates structure, types, absolute paths and disallowed "--"', () => {
	const base = realpathSync(mkdtempSync(join(tmpdir(), 'dsh-hk-nf-')))
	try {
		const runner = makeFakeRunner(base)
		assert.equal(parseConfig(undefined).netfence, undefined)
		assert.equal(parseConfig({}).netfence, undefined)
		assert.throws(() => parseConfig({ netfence: null }), /has no value/)
		assert.throws(() => parseConfig({ netfence: 'yes' }), /netfence must be a mapping/)
		assert.throws(() => parseConfig({ netfence: { runner, unknown: 1 } }), /unknown netfence key "unknown"/)
		assert.throws(() => parseConfig({ netfence: { runner, args: null } }), /has no value/)
		assert.throws(() => parseConfig({ netfence: {} }), /netfence\.runner must be an absolute path/)
		assert.throws(() => parseConfig({ netfence: { runner: 'dsh-netfence-runner' } }), /netfence\.runner must be an absolute path/)
		assert.throws(() => parseConfig({ netfence: { runner, args: ['--allow-port', '--'] } }), /must not include "--"/)
		assert.throws(() => parseConfig({ netfence: { runner, args: [''] } }), /non-empty strings/)
		assert.throws(() => parseConfig({ netfence: { runner, skipRunners: ['relative'] } }), /absolute paths/)

		const parsed = parseConfig({ netfence: { runner, args: ['--allow-socket', '/tmp/a.sock'] } }).netfence
		assert.deepEqual(parsed, {
			runner,
			args: ['--allow-socket', '/tmp/a.sock'],
			skipRunners: ['/usr/bin/sandbox-exec'],
		})
	} finally {
		rmSync(base, { recursive: true, force: true })
	}
})

test('netfence: apply() fails closed on missing/non-executable runner or missing subprocess service', async () => {
	const base = realpathSync(mkdtempSync(join(tmpdir(), 'dsh-hk-nffail-')))
	const statusDir = join(base, 'status')
	try {
		const nonExec = join(base, 'nonexec')
		writeFileSync(nonExec, '#!/bin/sh\n', { mode: 0o644 })
		chmodSync(nonExec, 0o644)

		const { ctx } = makeFakeContext()
		assert.throws(() => {
			apply(ctx, { home: base, statusDir, fetchGuard: false, redact: false, netfence: { runner: join(base, 'missing') } })
		}, /unreadable/)
		assert.throws(() => {
			apply(ctx, { home: base, statusDir, fetchGuard: false, redact: false, netfence: { runner: nonExec } })
		}, /not executable/)

		const runner = makeFakeRunner(base)
		const missingSub = makeFakeContext({ withSubprocess: false })
		const failures: string[] = []
		apply(
			missingSub.ctx,
			{ home: base, statusDir, fetchGuard: false, redact: false, armTimeoutMs: 40, netfence: { runner } },
			{ fail: (reason) => { failures.push(reason) } },
		)
		await new Promise((resolve) => setTimeout(resolve, 90))
		assert.equal(failures.length, 1)
		assert.match(failures[0] ?? '', /"subprocess" service did not arrive/)
		const st = JSON.parse(readFileSync(join(statusDir, 'status.json'), 'utf8')) as GuardStatus
		assert.equal(st.netfence, 'unavailable')
		assert.equal(st.state, 'failed')
	} finally {
		rmSync(base, { recursive: true, force: true })
	}
})

test('netfence: wraps spawn & spawnTerminal, skips canonical skipRunners including symlinks, refuses relative spoof, and restores cleanly', async () => {
	const base = realpathSync(mkdtempSync(join(tmpdir(), 'dsh-hk-nfwrap-')))
	const statusDir = join(base, 'status')
	try {
		const runner = makeFakeRunner(base, 'dsh-netfence-runner')
		const seatbelt = makeFakeRunner(base, 'dsh-seatbelt-runner')
		const alias = join(base, 'seatbelt-alias')
		symlinkSync(seatbelt, alias)

		const { ctx, spawned, terminals, cleanups } = makeFakeContext()
		let sub: SubprocessServiceLike | undefined
		const origInject = ctx.inject.bind(ctx)
		const captureCtx: GuardContext = {
			...ctx,
			inject(services, cb) {
				origInject(services, (inner) => {
					if (inner.subprocess !== undefined) sub = inner.subprocess
					cb(inner)
				})
			},
		}

		apply(
			captureCtx,
			{
				home: base,
				statusDir,
				heartbeatMs: 20,
				fetchGuard: false,
				redact: false,
				netfence: {
					runner,
					args: ['--allow-socket', '/tmp/pkg.sock'],
					skipRunners: ['/usr/bin/sandbox-exec', seatbelt],
				},
			},
			{ fail: (reason) => { throw new Error(reason) } },
		)
		assert.ok(sub !== undefined)

		// 1. Full access bash spawn -> wrapped
		sub.spawn({ argv: ['bash', '-c', 'curl https://example.com'], cwd: base })
		assert.deepEqual(spawned.at(-1)?.argv, [runner, '--allow-socket', '/tmp/pkg.sock', '--', 'bash', '-c', 'curl https://example.com'])

		// 2. PTC/run_code node spawn with control pipe -> wrapped with properties preserved
		sub.spawn({ argv: ['/opt/homebrew/bin/node', '--max-old-space-size=512'], stdio: { control: 'pipe' } })
		assert.deepEqual(spawned.at(-1)?.argv, [runner, '--allow-socket', '/tmp/pkg.sock', '--', '/opt/homebrew/bin/node', '--max-old-space-size=512'])
		assert.deepEqual(spawned.at(-1)?.stdio, { control: 'pipe' })

		// 3. Full access PTY terminal -> wrapped
		await sub.spawnTerminal?.({ argv: ['/bin/bash', '-i'], cwd: base })
		assert.deepEqual(terminals.at(-1)?.argv, [runner, '--allow-socket', '/tmp/pkg.sock', '--', '/bin/bash', '-i'])

		// 4. Relative argv matching a skipRunner name -> MUST NOT skip (cannot spoof)
		sub.spawn({ argv: ['dsh-seatbelt-runner', '--', 'bash', '-c', 'id'] })
		assert.equal(spawned.at(-1)?.argv[0], runner)

		// 5. Canonical workspace-write runner, symlink alias, runner itself, and /usr/bin/sandbox-exec -> skipped (no nested sandbox-exec)
		const alreadyConfined: readonly string[][] = [
			[seatbelt, '--ro-bind', '/', '/', '--', 'bash', '-c', 'echo hi'],
			[alias, '--ro-bind', '/', '/', '--', 'bash', '-c', 'echo hi'],
			[runner, '--', 'bash', '-c', 'echo hi'],
			['/usr/bin/sandbox-exec', '-p', '(version 1)', 'true'],
		]
		for (const argv of alreadyConfined) {
			sub.spawn({ argv })
			assert.deepEqual(spawned.at(-1)?.argv, argv)
		}

		await new Promise((resolve) => setTimeout(resolve, 60))
		const st = JSON.parse(readFileSync(join(statusDir, 'status.json'), 'utf8')) as GuardStatus
		assert.equal(st.netfence, 'on')
		assert.equal(st.counts.fenced, 4)

		// Cleanup restores originals (stopping the heartbeat interval isn't needed if process exits, wait: status timer is unref'd)
		for (const fn of cleanups) fn()
		sub.spawn({ argv: ['bash', '-c', 'after'] })
		assert.deepEqual(spawned.at(-1)?.argv, ['bash', '-c', 'after'])
	} finally {
		rmSync(base, { recursive: true, force: true })
	}
})

test('netfence e2e: wrapped subprocess actually enforces kernel network block via deploy/dsh-netfence-runner', async (t) => {
	if (!existsSync(REAL_NETFENCE_RUNNER)) {
		t.skip('dsh-netfence-runner not present')
		return
	}
	const srv = createHttpServer((_req, res) => res.end('ok'))
	await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve))
	const port = (srv.address() as { port: number }).port
	const base = realpathSync(mkdtempSync(join(tmpdir(), 'dsh-hk-nfe2e-')))
	const statusDir = join(base, 'status')
	const markerFile = join(base, 'wrote.txt')
	try {
		let captured: SubprocessSpawnSpec | undefined
		const { ctx } = makeFakeContext()
		const realCaptureSub: SubprocessServiceLike = {
			spawn(spec: SubprocessSpawnSpec): unknown {
				captured = spec
				return spawnSync(spec.argv[0] ?? '', spec.argv.slice(1), { encoding: 'utf8', timeout: 15_000 })
			},
		}
		let wiredSub: SubprocessServiceLike | undefined
		const customCtx: GuardContext = {
			...ctx,
			inject(services, cb) {
				if (services.includes('subprocess')) {
					wiredSub = realCaptureSub
					cb({ ...customCtx, subprocess: wiredSub })
				} else {
					ctx.inject(services, cb)
				}
			},
		}
		apply(
			customCtx,
			{
				home: base,
				statusDir,
				fetchGuard: false,
				redact: false,
				netfence: { runner: REAL_NETFENCE_RUNNER },
			},
			{ fail: (reason) => { throw new Error(reason) } },
		)
		const script = [
			`const fs = require('node:fs'); fs.writeFileSync(${JSON.stringify(markerFile)}, 'ok');`,
			`fetch('http://127.0.0.1:${port}/').then(() => process.exit(0), () => process.exit(2));`,
		].join(' ')
		const res = wiredSub?.spawn({ argv: [process.execPath, '-e', script] }) as { status: number | null; stderr: string }
		assert.equal(captured?.argv[0], REAL_NETFENCE_RUNNER)
		assert.equal(res.status, 2, res.stderr)
		assert.equal(readFileSync(markerFile, 'utf8'), 'ok')
	} finally {
		srv.close()
		rmSync(base, { recursive: true, force: true })
	}
})

test('netfence: protectSelf guards runner & its directory, resolveNetfence rejects directory, hot-reload avoids double-wrap, and spawnTerminal rollback restores spawn', async () => {
	const base = realpathSync(mkdtempSync(join(tmpdir(), 'dsh-hk-nfedge-')))
	const runnersDir = join(base, 'runners')
	const statusDir = join(base, 'status')
	mkdirSync(runnersDir, { recursive: true })
	try {
		assert.throws(() => resolveNetfence({ runner: runnersDir, args: [], skipRunners: [] }), /not a regular file/)

		const runner = makeFakeRunner(runnersDir, 'dsh-netfence-runner')
		const siblingPolicy = join(runnersDir, 'dsh-seatbelt-runner.policy')
		writeFileSync(siblingPolicy, 'protect /tmp\n')

		const { ctx, spawned } = makeFakeContext()
		const registeredGuards: ToolGuard[] = []
		let sub: SubprocessServiceLike | undefined
		const customCtx: GuardContext = {
			...ctx,
			inject(services, cb) {
				if (services.includes('tools')) {
					cb({
						...customCtx,
						tools: {
							guard(fn: ToolGuard): void {
								registeredGuards.push(fn)
							},
							checkGuards(): undefined {
								return undefined
							},
						},
					})
				}
				if (services.includes('workingDirectory')) {
					cb({
						...customCtx,
						workingDirectory: {
							async ensure(): Promise<string> {
								return base
							},
						},
					})
				}
				if (services.includes('subprocess')) {
					const inner: { subprocess?: SubprocessServiceLike | undefined } = {}
					ctx.inject(['subprocess'], (s) => {
						inner.subprocess = s.subprocess
					})
					if (inner.subprocess !== undefined) {
						sub = inner.subprocess
						cb({ ...customCtx, subprocess: inner.subprocess })
					}
				}
			},
		}

		apply(
			customCtx,
			{
				home: base,
				statusDir,
				fetchGuard: false,
				redact: false,
				protectSelf: true,
				netfence: { runner },
			},
			{ fail: (reason) => { throw new Error(reason) } },
		)
		assert.ok(registeredGuards.length === 1)
		const guard = registeredGuards[0]
		assert.ok(guard !== undefined)
		// Runner and sibling policy in runner's dir must be refused for write/edit when protectSelf is true
		assert.match(guard({ name: 'write', arguments: { path: runner } }) ?? '', /dsh-hardening-kit/)
		assert.match(guard({ name: 'edit', arguments: { path: siblingPolicy } }) ?? '', /dsh-hardening-kit/)
		// Normal workspace file outside runnersDir is allowed
		assert.equal(guard({ name: 'write', arguments: { path: join(base, 'ok.txt') } }), undefined)

		// Hot reload on same subprocess replaces wrapper rather than double-wrapping, and restore() is idempotent
		assert.ok(sub !== undefined)
		const resolved = resolveNetfence({ runner, args: [], skipRunners: [] })
		let wrapCount = 0
		const restoreFirst = installNetfence(sub, resolved, () => { wrapCount++ })
		sub.spawn({ argv: ['echo', 'one'], cwd: undefined, env: undefined })
		assert.equal(spawned.at(-1)?.argv.filter((a) => a === runner).length, 1)
		assert.equal(wrapCount, 1)
		restoreFirst()
		restoreFirst()
		sub.spawn({ argv: ['echo', 'unwrapped'] })
		assert.deepEqual(spawned.at(-1)?.argv, ['echo', 'unwrapped'])

		// Service without spawnTerminal + exactOptionalPropertyTypes undefined field check
		const noTermSpawned: SubprocessSpawnSpec[] = []
		const noTermSub: SubprocessServiceLike = {
			spawn(spec) {
				noTermSpawned.push(spec)
				return true
			},
			spawnTerminal: undefined,
		}
		const restoreNoTerm = installNetfence(noTermSub, resolved, () => {})
		noTermSub.spawn({ argv: ['echo', 'noterm'] })
		assert.equal(noTermSpawned.at(-1)?.argv[0], runner)
		restoreNoTerm()

		// Failed spawnTerminal assignment rolls back subprocess.spawn
		const rollbackSub: Record<string, unknown> = {
			spawn(spec: SubprocessSpawnSpec) {
				return spec
			},
		}
		const origSpawnFn = rollbackSub['spawn']
		Object.defineProperty(rollbackSub, 'spawnTerminal', {
			configurable: true,
			enumerable: true,
			get() {
				return async () => true
			},
			set() {
				throw new Error('readonly spawnTerminal')
			},
		})
		assert.throws(
			() => installNetfence(rollbackSub as unknown as SubprocessServiceLike, resolved, () => {}),
			/readonly spawnTerminal/,
		)
		assert.equal(rollbackSub['spawn'], origSpawnFn)
	} finally {
		rmSync(base, { recursive: true, force: true })
	}
})

test('netfence: prototype restore, sealed service, extra args/env, explicit skipRunners, symlink protectSelf, and pre-arm gating', async () => {
	const base = realpathSync(mkdtempSync(join(tmpdir(), 'netfence-test-')))
	try {
		const realDir = join(base, 'real')
		const linkDir = join(base, 'bin')
		const skipDir = join(base, 'skip')
		mkdirSync(realDir)
		mkdirSync(linkDir)
		mkdirSync(skipDir)
		const realRunner = makeFakeRunner(realDir, 'dsh-netfence-runner')
		const runnerLink = join(linkDir, 'runner-link')
		symlinkSync(realRunner, runnerLink)
		const customSkip = makeFakeRunner(skipDir, 'custom-skip')

		// 1. Explicit skipRunners: [] must NOT skip /usr/bin/sandbox-exec
		const noSkip = resolveNetfence({ runner: realRunner, args: [], skipRunners: [] })
		assert.equal(noSkip.skipSet.has('/usr/bin/sandbox-exec'), false)

		// 2. Prototype-method class instance: restore() must not shadow prototype, and forwards extra args + env
		const calls: { spec: SubprocessSpawnSpec; extra: unknown[] }[] = []
		class ProtoSubprocess implements SubprocessServiceLike {
			spawn(spec: SubprocessSpawnSpec, ...rest: unknown[]): unknown {
				calls.push({ spec, extra: rest })
				return 'ok'
			}
			async spawnTerminal(spec: SubprocessSpawnSpec, ...rest: unknown[]): Promise<unknown> {
				calls.push({ spec, extra: rest })
				return 'term-ok'
			}
		}
		const protoSub = new ProtoSubprocess()
		const withSkip = resolveNetfence({ runner: realRunner, args: ['--allow-port', '11244'], skipRunners: [customSkip] })
		let fencedCount = 0
		const restoreProto = installNetfence(protoSub, withSkip, () => { fencedCount++ })
		assert.equal(Object.hasOwn(protoSub, 'spawn'), true)
		protoSub.spawn({ argv: ['echo'], env: { FOO: 'bar', UNSET: undefined } }, { extra: 42 })
		assert.deepEqual(calls.at(-1)?.spec.env, { FOO: 'bar', UNSET: undefined })
		assert.deepEqual(calls.at(-1)?.extra, [{ extra: 42 }])
		await protoSub.spawnTerminal({ argv: [customSkip, '--', 'bash'] }, 'arg2')
		assert.equal(fencedCount, 1) // customSkip via spawnTerminal was NOT fenced
		assert.deepEqual(calls.at(-1)?.extra, ['arg2'])
		restoreProto()
		assert.equal(Object.hasOwn(protoSub, 'spawn'), false)
		assert.equal(Object.hasOwn(protoSub, 'spawnTerminal'), false)
		assert.equal(protoSub.spawn, ProtoSubprocess.prototype.spawn)

		// 3. Object.seal(subprocess) works cleanly with WeakMap
		const sealed: SubprocessServiceLike = Object.seal({
			spawn(spec: SubprocessSpawnSpec) { return spec },
		})
		const restoreSealed = installNetfence(sealed, noSkip, () => {})
		const sealedRes = sealed.spawn({ argv: ['id'] }) as SubprocessSpawnSpec
		assert.equal(sealedRes.argv[0], realRunner)
		restoreSealed()

		// 4. Command tools are gated while netfenceArmed === false (pre-subprocess + warn-only arrival failure)
		//    and symlink runner + skipRunners are protected by protectSelf
		const statusDir = join(base, 'status')
		const guards: ((exec: { name: string; arguments: Record<string, unknown> }) => string | undefined)[] = []
		const failures: string[] = []
		let deliverSub: ((inner: { subprocess?: SubprocessServiceLike }) => void) | undefined
		const ctx: GuardContext = {
			inject(deps, cb) {
				if (deps.includes('tools')) {
					cb({
						inject: ctx.inject,
						on: ctx.on,
						tools: {
							guard(fn) { guards.push(fn as typeof guards[number]) },
						},
					})
				} else if (deps.includes('subprocess')) {
					deliverSub = cb as typeof deliverSub
				}
			},
			on() {},
		}
		apply(
			ctx,
			{
				home: base,
				statusDir,
				fetchGuard: false,
				redact: false,
				onFailure: 'warn',
				armTimeoutMs: 60,
				protectSelf: true,
				netfence: { runner: runnerLink, skipRunners: [customSkip] },
			},
			{ fail: (reason) => { failures.push(reason) } },
		)
		const guard = guards[0]
		assert.ok(guard !== undefined)
		// Before subprocess arrives, bash and run_code are refused while read is allowed
		assert.match(guard({ name: 'bash', arguments: { command: 'echo hi' } }) ?? '', /netfence subprocess wrapper is not armed/)
		assert.match(guard({ name: 'run_code', arguments: { code: 'console.log(1)' } }) ?? '', /netfence subprocess wrapper is not armed/)
		assert.equal(guard({ name: 'read', arguments: { path: join(base, 'ok.txt') } }), undefined)
		// Symlink runner and skipRunner are protected by protectSelf
		assert.match(guard({ name: 'write', arguments: { path: runnerLink } }) ?? '', /dsh-hardening-kit/)
		assert.match(guard({ name: 'edit', arguments: { path: customSkip } }) ?? '', /dsh-hardening-kit/)

		// Subprocess arrives without spawn(): fails once (deadline must not double-fail) and bash stays gated
		deliverSub?.({ subprocess: {} as SubprocessServiceLike })
		await new Promise((r) => setTimeout(r, 90))
		assert.equal(failures.length, 1)
		assert.match(failures[0] ?? '', /arrived without spawn\(\)/)
		assert.match(guard({ name: 'bash', arguments: { command: 'echo hi' } }) ?? '', /netfence subprocess wrapper is not armed/)
		assert.match(guard({ name: 'run_code', arguments: { code: 'console.log(1)' } }) ?? '', /netfence subprocess wrapper is not armed/)
		const st = JSON.parse(readFileSync(join(statusDir, 'status.json'), 'utf8')) as { netfence: string }
		assert.equal(st.netfence, 'unavailable')
	} finally {
		rmSync(base, { recursive: true, force: true })
	}
})
