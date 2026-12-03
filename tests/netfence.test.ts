import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
	apply,
	parseConfig,
	type GuardContext,
	type GuardStatus,
	type SubprocessServiceLike,
	type SubprocessSpawnSpec,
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
