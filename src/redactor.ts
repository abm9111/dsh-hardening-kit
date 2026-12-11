/**
 * Runs `redactText` in a worker thread with a deadline. A batch that does not finish in time, or a worker that fails,
 * yields `withheld`: the caller withholds the result rather than showing it unredacted. The worker is restarted on the
 * next request.
 */
import { Worker } from 'node:worker_threads'
import type { GitleaksRule, Redaction } from './redact.ts'

export type RedactOutcome = { readonly kind: 'done'; readonly results: readonly Redaction[] } | { readonly kind: 'withheld'; readonly why: string }

interface Pending { readonly resolve: (outcome: RedactOutcome) => void; readonly timer: NodeJS.Timeout }

const WORKER_FILE = new URL(import.meta.url.endsWith('.ts') ? './redact-worker.ts' : './redact-worker.js', import.meta.url)

export class Redactor {
	private worker: Worker | undefined
	private ready: Promise<{ rules: number; dropped: readonly string[] }> | undefined
	private seq = 0
	private readonly pending = new Map<number, Pending>()
	private readonly timeoutMs: number
	private readonly rules: readonly GitleaksRule[] | undefined
	private readonly startTimeoutMs: number

	/**
	 * @param rules - replaces gitleaks' rules (tests only).
	 * @param startTimeoutMs - how long the worker may take to compile its rules; past it, scans are withheld and the next one starts afresh.
	 */
	constructor(timeoutMs: number, rules?: readonly GitleaksRule[], startTimeoutMs = 30_000) {
		this.timeoutMs = timeoutMs
		this.rules = rules
		this.startTimeoutMs = startTimeoutMs
	}

	/** Start the worker (if needed) and report how many rules it compiled. */
	start(): Promise<{ rules: number; dropped: readonly string[] }> {
		if (this.ready !== undefined) return this.ready
		const worker = new Worker(WORKER_FILE, { workerData: this.rules === undefined ? {} : { rules: this.rules } })
		this.worker = worker
		this.ready = new Promise((resolve, reject) => {
			// A worker that never reports ready must not hold every tool result forever.
			const deadline = setTimeout(() => {
				reject(new Error(`the redaction worker was not ready within ${this.startTimeoutMs} ms`))
				if (this.worker === worker) void this.stop()
			}, this.startTimeoutMs)
			deadline.unref()
			worker.once('message', (first: { ready?: boolean; rules?: number; dropped?: readonly string[] }) => {
				clearTimeout(deadline)
				if (first.ready === true) resolve({ rules: first.rules ?? 0, dropped: first.dropped ?? [] })
				else reject(new Error('the redaction worker sent no ready message'))
				worker.on('message', (reply: { id: number; results: readonly Redaction[] }) => this.settle(reply.id, { kind: 'done', results: reply.results }))
				// After the listener: adding a 'message' listener re-references the worker, and an idle worker must not
				// keep DSH (or a test run) alive. A pending request keeps its own timer, so it is still answered.
				worker.unref()
			})
			// Only the current worker may reset state: a stopped worker's late exit must not wipe its replacement.
			worker.once('error', (error: Error) => { reject(error); if (this.worker === worker) this.reset(`the redaction worker failed (${error.message})`) })
			worker.once('exit', (code) => { reject(new Error(`the redaction worker exited (${code})`)); if (this.worker === worker) this.reset(`the redaction worker exited (${code})`) })
		})
		this.ready.catch(() => undefined)
		return this.ready
	}

	async redact(texts: readonly string[]): Promise<RedactOutcome> {
		try {
			await this.start()
		} catch (error) {
			return { kind: 'withheld', why: `the redaction worker did not start (${error instanceof Error ? error.message : String(error)})` }
		}
		const worker = this.worker
		if (worker === undefined) return { kind: 'withheld', why: 'the redaction worker is not running' }
		const id = ++this.seq
		return new Promise<RedactOutcome>((resolve) => {
			const timer = setTimeout(() => {
				this.pending.delete(id)
				resolve({ kind: 'withheld', why: `the secret scan did not finish within ${this.timeoutMs} ms` })
				void this.stop()
			}, this.timeoutMs)
			timer.unref()
			this.pending.set(id, { resolve, timer })
			try {
				worker.postMessage({ id, texts })
			} catch (error) {
				clearTimeout(timer)
				this.pending.delete(id)
				resolve({ kind: 'withheld', why: `the redaction worker could not accept the batch (${error instanceof Error ? error.message : String(error)})` })
			}
		})
	}

	/** Stop the worker; pending requests are withheld. */
	async stop(): Promise<void> {
		const worker = this.worker
		this.reset('the redaction worker was stopped')
		if (worker !== undefined) await worker.terminate()
	}

	private settle(id: number, outcome: RedactOutcome): void {
		const entry = this.pending.get(id)
		if (entry === undefined) return
		clearTimeout(entry.timer)
		this.pending.delete(id)
		entry.resolve(outcome)
	}

	private reset(why: string): void {
		this.worker = undefined
		this.ready = undefined
		for (const [id, entry] of this.pending) {
			clearTimeout(entry.timer)
			this.pending.delete(id)
			entry.resolve({ kind: 'withheld', why })
		}
	}
}
