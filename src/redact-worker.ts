/**
 * Worker thread for `redactText`: compiles gitleaks' rules once, then redacts batches of texts on request. It runs
 * apart from DSH's main thread so the caller can enforce a deadline (see redactor.ts).
 */
import { parentPort, workerData } from 'node:worker_threads'
import { GLOBAL_ALLOWLIST, RULES } from './gitleaks-rules.generated.ts'
import { compileRules, redactText, type GitleaksRule } from './redact.ts'

interface Options { readonly rules?: readonly GitleaksRule[] }
const options = (workerData ?? {}) as Options
const set = compileRules(options.rules ?? RULES, GLOBAL_ALLOWLIST)
parentPort?.postMessage({ ready: true, rules: set.rules.length, dropped: set.dropped })
parentPort?.on('message', (request: { readonly id: number; readonly texts: readonly string[] }) => {
	parentPort?.postMessage({ id: request.id, results: request.texts.map((text) => redactText(text, set)) })
})
