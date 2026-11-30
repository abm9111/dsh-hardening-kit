/**
 * Fetch guard: keeps DSH's anonymous identity out of DeepSeek API requests and blocks its telemetry host.
 *
 * Ported to TypeScript from ScarletKc/dsh-no-telemetry (index.js at commit 5e77b4c2, MIT, Copyright (c) ScarletKc;
 * see THIRD_PARTY_NOTICES.md). Changes: typed, the hook seam takes the `fetch` holder as a parameter for tests, and
 * a Request input's string body is cleaned too.
 *
 * - removes `x-deepseek-harness-*` request headers (anonymous user id, session id, compaction flag), which the
 *   DeepSeek adapter (`@deepseek-ai/dsh-llm-deepseek`) always sends and no profile row turns off;
 * - removes top-level `dsh_*` fields from JSON request bodies;
 * - rejects requests to the blocked hosts (default: DSH's telemetry collector domain).
 *
 * It wraps `fetch` in the Host process only, at call time, so it covers code that calls the global `fetch` per
 * request (the DeepSeek messages request does). OpenTelemetry exporters do not use fetch; the profile rows in
 * `examples/privacy.patch.yml` turn those off.
 */

export const HEADER_PREFIX = 'x-deepseek-harness-'
export const FIELD_PREFIX = 'dsh_'
export const DEFAULT_BLOCKED_HOSTS: readonly string[] = ['deepseeksvc.com']

type Fetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>
/** The object whose `fetch` is wrapped: `globalThis` in DSH, a stand-in in tests. */
export interface FetchHolder { fetch: Fetch }

export function normalizeHosts(hosts: readonly string[]): readonly string[] {
	return hosts.filter((host) => host.length > 0).map((host) => host.toLowerCase().replace(/^\.+/, ''))
}

export function isBlockedHost(hostname: string, blocked: readonly string[]): boolean {
	// `deepseeksvc.com.` (a fully qualified name) is the same host.
	const host = hostname.toLowerCase().replace(/\.+$/, '')
	return blocked.some((entry) => host === entry || host.endsWith(`.${entry}`))
}

function urlOf(input: unknown): URL | undefined {
	try {
		if (typeof input === 'string') return new URL(input)
		if (input instanceof URL) return input
		// A Request from another copy of undici fails instanceof but still carries its URL.
		if (typeof input === 'object' && input !== null && typeof (input as { url?: unknown }).url === 'string') return new URL((input as { url: string }).url)
		// fetch turns any other object into its string form, so the check does too.
		if (input !== null && input !== undefined) return new URL(String(input))
	} catch {
		// A relative or malformed URL is not ours to judge; fetch reports it.
	}
	return undefined
}

/** A cleaned copy of the headers, or `undefined` when nothing was removed. */
export function stripHeaders(source: HeadersInit | undefined, report: (what: string) => void): Headers | undefined {
	let headers: Headers
	try {
		headers = new Headers(source)
	} catch {
		return undefined
	}
	const doomed = [...headers.keys()].filter((key) => key.startsWith(HEADER_PREFIX))
	if (doomed.length === 0) return undefined
	for (const key of doomed) {
		headers.delete(key)
		report(`header ${key}`)
	}
	return headers
}

/** The re-serialized body, or `undefined` when it is not a JSON object with `dsh_*` keys. */
export function stripFields(body: string, report: (what: string) => void): string | undefined {
	// A key can be written with \u escapes, so an escape anywhere means the body is parsed too.
	if (!body.includes(FIELD_PREFIX) && !body.includes('\\u')) return undefined
	let value: unknown
	try {
		value = JSON.parse(body)
	} catch {
		return undefined
	}
	if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined
	const record = value as Record<string, unknown>
	const doomed = Object.keys(record).filter((key) => key.startsWith(FIELD_PREFIX))
	if (doomed.length === 0) return undefined
	for (const key of doomed) {
		delete record[key]
		report(`request field ${key}`)
	}
	return JSON.stringify(record)
}

/** A body's text when it can be read without consuming a stream: strings, bytes and Blobs. */
async function bodyText(body: unknown): Promise<string | undefined> {
	if (typeof body === 'string') return body
	if (body instanceof ArrayBuffer) return new TextDecoder().decode(body)
	if (ArrayBuffer.isView(body)) return new TextDecoder().decode(body)
	if (typeof Blob !== 'undefined' && body instanceof Blob) return body.text()
	// A stream, FormData or URLSearchParams is not a JSON object; it is passed as is.
	return undefined
}

async function cleanInit(init: RequestInit | undefined, report: (what: string) => void): Promise<RequestInit | undefined> {
	if (init === undefined || init === null || typeof init !== 'object') return init
	let next = init
	if (init.headers !== undefined) {
		const headers = stripHeaders(init.headers, report)
		if (headers !== undefined) next = { ...next, headers }
	}
	const text = await bodyText(init.body)
	const body = text === undefined ? undefined : stripFields(text, report)
	if (body !== undefined) {
		// The body got shorter: a length the caller set no longer fits it.
		const headers = new Headers(next.headers)
		headers.delete('content-length')
		next = { ...next, body, headers }
	}
	return next
}

async function cleanRequest(input: Request, report: (what: string) => void): Promise<Request> {
	const headers = stripHeaders(input.headers, report)
	let body: string | undefined
	// Every body is read, whatever its content-type: a string body defaults to text/plain.
	if (input.body !== null) body = stripFields(await input.clone().text(), report)
	if (headers === undefined && body === undefined) return input
	const nextHeaders = headers ?? new Headers(input.headers)
	if (body !== undefined) nextHeaders.delete('content-length')
	return new Request(input, { headers: nextHeaders, ...(body === undefined ? {} : { body }) })
}

/**
 * Wrap `holder.fetch`. Returns the function that puts the original back (only if nobody wrapped fetch after us),
 * or `undefined` when there is no fetch to wrap.
 */
export function installFetchGuard(holder: FetchHolder, blockedHosts: readonly string[], log: (line: string) => void): (() => void) | undefined {
	const original = holder.fetch
	if (typeof original !== 'function') return undefined
	const blocked = normalizeHosts(blockedHosts)
	const reported = new Set<string>()
	const report = (what: string): void => {
		if (reported.has(what)) return
		reported.add(what)
		log(`dsh-hardening-kit: fetch guard removed ${what}`)
	}
	const guarded: Fetch = async function fetch(this: unknown, input, init) {
		const url = urlOf(input)
		if (url !== undefined && isBlockedHost(url.hostname, blocked)) {
			report(`a request to ${url.hostname}`)
			throw new TypeError(`dsh-hardening-kit: blocked request to ${url.hostname}`)
		}
		const cleanInput = typeof Request !== 'undefined' && input instanceof Request ? await cleanRequest(input, report) : input
		return original.call(this, cleanInput, await cleanInit(init, report))
	}
	holder.fetch = guarded
	return () => {
		if (holder.fetch === guarded) holder.fetch = original
	}
}
