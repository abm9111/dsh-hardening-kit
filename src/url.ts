/**
 * Which `web_fetch` URLs need the user's approval. DSH's own note (`dsh-tool-web` README, "Public fetches do not
 * request approval"): "a model can send data to a public URL". A URL is the only thing a GET sends, so a URL that can
 * carry a meaningful amount of data is the exfiltration channel. This is a size and shape test, not a secret scanner:
 * it stops bulk data in one request, not a short value spread over many.
 */

export type FetchAsk = 'off' | 'data' | 'query' | 'always'

export interface UrlLimits {
	readonly fetchAsk: FetchAsk
	/** Longest URL that passes without asking. */
	readonly maxUrlChars: number
	/** Longest query string (after `?`) that passes without asking. */
	readonly maxQueryChars: number
	/** Longest run of letters, digits and `+/=_-%` that passes without asking (a 40-character commit id passes at 63). */
	readonly maxOpaqueRun: number
}

export const DEFAULT_LIMITS: UrlLimits = { fetchAsk: 'data', maxUrlChars: 400, maxQueryChars: 160, maxOpaqueRun: 63 }

/**
 * Why this URL needs approval, or `undefined` when it may go without asking.
 * @param raw - the `url` argument of `web_fetch`.
 */
export function fetchNeedsApproval(raw: string, limits: UrlLimits): string | undefined {
	if (limits.fetchAsk === 'off') return undefined
	if (limits.fetchAsk === 'always') return 'every web fetch asks first'
	let url: URL
	try {
		url = new URL(raw)
	} catch {
		return 'the URL could not be read'
	}
	const query = url.search.startsWith('?') ? url.search.slice(1) : url.search
	if (limits.fetchAsk === 'query') return query !== '' || url.hash !== '' ? 'the URL carries a query string or fragment' : undefined
	if (raw.length > limits.maxUrlChars) return `the URL is ${raw.length} characters long`
	if (query.length > limits.maxQueryChars) return `the query string is ${query.length} characters long`
	if (url.username !== '' || url.password !== '') return 'the URL carries credentials'
	// Many short opaque segments carry as much as one long run (`/AAAA…/BBBB…/…`): count the long ones together.
	const long = `${url.pathname}/${url.hash}`.split(/[/#]/).filter((segment) => segment.length >= 24)
	const carried = long.reduce((sum, segment) => sum + segment.length, 0)
	if (carried > 120) return `the URL carries ${carried} characters in long path segments`
	let run = 0
	for (const char of `${url.hostname}${url.pathname}?${query}#${url.hash}`) {
		run = /[A-Za-z0-9+/=_%-]/.test(char) && char !== '/' ? run + 1 : 0
		if (run > limits.maxOpaqueRun) return `the URL holds an unbroken run of more than ${limits.maxOpaqueRun} characters`
	}
	return undefined
}
