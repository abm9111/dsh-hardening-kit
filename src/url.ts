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

export const DEFAULT_LIMITS: UrlLimits = { fetchAsk: 'off', maxUrlChars: 400, maxQueryChars: 160, maxOpaqueRun: 63 }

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

type IPv4 = readonly [number, number, number, number]

function isPrivateIPv4(octets: IPv4): string | undefined {
	const [a, b] = octets
	if (a === 0) return '0.0.0.0/8 (unspecified)'
	if (a === 10) return '10.0.0.0/8 (private network)'
	if (a === 100 && b >= 64 && b <= 127) return '100.64.0.0/10 (shared address space)'
	if (a === 127) return '127.0.0.0/8 (loopback)'
	if (a === 169 && b === 254) return '169.254.0.0/16 (link-local)'
	if (a === 172 && b >= 16 && b <= 31) return '172.16.0.0/12 (private network)'
	if (a === 192 && b === 168) return '192.168.0.0/16 (private network)'
	if (a === 198 && (b === 18 || b === 19)) return '198.18.0.0/15 (benchmarking network)'
	if (a >= 224) return 'multicast or reserved IPv4 range'
	return undefined
}

function parseIPv4(host: string): IPv4 | undefined {
	const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host)
	if (m === null) return undefined
	const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])] as const
	if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return undefined
	return parts
}

function expandIPv6(rawHost: string): readonly number[] | undefined {
	const zoneAt = rawHost.indexOf('%')
	const host = zoneAt >= 0 ? rawHost.slice(0, zoneAt) : rawHost
	const doubleColonParts = host.split('::')
	if (doubleColonParts.length > 2) return undefined
	const parseSide = (side: string): number[] | undefined => {
		if (side === '') return []
		const segments = side.split(':')
		const out: number[] = []
		for (let i = 0; i < segments.length; i++) {
			const seg = segments[i] ?? ''
			if (seg.includes('.')) {
				if (i !== segments.length - 1) return undefined
				const v4 = parseIPv4(seg)
				if (v4 === undefined) return undefined
				out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3])
				continue
			}
			if (!/^[0-9a-f]{1,4}$/i.test(seg)) return undefined
			out.push(Number.parseInt(seg, 16))
		}
		return out
	}
	if (doubleColonParts.length === 1) {
		const groups = parseSide(doubleColonParts[0] ?? '')
		return groups !== undefined && groups.length === 8 ? groups : undefined
	}
	const left = parseSide(doubleColonParts[0] ?? '')
	const right = parseSide(doubleColonParts[1] ?? '')
	if (left === undefined || right === undefined) return undefined
	const missing = 8 - (left.length + right.length)
	if (missing < 1) return undefined
	return [...left, ...new Array<number>(missing).fill(0), ...right]
}

function ipv4FromGroups(hi: number, lo: number): IPv4 {
	return [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff]
}

function checkIPv6(rawHost: string): string | undefined {
	const groups = expandIPv6(rawHost)
	if (groups === undefined) return 'unrecognized IPv6 host'
	const [g0 = 0, g1 = 0, g2 = 0, g3 = 0, g4 = 0, g5 = 0, g6 = 0, g7 = 0] = groups
	const allZero = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 0
	if (allZero) return ':: (unspecified)'
	const loopback = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 1
	if (loopback) return '::1 (loopback)'
	if ((g0 & 0xfe00) === 0xfc00) return 'fc00::/7 (unique local IPv6)'
	if ((g0 & 0xffc0) === 0xfe80) return 'fe80::/10 (link-local IPv6)'
	if ((g0 & 0xffc0) === 0xfec0) return 'fec0::/10 (deprecated site-local IPv6)'
	if ((g0 & 0xff00) === 0xff00) return 'ff00::/8 (multicast IPv6)'
	if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) return '64:ff9b:1::/48 (local-use NAT64)'
	if (g0 === 0x2001 && g1 === 0x0000) return '2001::/32 (Teredo tunnel IPv6)'
	if (g0 === 0x2002) {
		const why = isPrivateIPv4(ipv4FromGroups(g1, g2))
		if (why !== undefined) return why
	}
	const isMapped4 = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff
	const isCompat4 = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0
	const isTranslated4 = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0
	const isNat64 = g0 === 0x0064 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0
	const isIsatap = (g4 & 0xfcff) === 0 && g5 === 0x5efe
	if (isMapped4 || isCompat4 || isTranslated4 || isNat64 || isIsatap) {
		return isPrivateIPv4(ipv4FromGroups(g6, g7)) ?? undefined
	}
	return undefined
}

/**
 * Why a `web_fetch` URL targets a local, private, or non-HTTP(S) address, or `undefined` when it is public HTTP(S).
 * @param raw - the `url` argument of `web_fetch`.
 */
export function refusePrivateFetch(raw: string): string | undefined {
	let url: URL
	try {
		url = new URL(raw)
	} catch {
		return 'the URL could not be read'
	}
	if (url.protocol !== 'http:' && url.protocol !== 'https:') return `protocol "${url.protocol}" is not http or https`
	let host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '')
	while (host.endsWith('.')) host = host.slice(0, -1)
	if (
		host === '' ||
		host === 'localhost' ||
		host === 'localhost.localdomain' ||
		host === 'ip6-localhost' ||
		host === 'ip6-loopback' ||
		host === 'home.arpa' ||
		host.endsWith('.localhost') ||
		host.endsWith('.localhost.localdomain') ||
		host.endsWith('.home.arpa') ||
		host.endsWith('.local') ||
		host.endsWith('.internal') ||
		(!host.includes('.') && !host.includes(':'))
	) {
		return 'local or internal hostname'
	}
	const v4 = parseIPv4(host)
	if (v4 !== undefined) return isPrivateIPv4(v4)
	if (host.includes(':')) return checkIPv6(host)
	return undefined
}
