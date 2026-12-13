/**
 * Read plugin rows from the text of `dsh --profile <name> --dump-config`.
 * Line-based on purpose: the dump is regular (`- id:` rows with `name:` and `disabled:` keys one level in), it carries
 * custom YAML tags, and a YAML parser would be this package's only dependency.
 */

export type RowState = 'enabled' | 'disabled' | 'conditional'
export interface Row {
	readonly id: string
	readonly name: string
	readonly state: RowState
	/** 1-based line of the row's `- id:` in the dump. */
	readonly line: number
	/** The row's own lines, for a look at its config. */
	readonly text: string
}

function indentOf(line: string): number {
	return line.length - line.trimStart().length
}

function unquote(value: string): string {
	const trimmed = value.trim()
	return /^(['"]).*\1$/.test(trimmed) ? trimmed.slice(1, -1) : trimmed
}

/** Every plugin row in the dump, nested ones (groups, presets) included. */
export function parseRows(dump: string): Row[] {
	const lines = dump.split('\n')
	const rows: Row[] = []
	for (let i = 0; i < lines.length; i++) {
		const start = /^(\s*)- id:\s*(.+)$/.exec(lines[i] ?? '')
		if (start === null) continue
		const keyIndent = (start[1] ?? '').length + 2
		let name = ''
		let disabled: string | undefined
		const own: string[] = [lines[i] ?? '']
		for (let j = i + 1; j < lines.length; j++) {
			const line = lines[j] ?? ''
			if (line.trim() === '' || line.trimStart().startsWith('#')) continue
			const indent = indentOf(line)
			if (indent < keyIndent) break
			own.push(line)
			if (indent !== keyIndent) continue
			const key = /^\s*(name|disabled):\s*(.*)$/.exec(line)
			if (key === null) continue
			let value = (key[2] ?? '').trim()
			// A long value is dumped as a block scalar: `name: >-` with the text on the next, deeper lines.
			if (/^[>|][+-]?$/.test(value)) {
				const parts: string[] = []
				for (let k = j + 1; k < lines.length && (lines[k] ?? '').trim() !== '' && indentOf(lines[k] ?? '') > keyIndent; k++) parts.push((lines[k] ?? '').trim())
				value = parts.join(' ')
			}
			if (key[1] === 'name') name = unquote(value)
			else disabled = value
		}
		const state: RowState = disabled === undefined || disabled === 'false' ? 'enabled' : disabled === 'true' ? 'disabled' : 'conditional'
		rows.push({ id: unquote(start[2] ?? ''), name, state, line: i + 1, text: own.join('\n') })
	}
	return rows
}

/** Rows whose id or package name is `name`, or whose path or URL contains it (a plugin mounted by file). */
export function findRows(rows: readonly Row[], name: string): Row[] {
	return rows.filter((row) => row.id === name || row.name === name || row.name.includes(name))
}

function keyPattern(key: string): RegExp {
	return new RegExp(`^(\\s*)${key.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')}:(.*)$`)
}

/** The block list under `key:` in a row's own lines (the dump writes lists as `- value` lines); `[]` when absent. */
export function configList(rowText: string, key: string): string[] {
	const lines = rowText.split('\n')
	const wanted = keyPattern(key)
	const at = lines.findIndex((line) => wanted.test(line))
	if (at < 0) return []
	const keyIndent = (wanted.exec(lines[at] ?? '')?.[1] ?? '').length
	const values: string[] = []
	for (let i = at + 1; i < lines.length; i++) {
		const line = lines[i] ?? ''
		if (line.trim() === '' || line.trimStart().startsWith('#')) continue
		if (indentOf(line) < keyIndent || !line.trimStart().startsWith('- ')) break
		values.push(unquote(line.trimStart().slice(2)))
	}
	return values
}

function stripInlineComment(raw: string): string {
	const trimmed = raw.trim()
	const first = trimmed[0]
	if (first === '"' || first === "'") {
		const end = trimmed.indexOf(first, 1)
		if (end > 0) return trimmed.slice(1, end).trim()
	}
	const hash = trimmed.indexOf('#')
	return (hash >= 0 ? trimmed.slice(0, hash) : trimmed).trim()
}

/** A `true` or `false` set on `key:` in a row's own lines; `undefined` when the key is absent or holds anything else. */
export function configFlag(rowText: string, key: string): boolean | undefined {
	const raw = rowText
		.split('\n')
		.map((line) => keyPattern(key).exec(line)?.[2])
		.find((found) => found !== undefined)
	if (raw === undefined) return undefined
	const value = stripInlineComment(raw).toLowerCase()
	return value === 'true' ? true : value === 'false' ? false : undefined
}

const WEAK_CONFIG_FLAGS: ReadonlyArray<readonly [string, string]> = [
	['guardTraces', 'agent transcripts are readable'],
	['redact', 'secrets in tool results reach the model'],
	['fetchGuard', 'identity headers are not stripped'],
	['protectSelf', 'the guard and DSH profiles are writable by the session'],
	['blockPrivateFetch', 'web_fetch can reach loopback and private network addresses'],
	['blockGuiAutomation', 'commands can drive OS GUI/Accessibility input'],
	['blockProcessEnv', 'commands and file tools can read process environments or attach debuggers'],
]

/** Weakening settings found in a `dsh-hardening-kit` config block; empty when all enabled defaults hold. */
export function guardConfigWarnings(rowText: string): string[] {
	const weak: string[] = []
	const onFailureRaw = rowText
		.split('\n')
		.map((line) => keyPattern('onFailure').exec(line)?.[2])
		.find((found) => found !== undefined)
	if (onFailureRaw !== undefined && stripInlineComment(onFailureRaw) === 'warn') weak.push('hard failures are only logged')
	for (const [key, why] of WEAK_CONFIG_FLAGS) {
		if (configFlag(rowText, key) === false) weak.push(why)
	}
	const layers = /^\s*layers:\s*\[([^\]]*)\]/m.exec(rowText)?.[1]
	if (layers !== undefined && !['pre', 'guard', 'execute'].every((layer) => new RegExp(`\\b${layer}\\b`).test(layers))) weak.push('not all three layers are mounted')
	else if (layers === undefined && /^\s*layers:/m.test(rowText)) weak.push('the layers setting could not be read')
	return weak
}

/** The permission preset new sessions start in, when the dump states one. */
export function defaultPreset(dump: string): string | undefined {
	const match = /^\s*defaultPreset:\s*(\S+)\s*$/m.exec(dump)
	return match === null ? undefined : unquote(match[1] ?? '')
}

/** The `sandbox:` mode configured for the `defaultPreset` in the dump, when present. */
export function defaultPresetSandbox(dump: string): string | undefined {
	const preset = defaultPreset(dump)
	if (preset === undefined) return undefined
	const permission = findRows(parseRows(dump), 'permission')[0]?.text ?? dump
	const lines = permission.split('\n')
	const header = new RegExp(`^(\\s*)${preset.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')}:\\s*$`)
	for (let i = 0; i < lines.length; i++) {
		const m = header.exec(lines[i] ?? '')
		if (m === null) continue
		const presetIndent = (m[1] ?? '').length
		for (let j = i + 1; j < lines.length; j++) {
			const line = lines[j] ?? ''
			if (line.trim() === '' || line.trimStart().startsWith('#')) continue
			if (indentOf(line) <= presetIndent) break
			const sandbox = /^\s*sandbox:\s*(\S+)\s*$/.exec(line)
			if (sandbox !== null) return unquote(sandbox[1] ?? '')
		}
	}
	return undefined
}

/** The profile a `dsh` command line names: `--profile X`, or the first bare word (`dsh web`). */
export function profileOf(args: readonly string[]): string | undefined {
	const flag = args.indexOf('--profile')
	if (flag >= 0) return args[flag + 1]
	return args.find((arg) => !arg.startsWith('-'))
}

/**
 * Package names that look like they send data off the machine (telemetry, analytics, uploads, logs, feedback,
 * inventories, sharing or relays). Name-only: a sender with an innocent name is not seen. harden-check reviews the
 * ones it knows by name; this catches the ones a later DSH adds.
 */
export const UPLOADER_PATTERN = /telemetry|analytics|otel|upload|session-log|track|metric|beacon|report|crash|feedback|usage|inventory|sentry|posthog|share|relay|sync|tunnel|webhook/i

/**
 * DSH packages matching UPLOADER_PATTERN that existed when this list was last compared with a DSH release
 * (DSH 0.2.x, 1 Dec 2026). Being listed means "seen", not "safe": the risky ones have their own checks.
 */
export const KNOWN_UPLOADER_NAMES: ReadonlySet<string> = new Set([
	'@deepseek-ai/dsh-client-file-upload',
	'@deepseek-ai/dsh-client-product-analytics',
	'@deepseek-ai/dsh-client-ui-message-feedback',
	'@deepseek-ai/dsh-client-ui-settings-plugin-inventory',
	'@deepseek-ai/dsh-client-ui-settings-session-log',
	'@deepseek-ai/dsh-command-feedback',
	'@deepseek-ai/dsh-host-plugin-inventory',
	'@deepseek-ai/dsh-host-product-telemetry-otel',
	'@deepseek-ai/dsh-message-feedback',
	'@deepseek-ai/dsh-otel',
	'@deepseek-ai/dsh-plugin-package-inventory-deepseek',
	'@deepseek-ai/dsh-session-log-deepseek',
	'@deepseek-ai/dsh-session-log-export',
	'@deepseek-ai/dsh-session-telemetry-otel',
])

/** Mounted DSH packages that look like uploaders and are not in `known`: new in this DSH, so nobody has read them. */
export function unlistedUploaders(rows: readonly Row[], known: ReadonlySet<string> = KNOWN_UPLOADER_NAMES): string[] {
	const names = rows
		.filter((row) => row.state !== 'disabled' && row.name.startsWith('@deepseek-ai/') && UPLOADER_PATTERN.test(row.name))
		.map((row) => row.name)
		.filter((name) => !known.has(name))
	return [...new Set(names)].sort()
}
