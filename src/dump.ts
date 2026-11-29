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

/** The permission preset new sessions start in, when the dump states one. */
export function defaultPreset(dump: string): string | undefined {
	const match = /^\s*defaultPreset:\s*(\S+)\s*$/m.exec(dump)
	return match === null ? undefined : unquote(match[1] ?? '')
}

/** The profile a `dsh` command line names: `--profile X`, or the first bare word (`dsh web`). */
export function profileOf(args: readonly string[]): string | undefined {
	const flag = args.indexOf('--profile')
	if (flag >= 0) return args[flag + 1]
	return args.find((arg) => !arg.startsWith('-'))
}
