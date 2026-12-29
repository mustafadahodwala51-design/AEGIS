import { Fragment, type ReactNode } from 'react';
import { cn } from '@/utils/format';

export type MarkdownBlock =
	| { type: 'heading'; level: number; text: string }
	| { type: 'paragraph'; lines: string[] }
	| { type: 'ul'; items: string[] }
	| { type: 'ol'; items: string[] }
	| { type: 'code'; lang: string; code: string }
	| { type: 'blockquote'; lines: string[] }
	| { type: 'table'; headers: string[]; rows: string[][] }
	| { type: 'hr' };

const HR_RE = /^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/;
const HEADING_RE = /^\s*(#{1,6})\s+(.*?)\s*#*\s*$/;
const UL_RE = /^\s*[-*•]\s+(.+)$/;
const OL_RE = /^\s*\d+[.)]\s+(.+)$/;
const QUOTE_RE = /^\s*>\s?(.*)$/;
const TABLE_SEP_RE = /^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$/;

function splitTableRow(line: string): string[] {
	const trimmed = line.trim().replace(/^\|/, '').replace(/\|$/, '');
	return trimmed.split('|').map((cell) => cell.trim());
}

export function parseMarkdownBlocks(raw: string): MarkdownBlock[] {
	const text = raw.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
	const lines = text.split('\n');
	const blocks: MarkdownBlock[] = [];
	let i = 0;

	while (i < lines.length) {
		const line = lines[i];

		if (line.trim() === '') {
			i += 1;
			continue;
		}

		// Fenced code block
		const fenceMatch = line.match(/^\s*```([\w+-]*)\s*$/);
		if (fenceMatch) {
			const lang = fenceMatch[1] || '';
			const codeLines: string[] = [];
			i += 1;
			while (i < lines.length && !/^\s*```\s*$/.test(lines[i])) {
				codeLines.push(lines[i]);
				i += 1;
			}
			if (i < lines.length) i += 1;
			blocks.push({ type: 'code', lang, code: codeLines.join('\n') });
			continue;
		}

		// Horizontal rule
		if (HR_RE.test(line)) {
			blocks.push({ type: 'hr' });
			i += 1;
			continue;
		}

		// ATX heading
		const headingMatch = line.match(HEADING_RE);
		if (headingMatch) {
			blocks.push({
				type: 'heading',
				level: headingMatch[1].length,
				text: headingMatch[2]
			});
			i += 1;
			continue;
		}

		// GFM table
		if (line.includes('|') && i + 1 < lines.length && TABLE_SEP_RE.test(lines[i + 1])) {
			const headers = splitTableRow(line);
			const rows: string[][] = [];
			i += 2;
			while (i < lines.length && lines[i].trim() !== '' && lines[i].includes('|')) {
				rows.push(splitTableRow(lines[i]));
				i += 1;
			}
			blocks.push({ type: 'table', headers, rows });
			continue;
		}

		// Blockquote
		if (QUOTE_RE.test(line)) {
			const quoteLines: string[] = [];
			while (i < lines.length) {
				const qm = lines[i].match(QUOTE_RE);
				if (!qm) break;
				quoteLines.push(qm[1]);
				i += 1;
			}
			blocks.push({ type: 'blockquote', lines: quoteLines });
			continue;
		}

		// Unordered list
		if (UL_RE.test(line)) {
			const items: string[] = [];
			while (i < lines.length) {
				const lm = lines[i].match(UL_RE);
				if (!lm) break;
				items.push(lm[1].trim());
				i += 1;
			}
			blocks.push({ type: 'ul', items });
			continue;
		}

		// Ordered list
		if (OL_RE.test(line)) {
			const items: string[] = [];
			while (i < lines.length) {
				const om = lines[i].match(OL_RE);
				if (!om) break;
				items.push(om[1].trim());
				i += 1;
			}
			blocks.push({ type: 'ol', items });
			continue;
		}

		// Paragraph
		const paraLines: string[] = [];
		while (i < lines.length) {
			const cur = lines[i];
			if (cur.trim() === '') break;
			if (
				paraLines.length > 0 &&
				(/^\s*```/.test(cur) ||
					HR_RE.test(cur) ||
					HEADING_RE.test(cur) ||
					QUOTE_RE.test(cur) ||
					UL_RE.test(cur) ||
					OL_RE.test(cur) ||
					(cur.includes('|') && i + 1 < lines.length && TABLE_SEP_RE.test(lines[i + 1])))
			) {
				break;
			}
			paraLines.push(cur.trimEnd());
			i += 1;
		}
		blocks.push({ type: 'paragraph', lines: paraLines });
	}

	return blocks;
}

const INLINE_TOKEN_RE =
	/`([^`\n]+)`|\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)|\*\*\*([^*\n]+)\*\*\*|\*\*([^*\n]+)\*\*|__([^_\n]+)__|~~([^~\n]+)~~|\*([^*\n]+)\*/;

export function renderInlineMarkdown(text: string): ReactNode[] {
	const nodes: ReactNode[] = [];
	let rest = text;
	let key = 0;

	while (rest.length > 0) {
		const match = INLINE_TOKEN_RE.exec(rest);
		if (!match) {
			nodes.push(<Fragment key={key++}>{rest}</Fragment>);
			break;
		}

		const matchIdx = match.index;
		if (matchIdx > 0) {
			// Guard against matching single * right after whitespace/word incorrectly when paired,
			// while still allowing plain prose before tokens.
			nodes.push(<Fragment key={key++}>{rest.slice(0, matchIdx)}</Fragment>);
		}

		const full = match[0];
		if (match[1] !== undefined) {
			nodes.push(
				<code
					key={key++}
					className="rounded bg-slate-100 px-1 py-0.5 font-mono text-[11px] font-medium text-navy"
				>
					{match[1]}
				</code>
			);
		} else if (match[2] !== undefined && match[3] !== undefined) {
			nodes.push(
				<a
					key={key++}
					href={match[3]}
					target="_blank"
					rel="noopener noreferrer"
					className="font-medium text-info-fg underline underline-offset-2"
				>
					{renderInlineMarkdown(match[2])}
				</a>
			);
		} else if (match[4] !== undefined) {
			nodes.push(
				<strong key={key++} className="font-semibold text-navy">
					<em className="italic">{match[4]}</em>
				</strong>
			);
		} else if (match[5] !== undefined || match[6] !== undefined) {
			const inner = match[5] ?? match[6] ?? '';
			nodes.push(
				<strong key={key++} className="font-semibold text-navy">
					{renderInlineMarkdown(inner)}
				</strong>
			);
		} else if (match[7] !== undefined) {
			nodes.push(
				<del key={key++} className="line-through opacity-75">
					{renderInlineMarkdown(match[7])}
				</del>
			);
		} else if (match[8] !== undefined) {
			nodes.push(
				<em key={key++} className="italic">
					{renderInlineMarkdown(match[8])}
				</em>
			);
		} else {
			nodes.push(<Fragment key={key++}>{full}</Fragment>);
		}

		rest = rest.slice(matchIdx + full.length);
	}

	return nodes;
}

export function ChatMarkdown({ content, className }: { content: string; className?: string }) {
	const blocks = parseMarkdownBlocks(content);

	return (
		<div className={cn('break-words text-xs leading-relaxed text-slate-700', className)}>
			{blocks.map((block, idx) => {
				if (block.type === 'code') {
					return (
						<pre
							key={idx}
							className="subtle-scroll my-2 overflow-x-auto rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-[11px] leading-relaxed text-navy first:mt-0 last:mb-0"
						>
							<code>{block.code}</code>
						</pre>
					);
				}

				if (block.type === 'hr') {
					return <hr key={idx} className="my-2 border-slate-200" />;
				}

				if (block.type === 'heading') {
					return (
						<div
							key={idx}
							className={cn(
								'mt-2.5 font-semibold text-navy first:mt-0',
								block.level <= 2 ? 'text-[13px]' : 'text-xs'
							)}
						>
							{renderInlineMarkdown(block.text)}
						</div>
					);
				}

				if (block.type === 'blockquote') {
					return (
						<blockquote
							key={idx}
							className="my-1.5 border-l-2 border-info/50 pl-2.5 text-slate-600 first:mt-0 last:mb-0"
						>
							{block.lines.map((ln, lineIdx) => (
								<Fragment key={lineIdx}>
									{lineIdx > 0 ? <br /> : null}
									{renderInlineMarkdown(ln)}
								</Fragment>
							))}
						</blockquote>
					);
				}

				if (block.type === 'table') {
					return (
						<div
							key={idx}
							className="subtle-scroll my-2 overflow-x-auto rounded-lg border border-slate-200 first:mt-0 last:mb-0"
						>
							<table className="w-full border-collapse text-left text-[11px]">
								<thead className="bg-slate-50 text-navy">
									<tr>
										{block.headers.map((header, hIdx) => (
											<th
												key={hIdx}
												className="border-b border-slate-200 px-2.5 py-1.5 font-semibold"
											>
												{renderInlineMarkdown(header)}
											</th>
										))}
									</tr>
								</thead>
								<tbody>
									{block.rows.map((row, rIdx) => (
										<tr key={rIdx} className="border-b border-slate-100 last:border-b-0">
											{row.map((cell, cIdx) => (
												<td key={cIdx} className="px-2.5 py-1.5 align-top text-slate-700">
													{renderInlineMarkdown(cell)}
												</td>
											))}
										</tr>
									))}
								</tbody>
							</table>
						</div>
					);
				}

				if (block.type === 'ul') {
					return (
						<ul key={idx} className="my-1.5 list-disc space-y-1 pl-4 first:mt-0 last:mb-0">
							{block.items.map((item, itemIdx) => (
								<li key={itemIdx}>{renderInlineMarkdown(item)}</li>
							))}
						</ul>
					);
				}

				if (block.type === 'ol') {
					return (
						<ol key={idx} className="my-1.5 list-decimal space-y-1 pl-4 first:mt-0 last:mb-0">
							{block.items.map((item, itemIdx) => (
								<li key={itemIdx}>{renderInlineMarkdown(item)}</li>
							))}
						</ol>
					);
				}

				return (
					<p key={idx} className="my-1.5 leading-relaxed first:mt-0 last:mb-0">
						{block.lines.map((ln, lineIdx) => (
							<Fragment key={lineIdx}>
								{lineIdx > 0 ? <br /> : null}
								{renderInlineMarkdown(ln)}
							</Fragment>
						))}
					</p>
				);
			})}
		</div>
	);
}
