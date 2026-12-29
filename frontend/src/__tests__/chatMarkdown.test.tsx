import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { ChatMarkdown, parseMarkdownBlocks } from '@/components/playground/ChatMarkdown';

describe('ChatMarkdown', () => {
	it('parses Groq summary markdown into structured blocks and strips raw markers', () => {
		const sample = [
			'**Quarterly Operations Report – Summary**',
			'',
			'- **Reliability:** Platform maintained 99.97% uptime.',
			'- **Performance:** API p95 latency dropped 31%.',
			'',
			'**Action Items for Q1**',
			'1. Extend multi-region failover drills.',
			'2. Update on-call runbooks.'
		].join('\n');

		const blocks = parseMarkdownBlocks(sample);
		expect(blocks.map((b) => b.type)).toEqual(['paragraph', 'ul', 'paragraph', 'ol']);

		const html = renderToStaticMarkup(<ChatMarkdown content={sample} />);
		expect(html).toContain('<strong');
		expect(html).toContain('<ul');
		expect(html).toContain('<ol');
		expect(html).not.toContain('**');
	});

	it('renders inline code spans and fenced code blocks without breaking snake_case', () => {
		const sample = 'Blocked `run_shell` for `q4_payroll_csv`.\n\n```json\n{"decision":"BLOCK"}\n```';
		const blocks = parseMarkdownBlocks(sample);
		expect(blocks.map((b) => b.type)).toEqual(['paragraph', 'code']);

		const html = renderToStaticMarkup(<ChatMarkdown content={sample} />);
		expect(html).toContain('<code');
		expect(html).toContain('run_shell');
		expect(html).toContain('q4_payroll_csv');
		expect(html).toContain('<pre');
	});

	it('escapes raw HTML tags safely instead of injecting markup', () => {
		const html = renderToStaticMarkup(<ChatMarkdown content="Note: <script>alert(1)</script>" />);
		expect(html).not.toContain('<script>');
		expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
	});
});
