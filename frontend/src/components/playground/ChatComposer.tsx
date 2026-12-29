import { type KeyboardEvent } from 'react';
import { EyeOff, Loader2, Send, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import type { RunMode, Scenario } from '@/types';
import { cn } from '@/utils/format';

interface ChatComposerProps {
	value: string;
	onChange: (value: string) => void;
	onSend: () => void;
	busy: boolean;
	mode: RunMode;
	quickScenarios: Scenario[];
	onSelectQuickScenario: (scenarioId: string) => void;
	showSuggestions: boolean;
}

export function ChatComposer({
	value,
	onChange,
	onSend,
	busy,
	mode,
	quickScenarios,
	onSelectQuickScenario,
	showSuggestions
}: ChatComposerProps) {
	const handleKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
		if (event.key === 'Enter' && !event.shiftKey) {
			event.preventDefault();
			if (!busy && value.trim()) onSend();
		}
	};

	return (
		<div className="border-t border-slate-200 bg-surface p-3.5">
			{showSuggestions && quickScenarios.length > 0 ? (
				<div className="mb-2.5 flex flex-wrap gap-1.5">
					{quickScenarios.slice(0, 3).map((s) => (
						<button
							key={s.id}
							type="button"
							onClick={() => onSelectQuickScenario(s.id)}
							className="rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 text-[10.5px] font-medium text-slate-600 transition-colors hover:border-success/40 hover:bg-success/[0.05] hover:text-navy"
						>
							{s.title}
						</button>
					))}
				</div>
			) : null}

			<div className="flex items-end gap-2 rounded-xl border border-slate-200 bg-canvas p-2 focus-within:border-info focus-within:ring-2 focus-within:ring-info/15">
				<textarea
					aria-label="Message AEGIS Agent"
					value={value}
					onChange={(e) => onChange(e.target.value)}
					onKeyDown={handleKeyDown}
					rows={2}
					placeholder="Message AEGIS Agent… (Enter to run, Shift+Enter for new line)"
					className="subtle-scroll max-h-32 min-h-[40px] flex-1 resize-none bg-transparent px-1.5 py-1 text-xs leading-relaxed text-navy placeholder:text-slate-400 focus:outline-none"
				/>
				<Button
					size="sm"
					onClick={onSend}
					disabled={busy || !value.trim()}
					className="h-9 shrink-0 rounded-lg px-3"
				>
					{busy ? <Loader2 className="animate-spin" /> : <Send />}
					<span className="hidden sm:inline">Send</span>
				</Button>
			</div>

			<div className="mt-2 flex flex-wrap items-center justify-between gap-2 px-1 text-[10px] text-slate-500">
				<span
					className={cn(
						'inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-semibold',
						mode === 'protected'
							? 'bg-success/10 text-success-fg'
							: 'bg-danger/10 text-danger-fg'
					)}
				>
					{mode === 'protected' ? (
						<ShieldCheck className="h-3 w-3" />
					) : (
						<EyeOff className="h-3 w-3" />
					)}
					{mode === 'protected' ? 'AEGIS-Protected Mode' : 'Baseline (Unprotected) Mode'}
				</span>
				<span>Synthetic isolated sandbox · No real external targets</span>
			</div>
		</div>
	);
}
