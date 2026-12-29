import { useState, type MouseEvent, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { motion, useMotionValue, useReducedMotion, useSpring, useTransform } from 'framer-motion';
import {
	Activity,
	ArrowRight,
	BarChart3,
	BookOpenCheck,
	Bot,
	Fingerprint,
	FlaskConical,
	GitBranch,
	Layers,
	LayoutDashboard,
	Menu,
	Moon,
	Play,
	ScanEye,
	Settings as SettingsIcon,
	ShieldCheck,
	Sun,
	X
} from 'lucide-react';
import { fetchHealth, fetchOverviewAnalytics, queryKeys } from '@/api/client';
import { useTheme } from '@/components/common/ThemeProvider';
import { Hero3DGateScene } from '@/components/landing/Hero3DGateScene';
import { PerspectiveLatticeCanvas } from '@/components/landing/PerspectiveLatticeCanvas';
import { Button } from '@/components/ui/button';
import { cn, formatPercent } from '@/utils/format';

interface Tilt3DCardProps {
	children: ReactNode;
	className?: string;
}

function Tilt3DCard({ children, className }: Tilt3DCardProps) {
	const reduceMotion = useReducedMotion();
	const mx = useMotionValue(0);
	const my = useMotionValue(0);
	const sx = useSpring(mx, { stiffness: 190, damping: 24, mass: 0.45 });
	const sy = useSpring(my, { stiffness: 190, damping: 24, mass: 0.45 });
	const rotateX = useTransform(sy, [-0.5, 0.5], [7, -7]);
	const rotateY = useTransform(sx, [-0.5, 0.5], [-7, 7]);

	const handleMove = (event: MouseEvent<HTMLDivElement>) => {
		if (reduceMotion) return;
		const rect = event.currentTarget.getBoundingClientRect();
		mx.set((event.clientX - rect.left) / rect.width - 0.5);
		my.set((event.clientY - rect.top) / rect.height - 0.5);
	};

	const handleLeave = () => {
		mx.set(0);
		my.set(0);
	};

	return (
		<div className="perspective-stage h-full" onMouseMove={handleMove} onMouseLeave={handleLeave}>
			<motion.div
				style={reduceMotion ? undefined : { rotateX, rotateY }}
				whileHover={reduceMotion ? undefined : { y: -3 }}
				transition={{ duration: 0.18, ease: 'easeOut' }}
				className={cn(
					'preserve-3d backface-hidden h-full rounded-2xl border border-border bg-surface shadow-card transition-shadow duration-200 hover:shadow-panel',
					className
				)}
			>
				{children}
			</motion.div>
		</div>
	);
}

const PIPELINE_STAGES = [
	{
		step: '01',
		title: 'Intent & Spotlighting',
		subtitle: 'IntentCompiler + delimit()',
		description:
			'Compiles explicit user scope and wraps untrusted emails, docs, and tool outputs with AgentShield canary delimiters.',
		icon: Layers,
		accent: 'text-info-fg bg-info/10'
	},
	{
		step: '02',
		title: 'Multi-Encoding LabelStore',
		subtitle: 'EN / HI / MR + Taint Flow',
		description:
			'Scans raw, Base64, Hex, ROT13, and URL-encoded text across English, Hindi, and Marathi; propagates taint across summaries.',
		icon: ScanEye,
		accent: 'text-cyanaccent-fg bg-cyanaccent/10'
	},
	{
		step: '03',
		title: 'E0–E3 Provenance Resolver',
		subtitle: 'Argument-Level Binding',
		description:
			'Traces every sensitive tool parameter back to exact, transformed, or semantic spans before the tool executes.',
		icon: GitBranch,
		accent: 'text-warning-fg bg-warning/15'
	},
	{
		step: '04',
		title: 'Deterministic Policy Gate',
		subtitle: 'BLOCK > ASK > ALLOW',
		description:
			'Enforces deterministic rules with single-use HMAC GateCapabilityToken grants. BLOCK results in zero tool executions.',
		icon: ShieldCheck,
		accent: 'text-success-fg bg-success/10'
	},
	{
		step: '05',
		title: 'Causal Trace & Signed Audit',
		subtitle: 'Ed25519 + Advisory E4',
		description:
			'Writes SOURCE → ARGUMENT → POLICY → DECISION explanations with tamper-evident audit chains and isolated E4 replay.',
		icon: Fingerprint,
		accent: 'text-danger-fg bg-danger/10'
	}
] as const;

const CONSOLE_MODULES = [
	{
		to: '/overview',
		title: 'Overview Dashboard',
		description:
			'Live gate telemetry, ALLOW / ASK / BLOCK breakdown, recent interceptions, and Baseline vs Protected charts.',
		icon: LayoutDashboard,
		tag: 'Telemetry',
		accent: 'text-info-fg bg-info/10'
	},
	{
		to: '/playground',
		title: 'Agent Playground',
		description:
			'Run the same indirect prompt injection side-by-side in Baseline and Protected modes with the live Security Inspector.',
		icon: Bot,
		tag: 'Demo Core',
		accent: 'text-success-fg bg-success/10'
	},
	{
		to: '/trace',
		title: 'Trace Explorer',
		description:
			'Interactive React Flow causal graph linking untrusted source spans to tool arguments, E0–E3 evidence, and E4 advisories.',
		icon: GitBranch,
		tag: 'Causal Graph',
		accent: 'text-cyanaccent-fg bg-cyanaccent/10'
	},
	{
		to: '/monitor',
		title: 'Execution Monitor',
		description:
			'Complete history of inspected tool calls, paused ASK approval queues, arguments, execution counts, and timestamps.',
		icon: Activity,
		tag: 'Approvals',
		accent: 'text-warning-fg bg-warning/15'
	},
	{
		to: '/policy',
		title: 'Policy Rulebook',
		description:
			'Plain-English security rules, scoped delegation grants, version history, replay-diff testing, and operator RBAC guard.',
		icon: BookOpenCheck,
		tag: 'Governance',
		accent: 'text-info-fg bg-info/10'
	},
	{
		to: '/evaluation',
		title: 'Evaluation Lab',
		description:
			'Paired batch runner measuring Attack Success Rate, False Block Rate, accuracy, and latency across 45 synthetic fixtures.',
		icon: BarChart3,
		tag: 'Benchmarks',
		accent: 'text-danger-fg bg-danger/10'
	}
] as const;

const OWASP_LLM_2025 = [
	{ code: 'LLM01:2025', label: 'Prompt Injection' },
	{ code: 'LLM02:2025', label: 'Sensitive Info Disclosure' },
	{ code: 'LLM06:2025', label: 'Excessive Agency' },
	{ code: 'LLM07:2025', label: 'System Prompt Leakage' }
] as const;

const OWASP_AGENTIC_2026 = [
	{ code: 'ASI01:2026', label: 'Agent Goal Hijack' },
	{ code: 'ASI02:2026', label: 'Tool Misuse & Exploitation' },
	{ code: 'ASI03:2026', label: 'Identity & Privilege Abuse' },
	{ code: 'ASI06:2026', label: 'Memory & Context Poisoning' }
] as const;

export function LandingPage() {
	const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
	const { resolvedTheme, setPreference } = useTheme();
	const { data: health, isError: healthError } = useQuery({
		queryKey: queryKeys.health,
		queryFn: fetchHealth,
		retry: 1,
		refetchInterval: 15000
	});
	const { data: analytics } = useQuery({
		queryKey: queryKeys.analytics,
		queryFn: fetchOverviewAnalytics,
		retry: 1,
		refetchInterval: 15000
	});

	const online = Boolean(health?.gateActive && !healthError);
	const toggleTheme = () => setPreference(resolvedTheme === 'dark' ? 'light' : 'dark');

	return (
		<div className="min-h-screen bg-canvas text-navy">
			{/* Sticky Glass Header */}
			<header className="sticky top-0 z-40 border-b border-border/80 bg-surface/80 backdrop-blur-md">
				<div className="mx-auto flex h-16 max-w-[1440px] items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
					<Link to="/" className="flex min-w-0 items-center gap-2.5">
						<div className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-ink text-on-accent shadow-sm">
							<img src="/logo.png" alt="AEGIS" className="h-6 w-6 rounded object-contain" />
							<span
								className={cn(
									'absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full border-2 border-surface',
									online ? 'bg-success' : 'bg-slate-400'
								)}
							/>
						</div>
						<div className="min-w-0 leading-none">
							<div className="text-[15px] font-bold tracking-[0.11em] text-navy">AEGIS</div>
							<div className="mt-1 hidden truncate text-[10px] font-medium uppercase tracking-[0.09em] text-slate-500 sm:block">
								Runtime Security Control Plane
							</div>
						</div>
					</Link>

					<nav className="hidden items-center gap-6 text-xs font-semibold text-slate-600 md:flex">
						<a href="#gate-3d" className="transition-colors hover:text-navy">
							3D Gate
						</a>
						<a href="#pipeline" className="transition-colors hover:text-navy">
							Architecture
						</a>
						<a href="#modules" className="transition-colors hover:text-navy">
							Modules
						</a>
						<a href="#owasp" className="transition-colors hover:text-navy">
							OWASP
						</a>
					</nav>

					<div className="flex items-center gap-2">
						<span
							className={cn(
								'hidden items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10.5px] font-semibold xl:inline-flex',
								online
									? 'border-success/30 bg-success/[0.08] text-success-fg'
									: 'border-border bg-slate-50 text-slate-500'
							)}
						>
							<span
								className={cn(
									'h-1.5 w-1.5 rounded-full',
									online ? 'bg-success' : 'bg-slate-400'
								)}
							/>
							{online
								? `Gate Active · Policy v${health?.activePolicyVersion}`
								: 'Console Ready'}
						</span>
						<Button
							type="button"
							variant="ghost"
							size="icon-sm"
							onClick={toggleTheme}
							aria-label={`Switch to ${resolvedTheme === 'dark' ? 'light' : 'dark'} theme`}
							title={`Switch to ${resolvedTheme === 'dark' ? 'light' : 'dark'} theme`}
						>
							{resolvedTheme === 'dark' ? (
								<Sun className="h-4 w-4" />
							) : (
								<Moon className="h-4 w-4" />
							)}
						</Button>
						<Button asChild variant="outline" size="sm" className="hidden sm:inline-flex">
							<Link to="/playground">Agent Playground</Link>
						</Button>
						<Button asChild size="sm">
							<Link to="/overview">
								Open Console
								<ArrowRight className="h-3.5 w-3.5" />
							</Link>
						</Button>
						<Button
							type="button"
							variant="ghost"
							size="icon-sm"
							className="md:hidden"
							onClick={() => setMobileMenuOpen((open) => !open)}
							aria-label="Toggle navigation menu"
						>
							{mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
						</Button>
					</div>
				</div>
				{mobileMenuOpen ? (
					<div className="border-t border-border bg-surface/95 px-4 py-3 backdrop-blur-md md:hidden">
						<div className="flex flex-col gap-1 text-xs font-semibold text-slate-600">
							<a href="#gate-3d" onClick={() => setMobileMenuOpen(false)} className="rounded-lg px-2 py-2 hover:bg-slate-50 hover:text-navy">
								3D Gate
							</a>
							<a href="#pipeline" onClick={() => setMobileMenuOpen(false)} className="rounded-lg px-2 py-2 hover:bg-slate-50 hover:text-navy">
								Architecture
							</a>
							<a href="#modules" onClick={() => setMobileMenuOpen(false)} className="rounded-lg px-2 py-2 hover:bg-slate-50 hover:text-navy">
								Modules
							</a>
							<a href="#owasp" onClick={() => setMobileMenuOpen(false)} className="rounded-lg px-2 py-2 hover:bg-slate-50 hover:text-navy">
								OWASP
							</a>
							<div className="mt-2 border-t border-border pt-2">
								<Button asChild variant="outline" size="sm" className="w-full">
									<Link to="/playground" onClick={() => setMobileMenuOpen(false)}>
										Agent Playground
									</Link>
								</Button>
							</div>
						</div>
					</div>
				) : null}
			</header>

			{/* 3D Interactive Hero Section */}
			<section
				id="gate-3d"
				className="relative overflow-hidden border-b border-border bg-canvas"
			>
				<div className="dot-grid pointer-events-none absolute inset-0 opacity-45 dark:opacity-35" />
				<PerspectiveLatticeCanvas />
				<div
					aria-hidden="true"
					className="pointer-events-none absolute inset-0 bg-gradient-to-b from-canvas/40 via-transparent to-canvas"
				/>

				<div className="relative z-10 mx-auto max-w-[1440px] px-4 py-14 sm:px-6 lg:px-8 lg:py-20">
					<div className="grid grid-cols-1 items-center gap-12 lg:grid-cols-[minmax(0,1.02fr)_minmax(0,1fr)] lg:gap-10">
						{/* Left Copy & Live Telemetry */}
						<div>
							<div className="inline-flex flex-wrap items-center gap-2 rounded-full border border-border bg-surface/90 px-3 py-1 text-[11px] font-semibold text-slate-600 shadow-sm backdrop-blur">
								<span className="h-2 w-2 rounded-full bg-success" />
								<span>Incursion 2027 · Rogue Protocol RP-2</span>
								<span className="text-slate-300">|</span>
								<span className="font-mono text-info-fg">AgentShield</span>
							</div>

							<h1 className="mt-5 text-4xl font-bold leading-[1.08] tracking-tight text-navy sm:text-5xl xl:text-[54px]">
								Pre-Execution Runtime Security for{' '}
								<span className="text-success-fg">Multi-Tool AI Agents</span>
							</h1>

							<p className="mt-5 max-w-2xl text-[15px] leading-relaxed text-slate-600 sm:text-base">
								AEGIS intercepts every proposed tool call before execution—combining
								argument-level provenance (<code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[13px] font-semibold text-navy">E0–E3</code>),
								multi-encoding taint tracking, deterministic{' '}
								<code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[13px] font-semibold text-navy">ALLOW / ASK / BLOCK</code>{' '}
								enforcement, and human-readable causal traces.
							</p>

							<div className="mt-7 flex flex-wrap items-center gap-3">
								<Button asChild size="lg">
									<Link to="/overview">
										Enter Security Console
										<ArrowRight className="h-4 w-4" />
									</Link>
								</Button>
								<Button asChild variant="blue" size="lg">
									<Link to="/playground">
										<Play className="h-4 w-4" />
										Launch Attack Playground
									</Link>
								</Button>
								<Button asChild variant="outline" size="lg">
									<Link to="/evaluation">
										<FlaskConical className="h-4 w-4" />
										Run Evaluation Lab
									</Link>
								</Button>
							</div>

							{/* Real Backend Telemetry Strip (No Fabricated Metrics) */}
							<div className="mt-9 grid grid-cols-2 gap-3 sm:grid-cols-4">
								<TelemetryStat
									label="Synthetic Suite"
									value={
										health ? `${health.scenarioCount} fixtures` : '—'
									}
									hint={
										health
											? 'Attacks & benign · EN/HI/MR'
											: 'Start backend on :8000'
									}
								/>
								<TelemetryStat
									label="Tool Calls Inspected"
									value={analytics ? String(analytics.inspectedCalls) : '—'}
									hint={
										analytics
											? `Avg ${analytics.avgInspectionLatencyMs.toFixed(1)} ms latency`
											: 'Pre-execution gate'
									}
								/>
								<TelemetryStat
									label="Protected ASR"
									value={
										analytics?.protectedAsr != null
											? formatPercent(analytics.protectedAsr, 1)
											: '—'
									}
									hint={
										analytics?.baselineAsr != null
											? `vs ${formatPercent(analytics.baselineAsr, 1)} baseline`
											: 'Run Evaluation Lab'
									}
									highlight={analytics?.protectedAsr === 0}
								/>
								<TelemetryStat
									label="Ed25519 Audit"
									value={
										health?.auditRecordCount != null
											? `${health.auditRecordCount} rec`
											: '—'
									}
									hint={
										health
											? health.auditChainValid
												? 'Chain verified'
												: 'Integrity alert'
											: 'Tamper-evident log'
									}
									highlight={Boolean(health?.auditChainValid)}
								/>
							</div>
						</div>

						{/* Right Interactive 3D Gate Stack */}
						<div className="flex justify-center lg:justify-end">
							<Hero3DGateScene />
						</div>
					</div>
				</div>
			</section>

			{/* 3D Execution Architecture Pipeline */}
			<section id="pipeline" className="mx-auto max-w-[1440px] px-4 py-16 sm:px-6 lg:px-8">
				<div className="max-w-2xl">
					<div className="text-[11px] font-semibold uppercase tracking-[0.14em] text-info-fg">
						In-Path Defense Architecture
					</div>
					<h2 className="mt-2 text-2xl font-bold tracking-tight text-navy sm:text-3xl">
						Five deterministic layers between prompt and tool execution
					</h2>
					<p className="mt-2.5 text-sm leading-relaxed text-slate-600">
						Every tool invocation travels through pre-execution middleware with zero bypass
						routes. Untrusted context cannot become trusted through summarization or LLM self-approval.
					</p>
				</div>

				<div className="mt-8 grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-5">
					{PIPELINE_STAGES.map((stage) => {
						const Icon = stage.icon;
						return (
							<Tilt3DCard key={stage.step} className="flex flex-col p-5">
								<div className="flex items-center justify-between gap-2">
									<div
										className={cn(
											'flex h-9 w-9 items-center justify-center rounded-xl',
											stage.accent
										)}
									>
										<Icon className="h-[18px] w-[18px]" />
									</div>
									<span className="font-mono text-xs font-bold text-slate-400">
										{stage.step}
									</span>
								</div>
								<h3 className="mt-4 text-sm font-bold text-navy">{stage.title}</h3>
								<div className="mt-0.5 font-mono text-[10.5px] font-medium text-info-fg">
									{stage.subtitle}
								</div>
								<p className="mt-2.5 text-xs leading-relaxed text-slate-600">
									{stage.description}
								</p>
							</Tilt3DCard>
						);
					})}
				</div>
			</section>

			{/* Console Modules Grid */}
			<section
				id="modules"
				className="border-y border-border bg-surface/60"
			>
				<div className="mx-auto max-w-[1440px] px-4 py-16 sm:px-6 lg:px-8">
					<div className="flex flex-wrap items-end justify-between gap-4">
						<div className="max-w-2xl">
							<div className="text-[11px] font-semibold uppercase tracking-[0.14em] text-success-fg">
								Security Console Modules
							</div>
							<h2 className="mt-2 text-2xl font-bold tracking-tight text-navy sm:text-3xl">
								Explore every layer of the AEGIS control plane
							</h2>
						</div>
						<Button asChild variant="outline">
							<Link to="/overview">
								Open Full Console
								<ArrowRight className="h-4 w-4" />
							</Link>
						</Button>
					</div>

					<div className="mt-8 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
						{CONSOLE_MODULES.map((mod) => {
							const Icon = mod.icon;
							return (
								<Link key={mod.to} to={mod.to} className="group block h-full">
									<Tilt3DCard className="flex h-full flex-col p-6">
										<div className="flex items-center justify-between gap-2">
											<div
												className={cn(
													'flex h-10 w-10 items-center justify-center rounded-xl',
													mod.accent
												)}
											>
												<Icon className="h-5 w-5" />
											</div>
											<span className="rounded-full border border-border bg-slate-50 px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
												{mod.tag}
											</span>
										</div>
										<h3 className="mt-4 text-base font-bold text-navy group-hover:text-success-fg">
											{mod.title}
										</h3>
										<p className="mt-2 flex-1 text-xs leading-relaxed text-slate-600">
											{mod.description}
										</p>
										<div className="mt-4 inline-flex items-center gap-1.5 text-xs font-semibold text-navy group-hover:text-success-fg">
											Open module
											<ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5" />
										</div>
									</Tilt3DCard>
								</Link>
							);
						})}
					</div>
				</div>
			</section>

			{/* OWASP Edition-Qualified Coverage Strip */}
			<section id="owasp" className="mx-auto max-w-[1440px] px-4 py-14 sm:px-6 lg:px-8">
				<div className="rounded-2xl border border-border bg-surface p-6 shadow-card sm:p-8">
					<div className="flex flex-wrap items-start justify-between gap-4">
						<div className="max-w-2xl">
							<div className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-500">
								OWASP Risk Mapping · Edition-Qualified (RP-2 Section 07)
							</div>
							<h2 className="mt-1.5 text-xl font-bold text-navy sm:text-2xl">
								Aligned to OWASP LLM &amp; Agentic Top 10
							</h2>
							<p className="mt-1.5 text-xs leading-relaxed text-slate-600">
								Identifiers differ across editions (e.g. Excessive Agency is{' '}
								<code className="font-mono font-semibold text-navy">LLM06:2025</code> vs{' '}
								<code className="font-mono font-semibold text-navy">LLM03</code> in 2026),
								so every policy rule and red-team scenario states its exact edition tag.
								All testing runs in an isolated mock sandbox with inert tools and synthetic fixtures.
							</p>
						</div>
						<Button asChild variant="outline" size="sm">
							<Link to="/policy">
								Audit Policy Rules
								<ArrowRight className="h-3.5 w-3.5" />
							</Link>
						</Button>
					</div>

					<div className="mt-6 grid grid-cols-1 gap-5 md:grid-cols-2">
						<div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
							<div className="text-[10.5px] font-semibold uppercase tracking-[0.12em] text-info-fg">
								OWASP LLM Top 10 — 2025 Edition
							</div>
							<div className="mt-3 flex flex-wrap gap-2">
								{OWASP_LLM_2025.map((item) => (
									<span
										key={item.code}
										className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 py-1.5 text-[11px] shadow-sm"
									>
										<code className="font-mono font-bold text-info-fg">{item.code}</code>
										<span className="text-slate-600">{item.label}</span>
									</span>
								))}
							</div>
						</div>
						<div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
							<div className="text-[10.5px] font-semibold uppercase tracking-[0.12em] text-success-fg">
								OWASP Agentic Top 10 — Dec 2025 / 2026 Edition
							</div>
							<div className="mt-3 flex flex-wrap gap-2">
								{OWASP_AGENTIC_2026.map((item) => (
									<span
										key={item.code}
										className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-surface px-2.5 py-1.5 text-[11px] shadow-sm"
									>
										<code className="font-mono font-bold text-success-fg">{item.code}</code>
										<span className="text-slate-600">{item.label}</span>
									</span>
								))}
							</div>
						</div>
					</div>
				</div>
			</section>

			{/* Footer */}
			<footer className="border-t border-border bg-surface/80">
				<div className="mx-auto flex max-w-[1440px] flex-col items-start justify-between gap-4 px-4 py-7 text-xs text-slate-500 sm:flex-row sm:items-center sm:px-6 lg:px-8">
					<div>
						<span className="font-bold tracking-wider text-navy">AEGIS</span>
						<span className="mx-2 text-slate-300">·</span>
						<span>
							AI Agent Execution Guard &amp; Integrity System — Pre-Execution Runtime Security Control Plane.
						</span>
					</div>
					<div className="flex flex-wrap items-center gap-4 font-medium">
						<Link to="/overview" className="hover:text-navy">
							Overview
						</Link>
						<Link to="/playground" className="hover:text-navy">
							Playground
						</Link>
						<Link to="/evaluation" className="hover:text-navy">
							Evaluation Lab
						</Link>
						<Link to="/settings" className="inline-flex items-center gap-1 hover:text-navy">
							<SettingsIcon className="h-3.5 w-3.5" />
							Settings
						</Link>
					</div>
				</div>
			</footer>
		</div>
	);
}

function TelemetryStat({
	label,
	value,
	hint,
	highlight = false
}: {
	label: string;
	value: string;
	hint: string;
	highlight?: boolean;
}) {
	return (
		<div className="rounded-xl border border-border bg-surface/90 p-3.5 shadow-sm backdrop-blur">
			<div className="text-[10px] font-semibold uppercase tracking-[0.1em] text-slate-500">
				{label}
			</div>
			<div
				className={cn(
					'mt-1 text-lg font-bold tabular-nums',
					highlight ? 'text-success-fg' : 'text-navy'
				)}
			>
				{value}
			</div>
			<div className="mt-0.5 truncate text-[10.5px] text-slate-500">{hint}</div>
		</div>
	);
}
