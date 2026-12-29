import { useEffect, useState, type ReactNode } from 'react';
import { Link, NavLink, useLocation } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import {
	Activity,
	BarChart3,
	BookOpenCheck,
	Bot,
	GitBranch,
	LayoutDashboard,
	Menu,
	Settings as SettingsIcon,
	X
} from 'lucide-react';
import {
	fetchHealth,
	fetchSettings,
	getOperatorRole,
	queryKeys,
	setOperatorRole
} from '@/api/client';
import type { OperatorRole } from '@/types';
import { cn } from '@/utils/format';

const NAV_GROUPS = [
	{
		label: 'Workspace',
		items: [
			{ to: '/overview', label: 'Overview', icon: LayoutDashboard, end: true },
			{ to: '/playground', label: 'Agent Playground', icon: Bot },
			{ to: '/monitor', label: 'Execution Monitor', icon: Activity },
			{ to: '/trace', label: 'Trace Explorer', icon: GitBranch }
		]
	},
	{
		label: 'Governance',
		items: [
			{ to: '/policy', label: 'Policy Rulebook', icon: BookOpenCheck },
			{ to: '/evaluation', label: 'Evaluation Lab', icon: BarChart3 }
		]
	},
	{
		label: 'System',
		items: [{ to: '/settings', label: 'Settings', icon: SettingsIcon }]
	}
];

function BrandMark({ compact = false, workspaceName }: { compact?: boolean; workspaceName?: string }) {
	const label = workspaceName?.trim() || 'Runtime Security';
	return (
		<div className="flex min-w-0 items-center gap-2.5">
			<div className="relative flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-ink text-on-accent shadow-sm">
				<img src="/logo.png" alt="AEGIS" className="h-6 w-6 rounded object-contain" />
				<span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full border-2 border-surface bg-success" />
			</div>
			{!compact ? (
				<div className="min-w-0 leading-none">
					<div className="text-[15px] font-bold tracking-[0.09em] text-navy">AEGIS</div>
					<div
						className="mt-1 truncate text-[10px] font-medium uppercase tracking-[0.08em] text-slate-400"
						title={label}
					>
						{label}
					</div>
				</div>
			) : null}
		</div>
	);
}

function SidebarBody({
	onNavigate,
	operatorRole,
	onResetAdmin
}: {
	onNavigate?: () => void;
	operatorRole: OperatorRole;
	onResetAdmin: () => void;
}) {
	const { data: health, isError: healthError } = useQuery({
		queryKey: queryKeys.health,
		queryFn: fetchHealth,
		refetchInterval: 15000,
		retry: 1
	});
	const { data: settings } = useQuery({ queryKey: queryKeys.settings, queryFn: fetchSettings, retry: 1 });

	const online = Boolean(health?.gateActive && !healthError);
	const pending = health?.pendingApprovals ?? 0;

	return (
		<div className="flex h-full flex-col">
			<div className="flex h-16 items-center border-b border-slate-100 px-5">
				<Link
					to="/"
					onClick={onNavigate}
					title="Return to AEGIS 3D Landing Page"
					className="flex min-w-0 items-center rounded-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				>
					<BrandMark workspaceName={settings?.workspaceName} />
				</Link>
			</div>
			<nav className="subtle-scroll flex-1 overflow-y-auto px-3 py-4">
				{NAV_GROUPS.map((group) => (
					<div key={group.label} className="mb-5 last:mb-0">
						<div className="mb-1.5 px-2.5 text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-400">
							{group.label}
						</div>
						<div className="space-y-0.5">
							{group.items.map((item) => {
								const Icon = item.icon;
								return (
									<NavLink
										key={item.to}
										to={item.to}
										end={item.end}
										onClick={onNavigate}
										className={({ isActive }) =>
											cn(
												'group flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] font-medium transition-colors',
												isActive
													? 'bg-success/[0.08] text-success-fg'
													: 'text-slate-600 hover:bg-slate-100/80 hover:text-navy'
											)
										}
									>
										{({ isActive }) => (
											<>
												<Icon
													className={cn(
														'h-4 w-4 shrink-0 transition-colors',
														isActive ? 'text-success' : 'text-slate-400 group-hover:text-slate-600'
													)}
												/>
												<span className="truncate">{item.label}</span>
												{item.to === '/monitor' && pending > 0 ? (
													<span className="ml-auto rounded-full bg-warning/15 px-1.5 py-0.5 text-[10px] font-semibold tabular-nums text-warning-fg">
														{pending}
													</span>
												) : isActive ? (
													<span className="ml-auto h-1.5 w-1.5 rounded-full bg-success" />
												) : null}
											</>
										)}
									</NavLink>
								);
							})}
						</div>
					</div>
				))}
			</nav>
			<div className="border-t border-slate-100 p-3">
				<div className="rounded-xl border border-slate-200 bg-slate-50/80 p-3">
					<div className="flex items-center gap-2">
						<span className="relative flex h-2 w-2">
							<span
								className={cn(
									'relative inline-flex h-2 w-2 rounded-full',
									online ? 'bg-success' : 'bg-danger'
								)}
							/>
						</span>
						<span className="text-xs font-semibold text-navy">
							{online ? 'Runtime Gate Active' : 'Backend Offline'}
						</span>
					</div>
					<p className="mt-1.5 text-[11px] leading-relaxed text-slate-500">
						{online
							? 'Pre-execution GateMiddleware enforcing deterministic policy over isolated sandbox tools.'
							: 'Start the AEGIS FastAPI server on port 8000 to enable enforcement.'}
					</p>
					<div className="mt-2.5 space-y-1.5 border-t border-slate-200 pt-2 text-[10px] text-slate-500">
						<div className="flex items-center justify-between">
							<span className="font-medium uppercase tracking-wider">Database</span>
							<span className="font-semibold uppercase text-navy">
								{health ? health.databaseEngine : '—'}
							</span>
						</div>
						<div className="flex items-center justify-between">
							<span className="font-medium uppercase tracking-wider">Planner</span>
							<span className="font-semibold text-navy">
								{health
									? health.plannerMode === 'openai_compatible'
										? 'Live LLM'
										: 'Sandbox'
									: '—'}
							</span>
						</div>
						<div className="flex items-center justify-between">
							<span className="font-medium uppercase tracking-wider">Active policy</span>
							<span className="font-semibold text-navy">
								{health ? `v${health.activePolicyVersion}` : '—'}
							</span>
						</div>
						<div className="flex items-center justify-between">
							<span className="font-medium uppercase tracking-wider">Core engine</span>
							<span className="font-semibold text-navy">
								{health ? 'AgentShield' : '—'}
							</span>
						</div>
						<div className="flex items-center justify-between">
							<span className="font-medium uppercase tracking-wider">Audit chain</span>
							<span
								className={cn(
									'font-semibold',
									health ? (health.auditChainValid ? 'text-success-fg' : 'text-danger-fg') : 'text-navy'
								)}
							>
								{health
									? health.auditChainValid
										? `Valid (${health.auditRecordCount ?? 0})`
										: 'Tampered'
									: '—'}
							</span>
						</div>
						<div className="flex items-center justify-between gap-2 border-t border-slate-200 pt-1.5">
							<span className="font-medium uppercase tracking-wider">Operator</span>
							{operatorRole === 'viewer' ? (
								<button
									type="button"
									onClick={onResetAdmin}
									className="rounded bg-warning/15 px-1.5 py-0.5 font-semibold text-warning-fg hover:bg-warning/25"
									title="Click to restore Security Admin role"
								>
									Viewer · Reset
								</button>
							) : (
								<span className="font-semibold text-navy">Security Admin</span>
							)}
						</div>
					</div>
				</div>
			</div>
		</div>
	);
}

export function AppShell({ children }: { children: ReactNode }) {
	const [mobileOpen, setMobileOpen] = useState(false);
	const [operatorRole, setRoleState] = useState<OperatorRole>(() => getOperatorRole());
	const location = useLocation();
	const { data: settings } = useQuery({ queryKey: queryKeys.settings, queryFn: fetchSettings, retry: 1 });
	const workspaceName = settings?.workspaceName?.trim() || 'AEGIS';
	const reduceMotion = useReducedMotion();

	useEffect(() => {
		const syncRole = () => setRoleState(getOperatorRole());
		window.addEventListener('aegis-role-change', syncRole);
		window.addEventListener('storage', syncRole);
		return () => {
			window.removeEventListener('aegis-role-change', syncRole);
			window.removeEventListener('storage', syncRole);
		};
	}, []);

	const resetToAdmin = () => {
		setOperatorRole('admin');
		setRoleState('admin');
	};

	useEffect(() => {
		setMobileOpen(false);
		window.scrollTo({ top: 0 });
	}, [location.pathname]);

	useEffect(() => {
		document.title = `${workspaceName} · Runtime Security Console`;
	}, [workspaceName]);

	return (
		<div className="min-h-screen overflow-x-clip bg-canvas text-navy">
			<aside className="fixed inset-y-0 left-0 z-30 hidden w-[248px] border-r border-border bg-sidebar text-sidebar-foreground lg:block">
				<SidebarBody operatorRole={operatorRole} onResetAdmin={resetToAdmin} />
			</aside>

			{mobileOpen ? (
				<div className="fixed inset-0 z-40 lg:hidden">
					<button
						type="button"
						aria-label="Close navigation"
						className="absolute inset-0 bg-overlay/45 backdrop-blur-[1px]"
						onClick={() => setMobileOpen(false)}
					/>
					<aside className="absolute inset-y-0 left-0 w-[264px] border-r border-border bg-sidebar text-sidebar-foreground shadow-panel">
						<button
							type="button"
							aria-label="Close navigation"
							onClick={() => setMobileOpen(false)}
							className="absolute right-3 top-4 z-10 rounded-md p-1.5 text-slate-400 hover:bg-slate-100 hover:text-navy"
						>
							<X className="h-4 w-4" />
						</button>
						<SidebarBody
							onNavigate={() => setMobileOpen(false)}
							operatorRole={operatorRole}
							onResetAdmin={resetToAdmin}
						/>
					</aside>
				</div>
			) : null}

			<header className="sticky top-0 z-20 flex h-14 items-center gap-3 border-b border-border bg-sidebar/95 px-4 backdrop-blur lg:hidden">
				<button
					type="button"
					aria-label="Open navigation"
					onClick={() => setMobileOpen(true)}
					className="rounded-lg border border-slate-200 p-2 text-slate-600 hover:bg-slate-50"
				>
					<Menu className="h-4 w-4" />
				</button>
				<Link
					to="/"
					title="Return to AEGIS 3D Landing Page"
					className="flex items-center rounded-lg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
				>
					<BrandMark compact />
				</Link>
				<span className="truncate text-sm font-semibold tracking-tight text-navy">{workspaceName}</span>
				{operatorRole === 'viewer' ? (
					<button
						type="button"
						onClick={resetToAdmin}
						className="ml-auto shrink-0 rounded-full bg-warning/15 px-2 py-0.5 text-[10px] font-semibold text-warning-fg"
					>
						Read-Only Viewer
					</button>
				) : (
					<span className="ml-auto shrink-0 text-[10px] font-semibold uppercase tracking-[0.1em] text-slate-400">
						Security Console
					</span>
				)}
			</header>

			<main className="lg:pl-[248px]">
				<AnimatePresence mode="wait" initial={false}>
					<motion.div
						key={location.pathname}
						initial={reduceMotion ? false : { opacity: 0, y: 4 }}
						animate={{ opacity: 1, y: 0 }}
						exit={reduceMotion ? undefined : { opacity: 0, y: -2 }}
						transition={{ duration: 0.16, ease: 'easeOut' }}
						className="mx-auto w-full max-w-[1560px] px-3.5 py-5 pb-[max(1.5rem,env(safe-area-inset-bottom))] sm:px-6 sm:py-6 lg:px-8 lg:py-7"
					>
						{children}
					</motion.div>
				</AnimatePresence>
			</main>
		</div>
	);
}
