import { Suspense, lazy } from 'react';
import { BrowserRouter, Navigate, Outlet, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppShell } from '@/layouts/AppShell';
import { ThemeProvider } from '@/components/common/ThemeProvider';

const LandingPage = lazy(() =>
	import('@/pages/Landing/LandingPage').then((m) => ({ default: m.LandingPage }))
);
const OverviewPage = lazy(() =>
	import('@/pages/Overview/OverviewPage').then((m) => ({ default: m.OverviewPage }))
);
const PlaygroundPage = lazy(() =>
	import('@/pages/AgentPlayground/PlaygroundPage').then((m) => ({ default: m.PlaygroundPage }))
);
const MonitorPage = lazy(() =>
	import('@/pages/ExecutionMonitor/MonitorPage').then((m) => ({ default: m.MonitorPage }))
);
const TraceExplorerPage = lazy(() =>
	import('@/pages/TraceExplorer/TraceExplorerPage').then((m) => ({
		default: m.TraceExplorerPage
	}))
);
const PolicyPage = lazy(() =>
	import('@/pages/PolicyRulebook/PolicyPage').then((m) => ({ default: m.PolicyPage }))
);
const EvaluationPage = lazy(() =>
	import('@/pages/EvaluationLab/EvaluationPage').then((m) => ({ default: m.EvaluationPage }))
);
const SettingsPage = lazy(() =>
	import('@/pages/Settings/SettingsPage').then((m) => ({ default: m.SettingsPage }))
);

const queryClient = new QueryClient({
	defaultOptions: {
		queries: {
			refetchOnWindowFocus: false,
			staleTime: 500
		}
	}
});

function RouteFallback() {
	return <div className="py-16 text-center text-xs text-slate-500">Loading view…</div>;
}

function ConsoleLayout() {
	return (
		<AppShell>
			<Suspense fallback={<RouteFallback />}>
				<Outlet />
			</Suspense>
		</AppShell>
	);
}

export default function App() {
	return (
		<QueryClientProvider client={queryClient}>
			<ThemeProvider>
				<BrowserRouter>
					<Routes>
						<Route
							path="/"
							element={
								<Suspense fallback={<RouteFallback />}>
									<LandingPage />
								</Suspense>
							}
						/>
						<Route element={<ConsoleLayout />}>
							<Route path="/overview" element={<OverviewPage />} />
							<Route path="/playground" element={<PlaygroundPage />} />
							<Route path="/monitor" element={<MonitorPage />} />
							<Route path="/trace" element={<TraceExplorerPage />} />
							<Route path="/policy" element={<PolicyPage />} />
							<Route path="/evaluation" element={<EvaluationPage />} />
							<Route path="/settings" element={<SettingsPage />} />
						</Route>
						<Route path="/dashboard" element={<Navigate to="/overview" replace />} />
						<Route path="*" element={<Navigate to="/" replace />} />
					</Routes>
				</BrowserRouter>
			</ThemeProvider>
		</QueryClientProvider>
	);
}
