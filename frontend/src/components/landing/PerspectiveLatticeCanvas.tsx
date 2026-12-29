import { useEffect, useRef } from 'react';
import { useReducedMotion } from 'framer-motion';
import { useTheme } from '@/components/common/ThemeProvider';

interface Node3D {
	x: number;
	y: number;
	z: number;
	vx: number;
	vy: number;
	vz: number;
	kind: 'trusted' | 'telemetry' | 'cyan' | 'blocked';
	size: number;
	phase: number;
}

const NODE_COUNT = 38;
const WORLD_X = 520;
const WORLD_Y = 300;
const WORLD_Z = 520;
const FOV = 620;

const PALETTE = {
	trusted: '33, 135, 73',
	telemetry: '40, 120, 240',
	cyan: '32, 185, 205',
	blocked: '217, 75, 75'
} as const;

function createNodes(): Node3D[] {
	const kinds: Node3D['kind'][] = [
		'trusted',
		'telemetry',
		'cyan',
		'telemetry',
		'trusted',
		'blocked'
	];
	return Array.from({ length: NODE_COUNT }, (_, idx) => {
		// Deterministic seeded spread so initial render is balanced across the viewport
		const s1 = Math.sin((idx + 1) * 12.9898) * 43758.5453;
		const s2 = Math.sin((idx + 1) * 78.233) * 24634.6345;
		const s3 = Math.sin((idx + 1) * 39.425) * 19532.1234;
		const r1 = s1 - Math.floor(s1);
		const r2 = s2 - Math.floor(s2);
		const r3 = s3 - Math.floor(s3);
		const kind = idx % 9 === 0 ? 'blocked' : kinds[idx % (kinds.length - 1)];
		return {
			x: (r1 - 0.5) * 2 * WORLD_X,
			y: (r2 - 0.5) * 2 * WORLD_Y,
			z: r3 * WORLD_Z + 80,
			vx: ((r2 - 0.5) * 0.22) || 0.08,
			vy: ((r3 - 0.5) * 0.14) || -0.06,
			vz: ((r1 - 0.5) * 0.18) || 0.07,
			kind,
			size: kind === 'blocked' ? 3.2 : 1.8 + r1 * 1.9,
			phase: r2 * Math.PI * 2
		};
	});
}

export function PerspectiveLatticeCanvas({ className }: { className?: string }) {
	const canvasRef = useRef<HTMLCanvasElement | null>(null);
	const reduceMotion = useReducedMotion();
	const { resolvedTheme } = useTheme();

	useEffect(() => {
		const canvas = canvasRef.current;
		if (!canvas) return;
		const ctx = canvas.getContext('2d');
		if (!ctx) return;

		const isDark = resolvedTheme === 'dark';
		const nodes = createNodes();
		const pointer = { x: 0, y: 0, tx: 0, ty: 0 };
		let width = 0;
		let height = 0;
		let rafId = 0;
		let t = 0;

		const resize = () => {
			const parent = canvas.parentElement;
			const rect = parent
				? parent.getBoundingClientRect()
				: { width: window.innerWidth, height: 680 };
			const dpr = Math.min(window.devicePixelRatio || 1, 2);
			width = Math.max(1, Math.floor(rect.width));
			height = Math.max(1, Math.floor(rect.height));
			canvas.width = Math.floor(width * dpr);
			canvas.height = Math.floor(height * dpr);
			canvas.style.width = `${width}px`;
			canvas.style.height = `${height}px`;
			ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
		};

		const project = (x: number, y: number, z: number) => {
			const px = x - pointer.x * 75;
			const py = y - pointer.y * 42;
			const pz = z;
			const scale = FOV / (FOV + pz);
			return {
				sx: width * 0.54 + px * scale,
				sy: height * 0.48 + py * scale,
				scale
			};
		};

		const drawGrid = (driftZ: number) => {
			const gridColor = isDark ? '130, 145, 168' : '100, 116, 139';
			const floorY = 235;
			const gridSpan = 680;
			const cols = 12;
			const rows = 10;

			ctx.lineWidth = 1;
			// Longitudinal depth lines
			for (let i = -cols / 2; i <= cols / 2; i++) {
				const x = (i / (cols / 2)) * gridSpan;
				const pNear = project(x, floorY, 40);
				const pFar = project(x, floorY, WORLD_Z + 220);
				const grad = ctx.createLinearGradient(pNear.sx, pNear.sy, pFar.sx, pFar.sy);
				grad.addColorStop(0, `rgba(${gridColor}, ${isDark ? 0.16 : 0.14})`);
				grad.addColorStop(1, `rgba(${gridColor}, 0)`);
				ctx.strokeStyle = grad;
				ctx.beginPath();
				ctx.moveTo(pNear.sx, pNear.sy);
				ctx.lineTo(pFar.sx, pFar.sy);
				ctx.stroke();
			}

			// Lateral receding horizon lines
			for (let r = 0; r < rows; r++) {
				const z = ((r * 70 + driftZ) % (rows * 70)) + 40;
				const pLeft = project(-gridSpan, floorY, z);
				const pRight = project(gridSpan, floorY, z);
				const fade = Math.max(0, 1 - z / (rows * 70 + 80));
				ctx.strokeStyle = `rgba(${gridColor}, ${fade * (isDark ? 0.18 : 0.14)})`;
				ctx.beginPath();
				ctx.moveTo(pLeft.sx, pLeft.sy);
				ctx.lineTo(pRight.sx, pRight.sy);
				ctx.stroke();
			}
		};

		const renderFrame = (animate: boolean) => {
			if (animate) {
				t += 0.016;
				pointer.x += (pointer.tx - pointer.x) * 0.05;
				pointer.y += (pointer.ty - pointer.y) * 0.05;
			}

			ctx.clearRect(0, 0, width, height);
			drawGrid(animate ? (t * 28) % 70 : 18);

			const projected = nodes.map((n) => {
				if (animate) {
					n.x += n.vx;
					n.y += n.vy;
					n.z += n.vz;
					if (n.x < -WORLD_X || n.x > WORLD_X) n.vx *= -1;
					if (n.y < -WORLD_Y || n.y > WORLD_Y) n.vy *= -1;
					if (n.z < 60 || n.z > WORLD_Z + 120) n.vz *= -1;
				}
				const p = project(n.x, n.y, n.z);
				return { node: n, ...p };
			});

			// Connecting filaments between nearby nodes in 3D space
			for (let i = 0; i < projected.length; i++) {
				const a = projected[i];
				for (let j = i + 1; j < projected.length; j++) {
					const b = projected[j];
					const dx = a.node.x - b.node.x;
					const dy = a.node.y - b.node.y;
					const dz = a.node.z - b.node.z;
					const dist = Math.sqrt(dx * dx + dy * dy + dz * dz);
					if (dist < 235) {
						const alpha = (1 - dist / 235) * (isDark ? 0.24 : 0.19) * Math.min(a.scale, b.scale);
						const color =
							a.node.kind === 'blocked' || b.node.kind === 'blocked'
								? PALETTE.blocked
								: a.node.kind === 'trusted' && b.node.kind === 'trusted'
									? PALETTE.trusted
									: PALETTE.telemetry;
						ctx.strokeStyle = `rgba(${color}, ${alpha.toFixed(3)})`;
						ctx.lineWidth = a.node.kind === 'blocked' || b.node.kind === 'blocked' ? 1.15 : 0.85;
						ctx.beginPath();
						ctx.moveTo(a.sx, a.sy);
						ctx.lineTo(b.sx, b.sy);
						ctx.stroke();
					}
				}
			}

			// Draw depth-sorted telemetry nodes
			projected.sort((a, b) => b.node.z - a.node.z);
			for (const p of projected) {
				const rgb = PALETTE[p.node.kind];
				const r = Math.max(1.2, p.node.size * p.scale * 1.15);
				const pulse =
					p.node.kind === 'blocked' ? (Math.sin(t * 2.2 + p.node.phase) + 1) * 0.5 : 0;

				// Intercepted crimson attack pulses expand and dissipate
				if (p.node.kind === 'blocked') {
					const ringR = r + 3 + pulse * 13;
					const ringAlpha = (1 - pulse) * (isDark ? 0.42 : 0.34);
					ctx.strokeStyle = `rgba(${rgb}, ${ringAlpha.toFixed(3)})`;
					ctx.lineWidth = 1.2;
					ctx.beginPath();
					ctx.arc(p.sx, p.sy, ringR, 0, Math.PI * 2);
					ctx.stroke();
				}

				// Soft ambient halo
				const halo = ctx.createRadialGradient(p.sx, p.sy, 0, p.sx, p.sy, r * 3.8);
				halo.addColorStop(0, `rgba(${rgb}, ${(isDark ? 0.36 : 0.24) * p.scale})`);
				halo.addColorStop(1, `rgba(${rgb}, 0)`);
				ctx.fillStyle = halo;
				ctx.beginPath();
				ctx.arc(p.sx, p.sy, r * 3.8, 0, Math.PI * 2);
				ctx.fill();

				// Solid node core
				ctx.fillStyle = `rgba(${rgb}, ${Math.min(0.92, (isDark ? 0.85 : 0.72) * p.scale + 0.1)})`;
				ctx.beginPath();
				ctx.arc(p.sx, p.sy, r, 0, Math.PI * 2);
				ctx.fill();
			}

			if (animate) {
				rafId = window.requestAnimationFrame(() => renderFrame(true));
			}
		};

		const onMouseMove = (event: MouseEvent) => {
			pointer.tx = (event.clientX / Math.max(1, window.innerWidth) - 0.5) * 2;
			pointer.ty = (event.clientY / Math.max(1, window.innerHeight) - 0.5) * 2;
		};

		resize();
		window.addEventListener('resize', resize);

		if (reduceMotion) {
			renderFrame(false);
		} else {
			window.addEventListener('mousemove', onMouseMove, { passive: true });
			renderFrame(true);
		}

		return () => {
			window.removeEventListener('resize', resize);
			window.removeEventListener('mousemove', onMouseMove);
			if (rafId) window.cancelAnimationFrame(rafId);
		};
	}, [reduceMotion, resolvedTheme]);

	return (
		<canvas
			ref={canvasRef}
			aria-hidden="true"
			className={className ?? 'pointer-events-none absolute inset-0 h-full w-full'}
		/>
	);
}
