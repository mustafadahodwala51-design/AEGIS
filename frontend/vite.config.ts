import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

const backendTarget = process.env.VITE_AEGIS_BACKEND_URL || 'http://127.0.0.1:8000';

export default defineConfig({
	plugins: [react()],
	resolve: {
		alias: {
			'@': path.resolve(__dirname, './src')
		}
	},
	build: {
		rollupOptions: {
			output: {
				manualChunks(id) {
					if (!id.includes('node_modules')) return undefined;
					if (id.includes('recharts') || id.includes('d3-')) return 'vendor-charts';
					if (id.includes('@xyflow')) return 'vendor-flow';
					if (id.includes('framer-motion') || id.includes('lucide-react') || id.includes('@radix-ui')) {
						return 'vendor-ui';
					}
					if (
						id.includes('/react/') ||
						id.includes('\\react\\') ||
						id.includes('react-dom') ||
						id.includes('react-router') ||
						id.includes('@tanstack')
					) {
						return 'vendor-react';
					}
					return undefined;
				}
			}
		}
	},
	server: {
		port: 5174,
		strictPort: false,
		proxy: {
			'/api': {
				target: backendTarget,
				changeOrigin: true
			}
		}
	}
});
