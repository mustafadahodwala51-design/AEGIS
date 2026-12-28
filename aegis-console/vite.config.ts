import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

const backendTarget = process.env.AEGIS_BACKEND_URL || 'http://127.0.0.1:8080';

export default defineConfig({
	plugins: [react()],
	resolve: {
		alias: {
			'@': path.resolve(__dirname, './src')
		}
	},
	server: {
		port: 5174,
		strictPort: false,
		proxy: {
			'/api': {
				target: backendTarget,
				changeOrigin: true,
				xfwd: true
			}
		}
	}
});
