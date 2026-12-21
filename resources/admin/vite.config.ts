import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

export default defineConfig({
    plugins: [react()],
    build: {
        outDir: '../dist/admin',
        emptyOutDir: true,
        manifest: 'manifest.json',
        rollupOptions: {
            input: 'js/app.tsx',
        },
    },
    test: {
        environment: 'jsdom',
        globals: true,
        setupFiles: './js/setupTests.ts',
    },
})
