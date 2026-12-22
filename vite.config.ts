import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'lms-xmss-python-kit.zip', prefix: 'lms-xmss-python-kit' }),
  ],
  base: '/crypto-lab-lms-xmss/',
  build: { target: 'es2022' },
});
