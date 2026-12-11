import { build } from 'esbuild';
import { copyFile, mkdir } from 'node:fs/promises';

await mkdir('dist', { recursive: true });
await Promise.all([
  copyFile('src/index.html', 'dist/index.html'),
  build({ entryPoints: ['src/app.jsx'], bundle: true, minify: true,
    outdir: 'dist', target: 'es2022', define: { 'process.env.NODE_ENV': '"production"' } }),
]);
