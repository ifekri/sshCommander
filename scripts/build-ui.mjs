import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const cssPath = path.join(ROOT, 'ui', 'src', 'styles.css');
const jsEntry = path.join(ROOT, 'ui', 'src', 'app.js');
const templatePath = path.join(ROOT, 'ui', 'template.html');
const outHtmlPath = path.join(ROOT, 'ui', 'app.html');

const bundled = await esbuild.build({
  entryPoints: [jsEntry],
  bundle: true,
  format: 'esm',
  minify: true,
  target: ['es2022'],
  write: false,
});

const jsCode = bundled.outputFiles[0].text.replace(/<\/script>/gi, '<\\/script>');
const cssCode = fs.readFileSync(cssPath, 'utf8');
const template = fs.readFileSync(templatePath, 'utf8');

const finalHtml = template
  .replace('/*__INLINE_CSS__*/', () => cssCode)
  .replace('/*__INLINE_JS__*/', () => jsCode);

fs.writeFileSync(outHtmlPath, finalHtml, 'utf8');
const sizeKb = (Buffer.byteLength(finalHtml, 'utf8') / 1024).toFixed(1);
console.log(`Built ${outHtmlPath} (${sizeKb} KiB)`);
