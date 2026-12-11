import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const srcPath = path.join(rootDir, 'node_modules/@secondts/bark/web/bark_ffi_wasm_bg.wasm');
const dstDir = path.join(rootDir, 'public');
const dstPath = path.join(dstDir, 'bark_ffi_wasm_bg.wasm');

// Pinned SHA-256 for @secondts/bark@0.29.0 bark_ffi_wasm_bg.wasm (F-07 supply-chain verification)
const EXPECTED_SHA256 = 'b0d70f9e2f81432f001a408faf91bd1d78b8fbaaf9fde54c5a900efbeb4a1f08';

const wasmBytes = fs.readFileSync(srcPath);
const actualHash = crypto.createHash('sha256').update(wasmBytes).digest('hex');

if (actualHash !== EXPECTED_SHA256) {
  console.error(`[sync-wasm] SHA-256 mismatch for bark_ffi_wasm_bg.wasm!`);
  console.error(`  Expected: ${EXPECTED_SHA256}`);
  console.error(`  Actual:   ${actualHash}`);
  process.exit(1);
}

fs.mkdirSync(dstDir, { recursive: true });
fs.writeFileSync(dstPath, wasmBytes);
console.log(`[sync-wasm] Verified SHA-256 (${actualHash.slice(0, 16)}...) -> public/bark_ffi_wasm_bg.wasm`);
