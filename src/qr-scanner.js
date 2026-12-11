/**
 * Keel Camera & Image QR Scanner + BIP-321 Payment Payload Parser
 * - Progressive getUserMedia constraints with universal fallback (iOS Safari, PWA, Android Chrome, Firefox, Desktop)
 * - Monotonic session cancellation guard so rapid open/close/flip never leaks camera locks
 * - Uses native BarcodeDetector when available, with high-res + center-crop jsQR fallback (supports inverted dark-mode QRs)
 * - Supports both native mobile "Take Photo" camera capture and uploaded QR images/screenshots
 * - Strictly cleans up camera MediaStreamTracks on stop/close/error/lock
 * - Routes every decoded payload through Keel's homoglyph & bounds checks
 */

import jsQR from 'jsqr';
import { BARK_CONSTANTS, scanDestinationSafety } from './zero-loss-engine.js';

const MAX_QR_LENGTH = 4096;

/**
 * Parse a raw scanned QR payload (BIP-321 URI, Lightning URI/invoice, Ark address, or L1 address).
 * Returns { destination, amountSats, note, safety } or throws on malformed/oversized input.
 */
export function parseScannedPaymentPayload(rawText) {
  const trimmed = String(rawText ?? '').trim();
  if (!trimmed) {
    throw new Error('QR code was empty.');
  }
  if (trimmed.length > MAX_QR_LENGTH) {
    throw new Error('Scanned QR payload exceeds maximum safe length.');
  }

  const safety = scanDestinationSafety(trimmed);

  // Strip optional `lightning:` scheme prefix so Bark parses BOLT11 / LNURL / Lightning Address cleanly
  if (/^lightning:/i.test(trimmed)) {
    return {
      destination: trimmed.slice('lightning:'.length).trim(),
      amountSats: null,
      note: '',
      safety,
    };
  }

  // Handle BIP-21 / BIP-321 (`bitcoin:...`) with strict duplicate/malformed amount & req-* checks (R4-06)
  if (/^bitcoin:/i.test(trimmed)) {
    const qIdx = trimmed.indexOf('?');
    let amountSats = null;
    let note = '';

    if (qIdx !== -1) {
      const params = new URLSearchParams(trimmed.slice(qIdx + 1));
      for (const key of params.keys()) {
        if (/^req-/i.test(key)) {
          throw new Error(`Unsupported required BIP-21 parameter: ${key}`);
        }
      }
      const allAmounts = params.getAll('amount');
      if (allAmounts.length > 1) {
        throw new Error('QR payment URI contains conflicting duplicate amount parameters.');
      }
      if (allAmounts.length === 1) {
        const amtStr = allAmounts[0].trim();
        const match = /^(\d+)(?:\.(\d{1,8}))?$/.exec(amtStr);
        if (!match) {
          throw new Error('QR payment URI contains an invalid BTC amount format.');
        }
        const wholeBtc = BigInt(match[1]);
        const fracSats = BigInt((match[2] || '').padEnd(8, '0'));
        const totalSatsBig = wholeBtc * 100_000_000n + fracSats;
        if (totalSatsBig <= 0n || totalSatsBig > BigInt(BARK_CONSTANTS.MAX_SUPPLY_SATS)) {
          throw new Error('QR payment URI amount is out of valid Bitcoin range.');
        }
        amountSats = Number(totalSatsBig);
      }
      note = (params.get('message') || params.get('label') || '').trim().slice(0, 120);
    }

    return {
      destination: trimmed,
      amountSats,
      note,
      safety,
    };
  }

  // Plain Ark address, Lightning invoice/address, or on-chain address
  return {
    destination: trimmed,
    amountSats: null,
    note: '',
    safety,
  };
}

const MAX_QR_IMAGE_BYTES = 15 * 1024 * 1024;

async function loadImageSource(file) {
  if (typeof createImageBitmap === 'function') {
    try {
      const bitmap = await createImageBitmap(file);
      return {
        source: bitmap,
        width: bitmap.width,
        height: bitmap.height,
        cleanup: () => bitmap.close?.(),
      };
    } catch {
      // Fallback to HTMLImageElement + object URL (some mobile WebViews / formats)
    }
  }

  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      resolve({
        source: img,
        width: img.naturalWidth || img.width,
        height: img.naturalHeight || img.height,
        cleanup: () => URL.revokeObjectURL(url),
      });
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error('Could not read that image file. Try a PNG or JPEG screenshot.'));
    };
    img.src = url;
  });
}

function tryDecodeCanvas(source, srcW, srcH, maxDim) {
  const scale = Math.min(1, maxDim / Math.max(srcW, srcH));
  const width = Math.max(1, Math.round(srcW * scale));
  const height = Math.max(1, Math.round(srcH * scale));
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(source, 0, 0, width, height);
  const imageData = ctx.getImageData(0, 0, width, height);
  const decoded = jsQR(imageData.data, width, height, { inversionAttempts: 'attemptBoth' });
  return decoded?.data || null;
}

/**
 * Decode a QR code from an uploaded image or native camera photo via jsQR.
 */
export async function decodeQrFromImageFile(file) {
  if (!file) throw new Error('No image selected.');
  if (typeof file.size === 'number' && file.size > MAX_QR_IMAGE_BYTES) {
    throw new Error('QR image file exceeds 15 MB limit.');
  }

  const loaded = await loadImageSource(file);
  try {
    // Try crisp high-res first, then slightly softer downsample (helps noisy 12MP mobile photos)
    for (const maxDim of [1400, 900, 560]) {
      const hit = tryDecodeCanvas(loaded.source, loaded.width, loaded.height, maxDim);
      if (hit) return hit;
    }
    throw new Error('No readable QR code found in that image. Make sure the full QR square is sharp and well-lit.');
  } finally {
    loaded.cleanup();
  }
}

function stopMediaStream(stream) {
  if (!stream) return;
  for (const track of stream.getTracks()) {
    try {
      track.stop();
    } catch {
      // ignore
    }
  }
}

function buildFriendlyCameraError(err) {
  const name = err?.name || '';
  if (name === 'NotAllowedError' || name === 'PermissionDeniedError') {
    return new Error(
      'Camera permission denied. Allow camera access in your browser settings, or tap "Take Photo" / "Upload Image" below.'
    );
  }
  if (name === 'NotFoundError' || name === 'DevicesNotFoundError') {
    return new Error('No camera detected on this device. Use "Upload Image" below.');
  }
  if (name === 'NotReadableError' || name === 'TrackStartError') {
    return new Error('Camera is busy in another app or tab. Close other camera apps and tap "Retry Camera", or use "Take Photo".');
  }
  if (name === 'OverconstrainedError' || name === 'ConstraintNotSatisfiedError') {
    return new Error('Could not match requested camera mode. Tap "Retry Camera" or use "Take Photo" below.');
  }
  if (name === 'SecurityError') {
    return new Error('Live camera blocked by browser security context. Open Keel in Safari/Chrome over HTTPS or use "Take Photo".');
  }
  return new Error(`Could not start live camera (${err?.message || 'unknown error'}). Use "Take Photo" or "Upload Image" below.`);
}

async function waitForVideoReady(videoEl, timeoutMs = 2500) {
  if (videoEl.readyState >= 1 && videoEl.videoWidth > 0) return;
  await new Promise((resolve) => {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      videoEl.removeEventListener('loadedmetadata', done);
      videoEl.removeEventListener('loadeddata', done);
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(done, timeoutMs);
    videoEl.addEventListener('loadedmetadata', done, { once: true });
    videoEl.addEventListener('loadeddata', done, { once: true });
  });
}

export class QrCameraScanner {
  constructor() {
    this.stream = null;
    this.videoEl = null;
    this.canvas = null;
    this.ctx = null;
    this.rafId = null;
    this.running = false;
    this.lastScanTs = 0;
    this.scanTick = 0;
    this.facingMode = 'environment';
    this.barcodeDetector = null;
    this._sessionId = 0;
  }

  async _acquireStream(facingMode, preferExact = false) {
    const attempts = [];
    if (preferExact) {
      attempts.push({
        audio: false,
        video: {
          facingMode: { exact: facingMode },
          width: { ideal: 1280 },
          height: { ideal: 720 },
        },
      });
    }
    attempts.push(
      {
        audio: false,
        video: {
          facingMode: { ideal: facingMode },
          width: { ideal: 1280 },
          height: { ideal: 720 },
        },
      },
      {
        audio: false,
        video: { facingMode },
      },
      {
        audio: false,
        video: true,
      }
    );

    let lastErr = null;
    for (const constraints of attempts) {
      try {
        return await navigator.mediaDevices.getUserMedia(constraints);
      } catch (err) {
        lastErr = err;
        // Never retry if user denied permission or browser security policy forbids camera
        if (
          err?.name === 'NotAllowedError' ||
          err?.name === 'PermissionDeniedError' ||
          err?.name === 'SecurityError' ||
          err?.name === 'NotFoundError'
        ) {
          throw err;
        }
      }
    }
    throw lastErr || new Error('Camera unavailable');
  }

  async start(videoEl, { onResult, onError, facingMode, preferExact = false } = {}) {
    this.stop();
    const sessionId = ++this._sessionId;
    this.videoEl = videoEl;
    if (facingMode) this.facingMode = facingMode;

    if (typeof window !== 'undefined' && window.isSecureContext === false) {
      const err = new Error(
        'Live camera requires HTTPS (or localhost). Open Keel over HTTPS or tap "Take Photo" / "Upload Image" below.'
      );
      onError?.(err);
      throw err;
    }

    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== 'function') {
      const err = new Error(
        'Live camera is unavailable in this browser/WebView. Open Keel in Safari/Chrome or tap "Take Photo" / "Upload Image" below.'
      );
      onError?.(err);
      throw err;
    }

    let acquiredStream = null;
    try {
      acquiredStream = await this._acquireStream(this.facingMode, preferExact);
    } catch (err) {
      if (sessionId !== this._sessionId) return;
      const friendly = buildFriendlyCameraError(err);
      onError?.(friendly);
      throw friendly;
    }

    // If modal was closed or Flip Camera was tapped while waiting for permission, clean up immediately
    if (sessionId !== this._sessionId) {
      stopMediaStream(acquiredStream);
      return;
    }

    this.stream = acquiredStream;

    // Hint continuous autofocus on mobile cameras that support it
    try {
      const [videoTrack] = this.stream.getVideoTracks();
      const caps = videoTrack?.getCapabilities?.();
      if (caps?.focusMode && caps.focusMode.includes('continuous')) {
        await videoTrack.applyConstraints({ advanced: [{ focusMode: 'continuous' }] });
      }
    } catch {
      // Optional enhancement; ignore if unsupported
    }

    // Configure inline muted playback BEFORE attaching srcObject (required for iOS Safari / PWA)
    this.videoEl.muted = true;
    this.videoEl.defaultMuted = true;
    this.videoEl.autoplay = true;
    this.videoEl.playsInline = true;
    this.videoEl.setAttribute('muted', '');
    this.videoEl.setAttribute('autoplay', '');
    this.videoEl.setAttribute('playsinline', 'true');
    this.videoEl.setAttribute('webkit-playsinline', 'true');
    this.videoEl.srcObject = this.stream;

    try {
      await waitForVideoReady(this.videoEl);
      if (sessionId !== this._sessionId) {
        stopMediaStream(acquiredStream);
        return;
      }
      await this.videoEl.play();
    } catch (err) {
      this.stop();
      if (sessionId !== this._sessionId) return;
      const friendly = new Error(
        `Camera stream started but video preview could not play (${err?.name || 'playback blocked'}). Tap "Retry Camera" or "Take Photo" below.`
      );
      onError?.(friendly);
      throw friendly;
    }

    if (sessionId !== this._sessionId) {
      this.stop();
      return;
    }

    if (typeof window !== 'undefined' && 'BarcodeDetector' in window) {
      try {
        const supported = await window.BarcodeDetector.getSupportedFormats?.();
        if (!supported || supported.includes('qr_code')) {
          this.barcodeDetector = new window.BarcodeDetector({ formats: ['qr_code'] });
        }
      } catch {
        this.barcodeDetector = null;
      }
    }

    if (sessionId !== this._sessionId) {
      this.stop();
      return;
    }

    this.canvas = document.createElement('canvas');
    this.ctx = this.canvas.getContext('2d', { willReadFrequently: true });
    this.running = true;
    this.scanTick = 0;

    const tick = async (ts) => {
      if (!this.running || !this.videoEl || sessionId !== this._sessionId) return;
      if (ts - this.lastScanTs >= 120 && this.videoEl.readyState >= 2) {
        this.lastScanTs = ts;
        try {
          const decodedText = await this._decodeCurrentFrame();
          if (decodedText && sessionId === this._sessionId) {
            this.stop();
            onResult?.(decodedText);
            return;
          }
        } catch {
          // ignore transient frame decode error
        }
      }
      if (this.running && sessionId === this._sessionId) {
        this.rafId = requestAnimationFrame(tick);
      }
    };
    this.rafId = requestAnimationFrame(tick);
  }

  async _decodeCurrentFrame() {
    const v = this.videoEl;
    if (!v || !v.videoWidth || !v.videoHeight) return null;

    if (this.barcodeDetector) {
      try {
        const codes = await this.barcodeDetector.detect(v);
        if (codes && codes.length > 0 && codes[0].rawValue) {
          return codes[0].rawValue;
        }
      } catch {
        // Fall through cleanly to jsQR if native BarcodeDetector fails on a frame
      }
    }

    const vw = v.videoWidth;
    const vh = v.videoHeight;
    this.scanTick += 1;

    // Alternate full-frame scan (even ticks) and center-reticle crop (odd ticks)
    // so dense BIP-321 / BOLT11 QR codes decode sharply even at distance.
    let sx = 0;
    let sy = 0;
    let sw = vw;
    let sh = vh;
    if (this.scanTick % 2 === 1 && vw >= 480 && vh >= 480) {
      const cropSide = Math.round(Math.min(vw, vh) * 0.72);
      sx = Math.round((vw - cropSide) / 2);
      sy = Math.round((vh - cropSide) / 2);
      sw = cropSide;
      sh = cropSide;
    }

    const maxDim = 960;
    const scale = Math.min(1, maxDim / Math.max(sw, sh));
    const w = Math.max(1, Math.round(sw * scale));
    const h = Math.max(1, Math.round(sh * scale));

    if (this.canvas.width !== w || this.canvas.height !== h) {
      this.canvas.width = w;
      this.canvas.height = h;
    }
    this.ctx.drawImage(v, sx, sy, sw, sh, 0, 0, w, h);
    const imgData = this.ctx.getImageData(0, 0, w, h);
    const result = jsQR(imgData.data, w, h, { inversionAttempts: 'attemptBoth' });
    return result?.data || null;
  }

  stop() {
    this._sessionId += 1;
    this.running = false;
    if (this.rafId !== null) {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
    if (this.stream) {
      stopMediaStream(this.stream);
      this.stream = null;
    }
    if (this.videoEl) {
      try {
        this.videoEl.pause();
        this.videoEl.srcObject = null;
      } catch {
        // ignore
      }
      this.videoEl = null;
    }
    this.canvas = null;
    this.ctx = null;
  }
}
