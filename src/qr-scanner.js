/**
 * Keel Camera & Image QR Scanner + BIP-321 Payment Payload Parser
 * - Uses native BarcodeDetector when available, with pure-JS jsQR fallback (works on iOS Safari, Firefox, Chrome)
 * - Also supports decoding QR codes from an uploaded image/screenshot
 * - Strictly cleans up camera MediaStreamTracks on stop/close/lock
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

  // Handle BIP-21 / BIP-321 (`bitcoin:...`)
  if (/^bitcoin:/i.test(trimmed)) {
    const qIdx = trimmed.indexOf('?');
    let amountSats = null;
    let note = '';

    if (qIdx !== -1) {
      const params = new URLSearchParams(trimmed.slice(qIdx + 1));
      const btcAmtRaw = params.get('amount');
      if (btcAmtRaw !== null && /^\d+(\.\d{1,8})?$/.test(btcAmtRaw.trim())) {
        const sats = Math.round(Number(btcAmtRaw.trim()) * 1e8);
        if (Number.isSafeInteger(sats) && sats > 0 && sats <= BARK_CONSTANTS.MAX_SUPPLY_SATS) {
          amountSats = sats;
        }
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

/**
 * Decode a QR code from an ImageBitmap / HTMLImageElement via jsQR on an offscreen canvas.
 */
export async function decodeQrFromImageFile(file) {
  if (!file) throw new Error('No image selected.');
  if (typeof file.size === 'number' && file.size > MAX_QR_IMAGE_BYTES) {
    throw new Error('QR image file exceeds 15 MB limit.');
  }
  const bitmap = await createImageBitmap(file);
  try {
    const maxDim = 1200;
    const scale = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height));
    const width = Math.max(1, Math.round(bitmap.width * scale));
    const height = Math.max(1, Math.round(bitmap.height * scale));
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(bitmap, 0, 0, width, height);
    const imageData = ctx.getImageData(0, 0, width, height);
    const decoded = jsQR(imageData.data, width, height, { inversionAttempts: 'attemptBoth' });
    if (!decoded || !decoded.data) {
      throw new Error('No readable QR code found in that image.');
    }
    return decoded.data;
  } finally {
    bitmap.close?.();
  }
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
    this.facingMode = 'environment';
    this.barcodeDetector = null;
  }

  async start(videoEl, { onResult, onError, facingMode } = {}) {
    this.stop();
    this.videoEl = videoEl;
    if (facingMode) this.facingMode = facingMode;

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      const err = new Error('Camera API unavailable in this browser context. Use "Scan QR Image" instead.');
      onError?.(err);
      throw err;
    }

    try {
      this.stream = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: {
          facingMode: { ideal: this.facingMode },
          width: { ideal: 960 },
          height: { ideal: 720 },
        },
      });
    } catch (err) {
      const friendly =
        err.name === 'NotAllowedError'
          ? new Error('Camera permission denied. Allow camera access or upload a QR image below.')
          : err.name === 'NotFoundError'
            ? new Error('No camera detected on this device. Upload a QR image below.')
            : new Error(`Could not start camera: ${err.message}`);
      onError?.(friendly);
      throw friendly;
    }

    this.videoEl.srcObject = this.stream;
    this.videoEl.setAttribute('playsinline', 'true');
    await this.videoEl.play();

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

    this.canvas = document.createElement('canvas');
    this.ctx = this.canvas.getContext('2d', { willReadFrequently: true });
    this.running = true;

    const tick = async (ts) => {
      if (!this.running || !this.videoEl) return;
      if (ts - this.lastScanTs >= 125 && this.videoEl.readyState >= 2) {
        this.lastScanTs = ts;
        try {
          const decodedText = await this._decodeCurrentFrame();
          if (decodedText) {
            this.stop();
            onResult?.(decodedText);
            return;
          }
        } catch {
          // ignore transient frame decode error
        }
      }
      if (this.running) {
        this.rafId = requestAnimationFrame(tick);
      }
    };
    this.rafId = requestAnimationFrame(tick);
  }

  async _decodeCurrentFrame() {
    const v = this.videoEl;
    if (!v || !v.videoWidth || !v.videoHeight) return null;

    if (this.barcodeDetector) {
      const codes = await this.barcodeDetector.detect(v);
      if (codes && codes.length > 0 && codes[0].rawValue) {
        return codes[0].rawValue;
      }
    }

    const w = Math.min(640, v.videoWidth);
    const h = Math.round((w / v.videoWidth) * v.videoHeight);
    if (this.canvas.width !== w || this.canvas.height !== h) {
      this.canvas.width = w;
      this.canvas.height = h;
    }
    this.ctx.drawImage(v, 0, 0, w, h);
    const imgData = this.ctx.getImageData(0, 0, w, h);
    const result = jsQR(imgData.data, w, h, { inversionAttempts: 'dontInvert' });
    return result?.data || null;
  }

  stop() {
    this.running = false;
    if (this.rafId !== null) {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
    if (this.stream) {
      for (const track of this.stream.getTracks()) {
        try {
          track.stop();
        } catch {
          // ignore
        }
      }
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
