import JSZip from 'jszip';
import { buildExtensionFiles } from './extensionFiles';
import type { ExtensionSettings } from './types';

function renderExtensionIconPng(size: number): Promise<Blob> {
  return new Promise((resolve, reject) => {
    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext('2d');
    if (!ctx) {
      reject(new Error('Canvas context unavailable'));
      return;
    }

    const r = Math.round(size * 0.22);
    ctx.fillStyle = '#0f172a';
    ctx.beginPath();
    ctx.moveTo(r, 0);
    ctx.lineTo(size - r, 0);
    ctx.quadraticCurveTo(size, 0, size, r);
    ctx.lineTo(size, size - r);
    ctx.quadraticCurveTo(size, size, size - r, size);
    ctx.lineTo(r, size);
    ctx.quadraticCurveTo(0, size, 0, size - r);
    ctx.lineTo(0, r);
    ctx.quadraticCurveTo(0, 0, r, 0);
    ctx.closePath();
    ctx.fill();

    // Crisp geometric key emblem in bright blue/white
    ctx.strokeStyle = '#ffffff';
    ctx.lineWidth = Math.max(2, Math.round(size * 0.095));
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';

    const ringX = size * 0.36;
    const ringY = size * 0.5;
    const ringR = size * 0.16;
    ctx.beginPath();
    ctx.arc(ringX, ringY, ringR, 0, Math.PI * 2);
    ctx.stroke();

    // Key shaft & teeth
    ctx.beginPath();
    ctx.moveTo(ringX + ringR, ringY);
    ctx.lineTo(size * 0.78, ringY);
    ctx.moveTo(size * 0.65, ringY);
    ctx.lineTo(size * 0.65, size * 0.64);
    ctx.moveTo(size * 0.76, ringY);
    ctx.lineTo(size * 0.76, size * 0.61);
    ctx.stroke();

    // Accent dot inside ring
    ctx.fillStyle = '#3b82f6';
    ctx.beginPath();
    ctx.arc(ringX, ringY, Math.max(1.5, size * 0.055), 0, Math.PI * 2);
    ctx.fill();

    canvas.toBlob((blob) => {
      if (blob) resolve(blob);
      else reject(new Error('Failed to export icon PNG'));
    }, 'image/png');
  });
}

export async function downloadExtensionZip(settings: ExtensionSettings): Promise<string> {
  const zip = new JSZip();
  const root = zip.folder('keysmith-chrome-extension');
  if (!root) {
    throw new Error('Could not initialize zip directory.');
  }

  const files = buildExtensionFiles(settings);
  for (const file of files) {
    root.file(file.path, file.content);
  }

  const iconsFolder = root.folder('icons');
  if (iconsFolder) {
    const sizes = [16, 48, 128];
    const blobs = await Promise.all(sizes.map((s) => renderExtensionIconPng(s)));
    sizes.forEach((size, idx) => {
      iconsFolder.file(`icon${size}.png`, blobs[idx]);
    });
  }

  const zipBlob = await zip.generateAsync({ type: 'blob' });
  const filename = 'keysmith-chrome-extension.zip';
  const url = URL.createObjectURL(zipBlob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 3000);
  return filename;
}
