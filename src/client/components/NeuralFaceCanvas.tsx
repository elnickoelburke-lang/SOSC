import { useEffect, useRef } from 'react';

export type NeuralFaceState =
  | 'idle'
  | 'listening'
  | 'thinking'
  | 'speaking'
  | 'processing'
  | 'alert';

interface NeuralFaceCanvasProps {
  faceState: NeuralFaceState;
  speechEnergy?: number;
  waveformCanvasRef?: React.RefObject<HTMLCanvasElement | null>;
}

const PORTRAIT_ASSET_URL =
  '/assets/aistudio/file_00000000f92c91faa28e2e4023ac4490_e0afd167.png';

interface SparkNode {
  angle: number;
  radiusNorm: number;
  speed: number;
  size: number;
  phase: number;
  layer: number;
}

function getStatePalette(state: NeuralFaceState) {
  switch (state) {
    case 'alert':
      return {
        primary: [251, 146, 60] as const,
        secondary: [248, 113, 113] as const,
        core: [254, 215, 170] as const,
        aura: 'rgba(251, 146, 60, 0.24)',
        tint: 'rgba(249, 115, 22, 0.22)',
      };
    case 'thinking':
      return {
        primary: [56, 189, 248] as const,
        secondary: [129, 140, 248] as const,
        core: [186, 230, 253] as const,
        aura: 'rgba(56, 189, 248, 0.34)',
        tint: 'rgba(56, 189, 248, 0.08)',
      };
    case 'processing':
      return {
        primary: [34, 211, 238] as const,
        secondary: [99, 102, 241] as const,
        core: [207, 250, 254] as const,
        aura: 'rgba(34, 211, 238, 0.34)',
        tint: 'rgba(34, 211, 238, 0.09)',
      };
    case 'listening':
      return {
        primary: [56, 224, 255] as const,
        secondary: [56, 189, 248] as const,
        core: [224, 247, 255] as const,
        aura: 'rgba(56, 224, 255, 0.36)',
        tint: 'rgba(34, 211, 238, 0.08)',
      };
    case 'speaking':
      return {
        primary: [56, 189, 248] as const,
        secondary: [139, 92, 246] as const,
        core: [224, 247, 255] as const,
        aura: 'rgba(56, 189, 248, 0.34)',
        tint: 'rgba(56, 189, 248, 0.08)',
      };
    default:
      return {
        primary: [38, 178, 250] as const,
        secondary: [96, 165, 250] as const,
        core: [186, 230, 253] as const,
        aura: 'rgba(14, 165, 233, 0.25)',
        tint: 'rgba(14, 165, 233, 0)',
      };
  }
}

/**
 * Extracts ONLY the clean central holographic portrait & shoulder region from
 * the reference artwork and feathers all outer edges smoothly to alpha 0 so
 * zero side panels or headline text can ever bleed into the live HUD.
 */
function buildMaskedPortraitCanvas(img: HTMLImageElement): HTMLCanvasElement {
  const sx = Math.round(img.naturalWidth * 0.274);
  const sy = 0;
  const sw = Math.round(img.naturalWidth * 0.452);
  const sh = Math.round(img.naturalHeight * 0.722);

  const off = document.createElement('canvas');
  off.width = sw;
  off.height = sh;
  const octx = off.getContext('2d');
  if (!octx) return off;

  octx.drawImage(img, sx, sy, sw, sh, 0, 0, sw, sh);

  // Horizontal edge feathering so the portrait melts cleanly into obsidian-navy
  octx.globalCompositeOperation = 'destination-in';
  const hGrad = octx.createLinearGradient(0, 0, sw, 0);
  hGrad.addColorStop(0, 'rgba(0,0,0,0)');
  hGrad.addColorStop(0.11, 'rgba(0,0,0,0.85)');
  hGrad.addColorStop(0.22, 'rgba(0,0,0,1)');
  hGrad.addColorStop(0.78, 'rgba(0,0,0,1)');
  hGrad.addColorStop(0.89, 'rgba(0,0,0,0.85)');
  hGrad.addColorStop(1, 'rgba(0,0,0,0)');
  octx.fillStyle = hGrad;
  octx.fillRect(0, 0, sw, sh);

  // Bottom vertical fade right beneath the glowing collarbones
  const vGrad = octx.createLinearGradient(0, 0, 0, sh);
  vGrad.addColorStop(0, 'rgba(0,0,0,0.96)');
  vGrad.addColorStop(0.06, 'rgba(0,0,0,1)');
  vGrad.addColorStop(0.76, 'rgba(0,0,0,1)');
  vGrad.addColorStop(0.92, 'rgba(0,0,0,0.45)');
  vGrad.addColorStop(1, 'rgba(0,0,0,0)');
  octx.fillStyle = vGrad;
  octx.fillRect(0, 0, sw, sh);

  octx.globalCompositeOperation = 'source-over';
  return off;
}

export function NeuralFaceCanvas({
  faceState,
  speechEnergy = 0,
  waveformCanvasRef,
}: NeuralFaceCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const stateRef = useRef<NeuralFaceState>(faceState);
  const energyRef = useRef<number>(speechEnergy);

  stateRef.current = faceState;
  energyRef.current = speechEnergy;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let maskedPortrait: HTMLCanvasElement | null = null;
    let portraitLoadFailed = false;

    const img = new Image();
    img.decoding = 'async';
    img.onload = () => {
      try {
        maskedPortrait = buildMaskedPortraitCanvas(img);
      } catch {
        portraitLoadFailed = true;
      }
    };
    img.onerror = () => {
      portraitLoadFailed = true;
    };
    img.src = PORTRAIT_ASSET_URL;

    const sparks: SparkNode[] = Array.from({ length: 42 }, (_, idx) => ({
      angle: (idx / 42) * Math.PI * 2 + Math.random() * 0.4,
      radiusNorm: 0.42 + Math.random() * 0.62,
      speed: (0.04 + Math.random() * 0.1) * (idx % 2 === 0 ? 1 : -1),
      size: 1.1 + Math.random() * 1.9,
      phase: Math.random() * Math.PI * 2,
      layer: idx % 3,
    }));

    const pointer = { x: 0, y: 0, active: false };
    let smoothPx = 0;
    let smoothPy = 0;
    let smoothedEnergy = 0;
    let W = window.innerWidth;
    let H = window.innerHeight;
    let rafId = 0;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      W = window.innerWidth;
      H = window.innerHeight;
      canvas.width = Math.floor(W * dpr);
      canvas.height = Math.floor(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const onPointerMove = (e: PointerEvent) => {
      pointer.x = (e.clientX / Math.max(1, W)) * 2 - 1;
      pointer.y = (e.clientY / Math.max(1, H)) * 2 - 1;
      pointer.active = true;
    };

    resize();
    window.addEventListener('resize', resize);
    window.addEventListener('pointermove', onPointerMove, { passive: true });

    const drawWaveform = (t: number, st: NeuralFaceState, liveEnergy: number) => {
      const wCanvas = waveformCanvasRef?.current;
      if (!wCanvas) return;
      const wCtx = wCanvas.getContext('2d');
      if (!wCtx) return;

      const ww = wCanvas.width;
      const wh = wCanvas.height;
      wCtx.clearRect(0, 0, ww, wh);

      const midY = wh * 0.5;
      const padX = 14;
      const usableW = ww - padX * 2;
      const bars = 44;
      const barW = 2.4;
      const gap = (usableW - bars * barW) / (bars - 1);

      const stateAmp =
        st === 'speaking'
          ? 0.85 + liveEnergy * 0.45
          : st === 'listening'
            ? 0.72 + Math.sin(t * 7.5) * 0.18
            : st === 'processing'
              ? 0.68
              : st === 'thinking'
                ? 0.54
                : st === 'alert'
                  ? 0.78
                  : 0.44;

      // Subtle glowing center horizontal baseline
      const baseGrad = wCtx.createLinearGradient(0, midY, ww, midY);
      baseGrad.addColorStop(0, 'rgba(34, 211, 238, 0.04)');
      baseGrad.addColorStop(0.2, 'rgba(34, 211, 238, 0.45)');
      baseGrad.addColorStop(0.55, 'rgba(59, 130, 246, 0.55)');
      baseGrad.addColorStop(0.85, 'rgba(139, 92, 246, 0.48)');
      baseGrad.addColorStop(1, 'rgba(139, 92, 246, 0.04)');
      wCtx.strokeStyle = baseGrad;
      wCtx.lineWidth = 1;
      wCtx.beginPath();
      wCtx.moveTo(4, midY);
      wCtx.lineTo(ww - 4, midY);
      wCtx.stroke();

      for (let i = 0; i < bars; i++) {
        const u = i / (bars - 1);
        const norm = u * 2 - 1;
        // Twin-peaked organic voice envelope matching the cyan-to-violet spectrum
        const env =
          Math.exp(-Math.pow((u - 0.38) / 0.25, 2)) * 0.95 +
          Math.exp(-Math.pow((u - 0.76) / 0.18, 2)) * 0.62 +
          Math.exp(-norm * norm * 3.0) * 0.22;

        const motion = reducedMotion
          ? 0.58 + 0.32 * Math.abs(Math.sin(i * 0.72))
          : 0.32 +
            0.68 *
              Math.abs(
                Math.sin(t * (st === 'speaking' ? 9.5 : 3.4) + i * 0.48) *
                  Math.cos(t * 2.1 - i * 0.23)
              );

        const h = Math.max(3, Math.min(wh * 0.88, env * motion * wh * 0.82 * stateAmp));
        const x = padX + i * (barW + gap);

        // Smooth horizontal color transition: Cyan -> Sky -> Cobalt -> Violet (or Amber on Alert)
        let r: number;
        let g: number;
        let b: number;
        if (st === 'alert') {
          r = Math.round(251 - u * 12);
          g = Math.round(146 - u * 64);
          b = Math.round(60 + u * 65);
        } else {
          r = Math.round(34 + Math.pow(u, 1.45) * 124);
          g = Math.round(211 - Math.pow(u, 1.2) * 122);
          b = Math.round(238 + u * 14);
        }

        const barGrad = wCtx.createLinearGradient(x, midY - h / 2, x, midY + h / 2);
        barGrad.addColorStop(0, `rgba(${r}, ${g}, ${b}, 0.2)`);
        barGrad.addColorStop(0.28, `rgba(${r}, ${g}, ${b}, 0.88)`);
        barGrad.addColorStop(0.5, `rgba(224, 247, 255, 0.96)`);
        barGrad.addColorStop(0.72, `rgba(${r}, ${g}, ${b}, 0.88)`);
        barGrad.addColorStop(1, `rgba(${r}, ${g}, ${b}, 0.2)`);

        wCtx.fillStyle = barGrad;
        wCtx.beginPath();
        wCtx.roundRect(x, midY - h / 2, barW, h, 1.5);
        wCtx.fill();
      }

      // Flanking micro-dots
      wCtx.fillStyle = st === 'alert' ? 'rgba(251, 146, 60, 0.65)' : 'rgba(56, 189, 248, 0.65)';
      for (const dx of [3, 8]) {
        wCtx.beginPath();
        wCtx.arc(dx, midY, 1.2, 0, Math.PI * 2);
        wCtx.fill();
      }
      wCtx.fillStyle = st === 'alert' ? 'rgba(248, 113, 113, 0.65)' : 'rgba(139, 92, 246, 0.72)';
      for (const dx of [ww - 8, ww - 3]) {
        wCtx.beginPath();
        wCtx.arc(dx, midY, 1.2, 0, Math.PI * 2);
        wCtx.fill();
      }
    };

    const draw = (now: number) => {
      const t = reducedMotion ? 0 : now * 0.001;
      const st = stateRef.current;
      const pal = getStatePalette(st);

      const targetEnergy =
        st === 'speaking'
          ? Math.min(1, 0.45 + energyRef.current * 0.75 + Math.abs(Math.sin(t * 11)) * 0.28)
          : st === 'listening'
            ? 0.35 + Math.sin(t * 5) * 0.1
            : st === 'thinking' || st === 'processing'
              ? 0.4
              : 0.08;
      smoothedEnergy += (targetEnergy - smoothedEnergy) * 0.15;

      const targetPx = pointer.active && !reducedMotion ? pointer.x : 0;
      const targetPy = pointer.active && !reducedMotion ? pointer.y : 0;
      smoothPx += (targetPx - smoothPx) * 0.06;
      smoothPy += (targetPy - smoothPy) * 0.06;

      ctx.clearRect(0, 0, W, H);

      const cx = W * 0.5;
      const portraitH = Math.min(H * 0.77, W * 0.62);
      const portraitCenterY = portraitH * 0.45;
      const haloRadius = Math.max(portraitH * 0.41, 145);

      // 1. Deep ambient volumetric backdrop glow
      const bgGlow = ctx.createRadialGradient(
        cx,
        portraitCenterY,
        haloRadius * 0.12,
        cx,
        portraitCenterY + portraitH * 0.08,
        Math.max(W, H) * 0.62
      );
      bgGlow.addColorStop(0, pal.aura);
      bgGlow.addColorStop(0.32, 'rgba(6, 36, 86, 0.38)');
      bgGlow.addColorStop(0.68, 'rgba(2, 11, 29, 0.18)');
      bgGlow.addColorStop(1, 'rgba(1, 4, 12, 0)');
      ctx.fillStyle = bgGlow;
      ctx.fillRect(0, 0, W, H);

      // 2. Sweeping lower atmospheric cyan-blue light ribbons (behind footer HUD)
      const ribbonBaseY = H * 0.84;
      for (let r = 0; r < 3; r++) {
        ctx.save();
        const rGrad = ctx.createLinearGradient(0, ribbonBaseY, W, ribbonBaseY);
        rGrad.addColorStop(0, 'rgba(14, 165, 233, 0)');
        rGrad.addColorStop(0.22, `rgba(${pal.primary[0]}, ${pal.primary[1]}, ${pal.primary[2]}, ${0.14 - r * 0.03})`);
        rGrad.addColorStop(0.5, `rgba(${pal.core[0]}, ${pal.core[1]}, ${pal.core[2]}, ${0.22 - r * 0.04})`);
        rGrad.addColorStop(0.78, `rgba(${pal.secondary[0]}, ${pal.secondary[1]}, ${pal.secondary[2]}, ${0.14 - r * 0.03})`);
        rGrad.addColorStop(1, 'rgba(56, 189, 248, 0)');
        ctx.strokeStyle = rGrad;
        ctx.lineWidth = r === 0 ? 2 : 1.15;
        ctx.beginPath();
        for (let x = 0; x <= W; x += 24) {
          const u = x / Math.max(1, W);
          const wave =
            Math.sin(u * Math.PI * 2.1 + t * (0.28 + r * 0.08) + r * 1.4) * (18 + r * 10) +
            Math.cos(u * Math.PI * 3.4 - t * 0.2) * 8;
          const y = ribbonBaseY + (r - 1) * 26 + wave;
          if (x === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();
        ctx.restore();
      }

      // 3. Live rotating concentric holographic HUD arcs behind the portrait
      const ringSpeed =
        st === 'processing'
          ? 0.65
          : st === 'thinking'
            ? 0.45
            : st === 'alert'
              ? 0.85
              : 0.14;
      ctx.save();
      ctx.translate(cx + smoothPx * 6, portraitCenterY + smoothPy * 4);
      const ringSpecs = [
        { rad: haloRadius * 0.82, width: 1.1, dash: [42, 22, 12, 18], alpha: 0.22, dir: 1 },
        { rad: haloRadius * 0.96, width: 2.2, dash: [84, 32, 20, 26], alpha: 0.38, dir: -1 },
        { rad: haloRadius * 1.08, width: 1.0, dash: [5, 11], alpha: 0.24, dir: 1 },
        { rad: haloRadius * 1.18, width: 1.4, dash: [110, 68], alpha: 0.18, dir: -1 },
      ];
      for (const ring of ringSpecs) {
        ctx.save();
        ctx.rotate(ring.dir * t * ringSpeed);
        ctx.strokeStyle = `rgba(${pal.primary[0]}, ${pal.primary[1]}, ${pal.primary[2]}, ${ring.alpha})`;
        ctx.lineWidth = ring.width;
        ctx.setLineDash(ring.dash);
        ctx.beginPath();
        ctx.arc(0, 0, ring.rad, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }
      ctx.restore();

      // 4. Centerpiece Holographic Neural Portrait (with gentle breathing & pointer parallax)
      const breathScale = 1 + Math.sin(t * 1.35) * 0.005 + smoothedEnergy * 0.009;
      if (maskedPortrait) {
        const aspect = maskedPortrait.width / Math.max(1, maskedPortrait.height);
        const drawH = portraitH * breathScale;
        const drawW = drawH * aspect;
        const dx = cx - drawW * 0.5 + smoothPx * 10;
        const dy = -drawH * 0.015 + smoothPy * 5;

        ctx.save();
        ctx.globalCompositeOperation = 'screen';
        ctx.globalAlpha = 0.98;
        ctx.drawImage(maskedPortrait, dx, dy, drawW, drawH);

        // Live vocal / cognitive luminescence bloom over face when active
        if (st !== 'idle' || smoothedEnergy > 0.12) {
          const faceGlow = ctx.createRadialGradient(
            cx + smoothPx * 10,
            dy + drawH * 0.42,
            drawW * 0.04,
            cx + smoothPx * 10,
            dy + drawH * 0.44,
            drawW * 0.42
          );
          faceGlow.addColorStop(
            0,
            `rgba(${pal.core[0]}, ${pal.core[1]}, ${pal.core[2]}, ${(0.12 + smoothedEnergy * 0.2).toFixed(3)})`
          );
          faceGlow.addColorStop(0.55, pal.tint);
          faceGlow.addColorStop(1, 'rgba(0,0,0,0)');
          ctx.fillStyle = faceGlow;
          ctx.fillRect(dx, dy, drawW, drawH);
        }

        // Subtle vertical neural scanline wave during thinking/processing/alert
        if ((st === 'thinking' || st === 'processing' || st === 'alert') && !reducedMotion) {
          const scanY = dy + ((t * 0.55) % 1) * drawH * 0.85;
          const scanGrad = ctx.createLinearGradient(0, scanY - 34, 0, scanY + 34);
          scanGrad.addColorStop(0, 'rgba(56, 189, 248, 0)');
          scanGrad.addColorStop(
            0.5,
            `rgba(${pal.core[0]}, ${pal.core[1]}, ${pal.core[2]}, 0.22)`
          );
          scanGrad.addColorStop(1, 'rgba(56, 189, 248, 0)');
          ctx.fillStyle = scanGrad;
          ctx.fillRect(dx + drawW * 0.16, scanY - 34, drawW * 0.68, 68);
        }
        ctx.restore();
      } else if (portraitLoadFailed) {
        // Resilient vector holographic silhouette fallback (zero broken frames)
        ctx.save();
        ctx.translate(cx, portraitCenterY);
        const fbGrad = ctx.createRadialGradient(0, -10, 12, 0, 0, haloRadius * 0.85);
        fbGrad.addColorStop(0, `rgba(${pal.core[0]}, ${pal.core[1]}, ${pal.core[2]}, 0.45)`);
        fbGrad.addColorStop(0.5, `rgba(${pal.primary[0]}, ${pal.primary[1]}, ${pal.primary[2]}, 0.18)`);
        fbGrad.addColorStop(1, 'rgba(0,0,0,0)');
        ctx.fillStyle = fbGrad;
        ctx.beginPath();
        ctx.ellipse(0, -8, haloRadius * 0.44, haloRadius * 0.58, 0, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }

      // 5. Floating luminous synaptic particles orbiting the neural field
      const sparkMult =
        st === 'processing' ? 2.4 : st === 'thinking' ? 1.9 : st === 'speaking' ? 1.6 : 0.85;
      ctx.save();
      for (const sp of sparks) {
        const a = sp.angle + t * sp.speed * sparkMult;
        const radX = haloRadius * sp.radiusNorm * 1.15;
        const radY = haloRadius * sp.radiusNorm * 0.92;
        const px = cx + Math.cos(a) * radX + smoothPx * (8 + sp.layer * 3);
        const py = portraitCenterY + Math.sin(a) * radY + smoothPy * (5 + sp.layer * 2);
        const twinkle = 0.35 + 0.65 * Math.abs(Math.sin(t * 2.1 + sp.phase));
        ctx.fillStyle = `rgba(${pal.core[0]}, ${pal.core[1]}, ${pal.core[2]}, ${(twinkle * 0.72).toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(px, py, sp.size, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();

      // 6. Synchronized bottom-right cyan-to-violet spectrum waveform
      drawWaveform(t, st, smoothedEnergy);

      if (!reducedMotion) {
        rafId = requestAnimationFrame(draw);
      }
    };

    rafId = requestAnimationFrame(draw);

    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
      window.removeEventListener('pointermove', onPointerMove);
    };
  }, [waveformCanvasRef]);

  return (
    <canvas
      ref={canvasRef}
      className="fixed inset-0 w-full h-full pointer-events-none z-0"
      aria-label="SoSC Holographic Neural Intelligence Interface"
    />
  );
}
