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

interface MeshVertex {
  bx: number;
  by: number;
  bz: number;
  region: string;
  v: number;
  phi: number;
  twinkle: number;
  weight: number;
}

interface NeuralPulse {
  edgeIdx: number;
  t: number;
  speed: number;
  dir: 1 | -1;
}

function getStatePalette(state: NeuralFaceState) {
  switch (state) {
    case 'alert':
      return {
        primary: [251, 146, 60] as const,
        accent: [248, 113, 113] as const,
        core: [254, 215, 170] as const,
        glow: 'rgba(251, 146, 60, 0.24)',
      };
    case 'thinking':
      return {
        primary: [56, 189, 248] as const,
        accent: [129, 140, 248] as const,
        core: [186, 230, 253] as const,
        glow: 'rgba(56, 189, 248, 0.28)',
      };
    case 'processing':
      return {
        primary: [34, 211, 238] as const,
        accent: [59, 130, 246] as const,
        core: [207, 250, 254] as const,
        glow: 'rgba(34, 211, 238, 0.30)',
      };
    case 'listening':
      return {
        primary: [56, 224, 255] as const,
        accent: [34, 211, 238] as const,
        core: [224, 242, 254] as const,
        glow: 'rgba(34, 211, 238, 0.32)',
      };
    case 'speaking':
      return {
        primary: [56, 189, 248] as const,
        accent: [34, 211, 238] as const,
        core: [224, 247, 255] as const,
        glow: 'rgba(56, 189, 248, 0.30)',
      };
    default:
      return {
        primary: [38, 165, 245] as const,
        accent: [34, 211, 238] as const,
        core: [186, 230, 253] as const,
        glow: 'rgba(14, 165, 233, 0.22)',
      };
  }
}

function buildSculptedHeadMesh(): {
  vertices: MeshVertex[];
  edges: Array<[number, number]>;
  pulses: NeuralPulse[];
} {
  const vertices: MeshVertex[] = [];
  const edges: Array<[number, number]> = [];
  const uSteps = 44;
  const vSteps = 34;
  const gridIdx: number[][] = [];

  for (let iv = 0; iv <= vSteps; iv++) {
    const v = iv / vSteps;
    const theta = v * Math.PI;
    const row: number[] = [];

    for (let iu = 0; iu <= uSteps; iu++) {
      const u = iu / uSteps;
      const phi = (u - 0.5) * Math.PI * 1.32;

      let rx = 0.78 * Math.sin(theta);
      const ry = -1.08 * Math.cos(theta);
      let rz = 0.86 * Math.sin(theta);

      if (v > 0.52) {
        const jawT = (v - 0.52) / 0.48;
        rx *= 1 - 0.34 * Math.pow(jawT, 1.35);
        rz *= 1 - 0.14 * jawT;
      }

      let x = rx * Math.sin(phi);
      const y = ry;
      let z = rz * Math.cos(phi);
      let region = 'cranium';

      if (z > 0.1) {
        if (v > 0.18 && v < 0.38) z += 0.045 * Math.cos(phi * 1.4);
        const browDist =
          Math.exp(-Math.pow((v - 0.38) / 0.042, 2)) *
          Math.exp(-Math.pow((Math.abs(phi) - 0.24) / 0.28, 2));
        z += 0.068 * browDist;

        const leftEyeD = Math.hypot((phi + 0.265) / 0.135, (v - 0.455) / 0.055);
        const rightEyeD = Math.hypot((phi - 0.265) / 0.135, (v - 0.455) / 0.055);
        const eyeD = Math.min(leftEyeD, rightEyeD);
        if (eyeD < 1.35) {
          z -= 0.095 * Math.exp(-eyeD * eyeD * 1.5);
          if (eyeD < 0.85) region = 'eye_orbit';
        }

        const noseBridge =
          Math.exp(-Math.pow(phi / 0.085, 2)) * Math.exp(-Math.pow((v - 0.55) / 0.11, 2));
        const noseTip =
          Math.exp(-Math.pow(phi / 0.095, 2)) * Math.exp(-Math.pow((v - 0.625) / 0.048, 2));
        z += 0.12 * noseBridge + 0.14 * noseTip;
        if (Math.abs(phi) < 0.11 && v > 0.44 && v < 0.66) region = 'nose';

        const cheek =
          Math.exp(-Math.pow((Math.abs(phi) - 0.42) / 0.18, 2)) *
          Math.exp(-Math.pow((v - 0.56) / 0.09, 2));
        z += 0.065 * cheek;
        x += Math.sign(phi) * 0.03 * cheek;

        const mouthWidth = Math.exp(-Math.pow(phi / 0.21, 2));
        const upperLip = Math.exp(-Math.pow((v - 0.735) / 0.022, 2)) * mouthWidth;
        const lowerLip = Math.exp(-Math.pow((v - 0.772) / 0.024, 2)) * mouthWidth;
        const mouthCrease = Math.exp(-Math.pow((v - 0.753) / 0.011, 2)) * mouthWidth;
        z += 0.075 * upperLip + 0.068 * lowerLip - 0.042 * mouthCrease;
        if (Math.abs(phi) < 0.24 && v >= 0.705 && v <= 0.753) region = 'upper_lip';
        else if (Math.abs(phi) < 0.24 && v > 0.753 && v <= 0.815) region = 'lower_lip';
        else if (v > 0.815) region = 'jaw';

        const chin =
          Math.exp(-Math.pow(phi / 0.15, 2)) * Math.exp(-Math.pow((v - 0.89) / 0.065, 2));
        z += 0.065 * chin;
      }

      row.push(vertices.length);
      vertices.push({
        bx: x,
        by: y,
        bz: z,
        region,
        v,
        phi,
        twinkle: Math.random() * Math.PI * 2,
        weight:
          region === 'eye_orbit' || region === 'nose' || region === 'upper_lip' || region === 'lower_lip'
            ? 1.35
            : 0.85 + Math.random() * 0.4,
      });
    }
    gridIdx.push(row);
  }

  const neckRows = 12;
  const neckCols = 32;
  const neckGrid: number[][] = [];
  for (let ir = 0; ir <= neckRows; ir++) {
    const t = ir / neckRows;
    const row: number[] = [];
    for (let ic = 0; ic <= neckCols; ic++) {
      const u = ic / neckCols;
      const phi = (u - 0.5) * Math.PI * 1.15;
      const flare = Math.pow(t, 2.35);
      const rx = 0.34 + 1.48 * flare;
      const rz = 0.34 + 0.25 * flare;
      const y = 0.96 + t * 0.88 + flare * 0.12 * Math.abs(Math.sin(phi));
      const x = rx * Math.sin(phi);
      const z = rz * Math.cos(phi) - 0.08;
      row.push(vertices.length);
      vertices.push({
        bx: x,
        by: y,
        bz: z,
        region: 'neck',
        v: 1 + t * 0.4,
        phi,
        twinkle: Math.random() * Math.PI * 2,
        weight: 0.75 + (1 - t) * 0.35,
      });
    }
    neckGrid.push(row);
  }

  const connectGrid = (grid: number[][]) => {
    for (let r = 0; r < grid.length; r++) {
      for (let c = 0; c < grid[r].length; c++) {
        const a = grid[r][c];
        if (c + 1 < grid[r].length) edges.push([a, grid[r][c + 1]]);
        if (r + 1 < grid.length) edges.push([a, grid[r + 1][c]]);
        if (r + 1 < grid.length && c + 1 < grid[r].length && (r + c) % 2 === 0) {
          edges.push([a, grid[r + 1][c + 1]]);
        }
        if (r + 2 < grid.length && c + 2 < grid[r].length && (r * 7 + c * 13) % 9 === 0) {
          edges.push([a, grid[r + 2][c + 2]]);
        }
      }
    }
  };

  connectGrid(gridIdx);
  connectGrid(neckGrid);

  const pulses: NeuralPulse[] = Array.from({ length: 65 }, () => ({
    edgeIdx: Math.floor(Math.random() * edges.length),
    t: Math.random(),
    speed: 0.012 + Math.random() * 0.025,
    dir: Math.random() > 0.5 ? 1 : -1,
  }));

  return { vertices, edges, pulses };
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

    const { vertices, edges, pulses } = buildSculptedHeadMesh();
    const pointer = { x: 0, y: 0, active: false };
    let W = window.innerWidth;
    let H = window.innerHeight;
    let blinkAmount = 0;
    let nextBlinkAt = performance.now() + 2600;
    let smoothedMouth = 0;
    let currentRotY = 0;
    let currentRotX = 0;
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
    window.addEventListener('pointermove', onPointerMove);

    const draw = (now: number) => {
      const t = now * 0.001;
      const st = stateRef.current;
      const pal = getStatePalette(st);

      ctx.clearRect(0, 0, W, H);

      const cx = W * 0.5;
      const cy = H * (W < 1024 ? 0.36 : 0.45);
      const scale = Math.min(W, H) * (W < 640 ? 0.3 : 0.255);

      const halo = ctx.createRadialGradient(cx, cy - scale * 0.08, scale * 0.1, cx, cy, scale * 1.9);
      halo.addColorStop(0, pal.glow);
      halo.addColorStop(0.55, 'rgba(6, 30, 74, 0.14)');
      halo.addColorStop(1, 'rgba(1, 4, 12, 0)');
      ctx.fillStyle = halo;
      ctx.fillRect(0, 0, W, H);

      const ringSpeed = st === 'thinking' || st === 'processing' ? 0.75 : st === 'alert' ? 1.1 : 0.18;
      ctx.save();
      ctx.translate(cx, cy - scale * 0.06);
      [scale * 1.06, scale * 1.24, scale * 1.38].forEach((r, idx) => {
        ctx.save();
        ctx.rotate((idx % 2 === 0 ? 1 : -1) * t * ringSpeed * (0.45 + idx * 0.2));
        ctx.strokeStyle = `rgba(${pal.primary[0]}, ${pal.primary[1]}, ${pal.primary[2]}, ${idx === 1 ? 0.34 : 0.18})`;
        ctx.lineWidth = idx === 1 ? 2.2 : 1.1;
        ctx.setLineDash(idx === 0 ? [38, 18, 10, 14] : idx === 1 ? [75, 26, 18, 22] : [6, 10]);
        ctx.beginPath();
        ctx.arc(0, 0, r, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      });
      ctx.restore();

      if (now >= nextBlinkAt) {
        blinkAmount = 1;
        nextBlinkAt = now + 3200 + Math.random() * 2800;
      } else if (blinkAmount > 0) {
        blinkAmount = Math.max(0, blinkAmount - 0.14);
      }

      let targetMouth = 0;
      if (st === 'speaking') {
        const syllabic = Math.max(0, Math.sin(t * 14.5) * 0.55 + Math.sin(t * 23.1) * 0.3 + 0.35);
        targetMouth = Math.min(1, syllabic * (0.55 + energyRef.current * 0.65));
      } else if (st === 'listening') {
        targetMouth = 0.04;
      }
      smoothedMouth += (targetMouth - smoothedMouth) * 0.26;

      const targetRotY = (pointer.active ? pointer.x * 0.2 : 0) + Math.sin(t * 0.55) * 0.065;
      const targetRotX =
        (pointer.active ? pointer.y * 0.1 : 0) +
        Math.cos(t * 0.42) * 0.03 +
        (st === 'listening' ? -0.04 : st === 'alert' ? 0.03 : 0);
      currentRotY += (targetRotY - currentRotY) * 0.07;
      currentRotX += (targetRotX - currentRotX) * 0.07;

      const cosY = Math.cos(currentRotY);
      const sinY = Math.sin(currentRotY);
      const cosX = Math.cos(currentRotX);
      const sinX = Math.sin(currentRotX);
      const breath = 1 + Math.sin(t * 1.45) * 0.008;
      const camZ = 3.45;

      const proj = new Array<{ sx: number; sy: number; z: number; persp: number; v: MeshVertex }>(
        vertices.length
      );
      for (let i = 0; i < vertices.length; i++) {
        const v = vertices[i];
        const x = v.bx * breath;
        let y = v.by * breath;
        let z = v.bz * breath;

        if (smoothedMouth > 0.005) {
          if (v.region === 'lower_lip') {
            y += smoothedMouth * 0.095 * Math.cos(v.phi * 2.2);
            z += smoothedMouth * 0.025;
          } else if (v.region === 'upper_lip') {
            y -= smoothedMouth * 0.025 * Math.cos(v.phi * 2.2);
          } else if (v.region === 'jaw') {
            y += smoothedMouth * 0.068 * Math.max(0, 1 - Math.abs(v.phi) * 1.3);
          }
        }

        const x1 = x * cosY + z * sinY;
        const z1 = -x * sinY + z * cosY;
        const y2 = y * cosX - z1 * sinX;
        const z2 = y * sinX + z1 * cosX;
        const persp = camZ / (camZ - z2);
        proj[i] = { sx: cx + x1 * scale * persp, sy: cy + y2 * scale * persp, z: z2, persp, v };
      }

      const pulseWavePos = ((t * (st === 'thinking' ? 1.8 : st === 'processing' ? 2.4 : 0.45)) % 2.2) - 0.5;
      ctx.lineWidth = 0.72;
      for (let e = 0; e < edges.length; e++) {
        const p1 = proj[edges[e][0]];
        const p2 = proj[edges[e][1]];
        const avgZ = (p1.z + p2.z) * 0.5;
        if (avgZ < -0.35) continue;
        const depthAlpha = Math.max(0, Math.min(1, (avgZ + 0.35) / 1.35));
        let alpha = depthAlpha * (st === 'processing' || st === 'thinking' ? 0.34 : 0.24);
        const vPos = (p1.v.v + p2.v.v) * 0.5;
        const sweep = Math.exp(-Math.pow((vPos - pulseWavePos) / 0.16, 2));
        alpha += sweep * (st === 'thinking' || st === 'processing' || st === 'alert' ? 0.34 : 0.12) * depthAlpha;
        if (p1.v.region === 'neck' || p2.v.region === 'neck') alpha *= 0.72;

        ctx.strokeStyle = `rgba(${pal.primary[0]}, ${pal.primary[1]}, ${pal.primary[2]}, ${alpha.toFixed(3)})`;
        ctx.beginPath();
        ctx.moveTo(p1.sx, p1.sy);
        ctx.lineTo(p2.sx, p2.sy);
        ctx.stroke();
      }

      for (let i = 0; i < proj.length; i++) {
        const p = proj[i];
        if (p.z < -0.25) continue;
        const depthAlpha = Math.max(0, Math.min(1, (p.z + 0.25) / 1.25));
        const twinkle = 0.65 + 0.35 * Math.sin(t * (st === 'thinking' ? 6 : 2.2) + p.v.twinkle);
        const r = (0.75 + p.v.weight * 0.65) * p.persp * 0.75;
        const a = depthAlpha * twinkle * (p.v.region === 'neck' ? 0.55 : 0.85);
        ctx.fillStyle = `rgba(${pal.core[0]}, ${pal.core[1]}, ${pal.core[2]}, ${a.toFixed(3)})`;
        ctx.fillRect(p.sx - r * 0.5, p.sy - r * 0.5, r, r);
      }

      const speedMult =
        st === 'thinking' ? 2.6 : st === 'processing' ? 3.2 : st === 'alert' ? 2.8 : st === 'listening' ? 1.5 : 0.75;
      for (let i = 0; i < pulses.length; i++) {
        const pl = pulses[i];
        pl.t += pl.speed * speedMult * pl.dir;
        if (pl.t > 1 || pl.t < 0) {
          pl.edgeIdx = Math.floor(Math.random() * edges.length);
          pl.t = pl.dir > 0 ? 0 : 1;
        }
        const edge = edges[pl.edgeIdx];
        const p1 = proj[edge[0]];
        const p2 = proj[edge[1]];
        if ((p1.z + p2.z) * 0.5 < 0.05) continue;
        const px = p1.sx + (p2.sx - p1.sx) * pl.t;
        const py = p1.sy + (p2.sy - p1.sy) * pl.t;
        ctx.fillStyle = `rgba(${pal.core[0]}, ${pal.core[1]}, ${pal.core[2]}, 0.92)`;
        ctx.beginPath();
        ctx.arc(px, py, st === 'thinking' || st === 'processing' ? 2.1 : 1.5, 0, Math.PI * 2);
        ctx.fill();
      }

      const gazeX = pointer.active ? pointer.x * 0.024 : Math.sin(t * 0.7) * 0.012;
      const gazeY = pointer.active ? pointer.y * 0.015 : 0;
      const openScaleY = Math.max(0.08, 1 - blinkAmount * 0.92);

      for (const ex of [-0.215, 0.215]) {
        const bx = ex * breath;
        const by = -0.145 * breath;
        const bz = 0.68 * breath;
        const x1 = bx * cosY + bz * sinY;
        const z1 = -bx * sinY + bz * cosY;
        const y2 = by * cosX - z1 * sinX;
        const z2 = by * sinX + z1 * cosX;
        const persp = camZ / (camZ - z2);
        const sx = cx + x1 * scale * persp;
        const sy = cy + y2 * scale * persp;
        const er = scale * 0.072 * persp;

        ctx.save();
        ctx.translate(sx, sy);
        ctx.scale(1, openScaleY);

        const eg = ctx.createRadialGradient(gazeX * scale, gazeY * scale, 1, 0, 0, er * 1.9);
        eg.addColorStop(0, `rgba(${pal.core[0]}, ${pal.core[1]}, ${pal.core[2]}, 0.95)`);
        eg.addColorStop(0.35, `rgba(${pal.primary[0]}, ${pal.primary[1]}, ${pal.primary[2]}, 0.65)`);
        eg.addColorStop(1, 'rgba(0, 0, 0, 0)');
        ctx.fillStyle = eg;
        ctx.beginPath();
        ctx.ellipse(0, 0, er * 1.65, er * 0.95, 0, 0, Math.PI * 2);
        ctx.fill();

        ctx.strokeStyle = `rgba(${pal.core[0]}, ${pal.core[1]}, ${pal.core[2]}, 0.72)`;
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.moveTo(-er * 1.35, 0);
        ctx.quadraticCurveTo(0, -er * 0.85, er * 1.35, 0);
        ctx.quadraticCurveTo(0, er * 0.65, -er * 1.35, 0);
        ctx.stroke();

        const ix = gazeX * scale * 1.15;
        const iy = gazeY * scale * 0.85;
        ctx.strokeStyle = `rgba(${pal.core[0]}, ${pal.core[1]}, ${pal.core[2]}, 0.9)`;
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.arc(ix, iy, er * 0.52, 0, Math.PI * 2);
        ctx.stroke();

        ctx.fillStyle = '#020817';
        ctx.beginPath();
        ctx.arc(ix, iy, er * 0.24, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = '#ffffff';
        ctx.beginPath();
        ctx.arc(ix - er * 0.14, iy - er * 0.14, er * 0.11, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      }

      // Optional synchronized audio/neural waveform canvas
      const wCanvas = waveformCanvasRef?.current;
      if (wCanvas) {
        const wCtx = wCanvas.getContext('2d');
        if (wCtx) {
          const ww = wCanvas.width;
          const wh = wCanvas.height;
          wCtx.clearRect(0, 0, ww, wh);
          const bars = 38;
          const barW = 3;
          const gap = (ww - bars * barW) / (bars - 1);
          const midY = wh / 2;
          const energy =
            st === 'speaking'
              ? 0.75 + smoothedMouth * 0.55
              : st === 'listening'
              ? 0.62 + Math.sin(t * 9) * 0.22
              : st === 'processing'
              ? 0.58
              : st === 'thinking'
              ? 0.45
              : st === 'alert'
              ? 0.72
              : 0.18;

          for (let i = 0; i < bars; i++) {
            const norm = (i / (bars - 1)) * 2 - 1;
            const env = Math.exp(-norm * norm * 2.4);
            const osc = Math.abs(
              Math.sin(t * (st === 'speaking' ? 11 : 4.5) + i * 0.55) * Math.cos(t * 3.1 - i * 0.28)
            );
            const h = Math.max(3, env * (6 + osc * (wh * 0.82) * energy));
            const x = i * (barW + gap);
            const grad = wCtx.createLinearGradient(x, midY - h / 2, x, midY + h / 2);
            grad.addColorStop(0, `rgba(${pal.accent[0]}, ${pal.accent[1]}, ${pal.accent[2]}, 0.92)`);
            grad.addColorStop(0.5, `rgba(${pal.core[0]}, ${pal.core[1]}, ${pal.core[2]}, 0.95)`);
            grad.addColorStop(1, `rgba(${pal.primary[0]}, ${pal.primary[1]}, ${pal.primary[2]}, 0.85)`);
            wCtx.fillStyle = grad;
            wCtx.beginPath();
            wCtx.roundRect(x, midY - h / 2, barW, h, 2);
            wCtx.fill();
          }
        }
      }

      rafId = requestAnimationFrame(draw);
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
      className="fixed inset-0 w-full h-full pointer-events-auto z-0"
      aria-label="SoSC 3D Neural Intelligence Interface"
    />
  );
}
