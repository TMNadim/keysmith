import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { analyzePasswordStrength } from '../lib/crypto';
import type { StrengthTier } from '../lib/types';

interface StrengthMeterProps {
  password: string;
  compact?: boolean;
}

const TIER_STYLES: Record<
  StrengthTier,
  { text: string; bar: string; segments: number }
> = {
  weak: { text: 'text-red-700', bar: 'bg-red-600', segments: 1 },
  fair: { text: 'text-amber-700', bar: 'bg-amber-500', segments: 2 },
  strong: { text: 'text-emerald-700', bar: 'bg-emerald-600', segments: 3 },
  'very-strong': { text: 'text-emerald-800', bar: 'bg-emerald-700', segments: 4 },
};

export function StrengthMeter({ password, compact = false }: StrengthMeterProps) {
  const result = analyzePasswordStrength(password);
  const style = TIER_STYLES[result.tier];

  const Icon =
    result.tier === 'weak'
      ? ShieldAlert
      : result.tier === 'fair'
        ? AlertTriangle
        : result.tier === 'strong'
          ? CheckCircle2
          : ShieldCheck;

  return (
    <div className={compact ? 'space-y-1.5' : 'space-y-2'}>
      <div className="grid grid-cols-4 gap-1.5" aria-hidden="true">
        {[1, 2, 3, 4].map((step) => (
          <div
            key={step}
            className={`h-1.5 rounded-full transition-colors duration-150 ${
              step <= style.segments ? style.bar : 'bg-slate-200'
            }`}
          />
        ))}
      </div>
      <div className="flex items-center justify-between gap-2 text-xs">
        <span className={`inline-flex items-center gap-1.5 font-medium ${style.text}`}>
          <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{result.label}</span>
        </span>
        <span className="font-mono tabular-nums text-slate-500">
          {result.entropyBits} bits
          {!compact && ` · ${result.crackTime}`}
        </span>
      </div>
    </div>
  );
}
