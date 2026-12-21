interface ConfidenceArcGaugeProps {
  confidence: number;
  status: string;
}

/**
 * Minimalist single-tone precision confidence meter (replaces multi-color arc speedometer).
 */
export function ConfidenceArcGauge({ confidence, status }: ConfidenceArcGaugeProps) {
  const clamped = Math.max(0, Math.min(1, confidence));
  const pct = (clamped * 100).toFixed(1);
  const isInsufficient = status === 'INSUFFICIENT_EVIDENCE';
  const isConfirmed = status === 'CONFIRMED' && !isInsufficient;

  const barColor = isInsufficient
    ? '#D99B26'
    : isConfirmed
      ? '#14F195'
      : '#E54814';

  const statusColor = isInsufficient
    ? '#D99B26'
    : isConfirmed
      ? '#14F195'
      : '#F4F1EA';

  return (
    <div className="space-y-3">
      <div className="flex items-baseline justify-between gap-3">
        <div>
          <div className="micro-label text-[#8A9099]">Calibrated Confidence</div>
          <div className="font-display text-[36px] font-semibold leading-none tracking-[-0.03em] tabular-nums text-[#F4F1EA] mt-1.5">
            {pct}
            <span className="text-base font-normal text-[#8A9099] ml-0.5">%</span>
          </div>
        </div>
        <span
          className="font-mono text-[10px] tracking-[0.12em] uppercase px-2 py-1 rounded-[4px] border"
          style={{
            color: statusColor,
            borderColor: `${statusColor}44`,
            backgroundColor: `${statusColor}12`,
          }}
        >
          {status}
        </span>
      </div>

      {/* Single-tone precision linear meter with 0.72 threshold hairline tick */}
      <div className="space-y-1.5">
        <div className="relative h-[5px] w-full bg-white/[0.08] rounded-[2px] overflow-visible">
          <div
            className="h-full rounded-[2px] transition-all duration-500 ease-out"
            style={{ width: `${clamped * 100}%`, backgroundColor: barColor }}
          />
          <div
            className="absolute -top-1.5 -bottom-1.5 w-px bg-[#F4F1EA]/70"
            style={{ left: '72%' }}
            title="Confirmation threshold: 0.72"
            aria-hidden="true"
          />
        </div>
        <div className="relative flex justify-between font-mono text-[9.5px] text-[#8A9099] tabular-nums">
          <span>0.00 abstain</span>
          <span
            className="absolute -translate-x-1/2 text-[#F4F1EA]/65"
            style={{ left: '72%' }}
          >
            0.72 bar
          </span>
          <span>1.00</span>
        </div>
      </div>
    </div>
  );
}
