import type { Overview } from '../types';

type TrendPoint = Overview['trend'][number];

export function TrendChart({ data }: { data: TrendPoint[] }) {
  const W = 760;
  const H = 190;
  const padL = 8;
  const padR = 8;
  const padT = 14;
  const padB = 26;
  const innerW = W - padL - padR;
  const innerH = H - padT - padB;
  const max = Math.max(4, ...data.map((d) => d.allow + d.review + d.block));
  const step = innerW / Math.max(1, data.length);
  const barW = Math.min(30, step * 0.58);
  const ticks = [0, Math.round(max / 2), max];

  return (
    <div>
      <svg className="trend-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Reviews per day by verdict over the last 14 days">
        {ticks.map((t) => {
          const y = padT + innerH - (t / max) * innerH;
          return (
            <g key={t}>
              <line x1={padL} x2={W - padR} y1={y} y2={y} stroke="var(--chart-grid)" strokeWidth="1" />
              <text x={W - padR} y={y - 4} textAnchor="end" fontSize="9" fontFamily="IBM Plex Mono, monospace" fill="var(--faint)">
                {t}
              </text>
            </g>
          );
        })}
        {data.map((d, i) => {
          const x = padL + i * step + (step - barW) / 2;
          const total = d.allow + d.review + d.block;
          const hAllow = (d.allow / max) * innerH;
          const hReview = (d.review / max) * innerH;
          const hBlock = (d.block / max) * innerH;
          let y = padT + innerH;
          const label = new Date(d.day + 'T00:00:00').toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
          const showLabel = data.length <= 8 || i % Math.ceil(data.length / 7) === 0 || i === data.length - 1;
          return (
            <g key={d.day}>
              {total === 0 && (
                <rect x={x} y={padT + innerH - 2} width={barW} height={2} fill="var(--rule)" />
              )}
              {hAllow > 0 && <rect x={x} y={(y -= hAllow)} width={barW} height={Math.max(1, hAllow)} fill="var(--chart-allow)" />}
              {hReview > 0 && <rect x={x} y={(y -= hReview)} width={barW} height={Math.max(1, hReview)} fill="var(--chart-review)" />}
              {hBlock > 0 && <rect x={x} y={(y -= hBlock)} width={barW} height={Math.max(1, hBlock)} fill="var(--chart-block)" />}
              {total > 0 && (
                <title>{`${label}: ${d.allow} allow · ${d.review} review · ${d.block} block`}</title>
              )}
              {showLabel && (
                <text x={x + barW / 2} y={H - 8} textAnchor="middle" fontSize="9" fontFamily="IBM Plex Mono, monospace" fill="var(--faint)">
                  {new Date(d.day + 'T00:00:00').toLocaleDateString(undefined, { month: 'numeric', day: 'numeric' })}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <div className="chart-legend" style={{ marginTop: 6 }}>
        <span>
          <span className="legend-dot" style={{ background: 'var(--chart-allow)' }} />
          Allow
        </span>
        <span>
          <span className="legend-dot" style={{ background: 'var(--chart-review)' }} />
          Review
        </span>
        <span>
          <span className="legend-dot" style={{ background: 'var(--chart-block)' }} />
          Block
        </span>
      </div>
    </div>
  );
}

export function CapabilityBars({ items }: { items: Overview['capabilityDistribution'] }) {
  const max = Math.max(1, ...items.map((i) => i.reviews));
  if (!items.length) return null;
  return (
    <div>
      {items.map((item) => (
        <div className="cap-row" key={item.key}>
          <div className="cap-name" title={`${item.key} — ${item.severity}`}>
            {item.label}
          </div>
          <div className="cap-track" aria-hidden="true">
            <div className={`cap-fill ${item.category}`} style={{ width: `${Math.max(3, (item.reviews / max) * 100)}%` }} />
          </div>
          <div className="cap-num" title={`Observed in ${item.reviews} reviewed release(s)`}>
            {item.reviews}
          </div>
        </div>
      ))}
    </div>
  );
}
