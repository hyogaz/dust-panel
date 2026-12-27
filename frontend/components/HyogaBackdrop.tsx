const STARS = [
  [72, 86], [132, 52], [196, 118], [262, 74], [326, 146], [402, 92],
  [486, 54], [548, 132], [628, 78], [706, 154], [792, 66], [866, 126],
  [96, 238], [842, 258], [748, 342], [154, 374], [64, 492], [884, 470],
] as const;

const CONSTELLATION = [
  [118, 392], [206, 318], [302, 356], [392, 258], [492, 302],
  [586, 202], [690, 248], [792, 154], [862, 218],
] as const;

export default function HyogaBackdrop({ compact = false }: { compact?: boolean }) {
  return (
    <div className="pointer-events-none absolute inset-0 overflow-hidden" aria-hidden="true">
      <svg
        className={`absolute left-1/2 top-0 w-[1100px] max-w-none -translate-x-1/2 ${compact ? "opacity-45" : "opacity-80"}`}
        viewBox="0 0 960 620"
        fill="none"
      >
        <defs>
          <linearGradient id="constellation-line" x1="0" y1="0" x2="1" y2="0">
            <stop stopColor="#38bdf8" stopOpacity="0" />
            <stop offset="0.5" stopColor="#bae6fd" stopOpacity="0.72" />
            <stop offset="1" stopColor="#22d3ee" stopOpacity="0" />
          </linearGradient>
          <radialGradient id="star-glow">
            <stop stopColor="#f0f9ff" />
            <stop offset="0.35" stopColor="#7dd3fc" stopOpacity="0.85" />
            <stop offset="1" stopColor="#0ea5e9" stopOpacity="0" />
          </radialGradient>
        </defs>

        {STARS.map(([cx, cy], index) => (
          <circle
            key={`${cx}-${cy}`}
            className="star"
            cx={cx}
            cy={cy}
            r={index % 5 === 0 ? 2.2 : 1.25}
            fill="url(#star-glow)"
          />
        ))}

        <polyline
          points={CONSTELLATION.map(([x, y]) => `${x},${y}`).join(" ")}
          stroke="url(#constellation-line)"
          strokeWidth="1.4"
        />
        <path d="M302 356 392 430 492 302M586 202 620 330 690 248" stroke="#38bdf8" strokeOpacity="0.28" />
        {CONSTELLATION.map(([cx, cy], index) => (
          <g key={`${cx}-${cy}`} className="star">
            <circle cx={cx} cy={cy} r={index === 4 ? 13 : 9} fill="url(#star-glow)" opacity="0.52" />
            <path
              d={`M${cx} ${cy - 8} L${cx + 2.4} ${cy - 2.4} L${cx + 8} ${cy} L${cx + 2.4} ${cy + 2.4} L${cx} ${cy + 8} L${cx - 2.4} ${cy + 2.4} L${cx - 8} ${cy} L${cx - 2.4} ${cy - 2.4}Z`}
              fill="#e0f2fe"
            />
          </g>
        ))}
      </svg>

      <div className="absolute -left-28 top-1/3 h-72 w-72 rotate-45 border border-ice-300/10 bg-ice-400/[0.025] shadow-glow" />
      <div className="absolute -right-20 top-20 h-56 w-56 rotate-12 border border-cyan-300/10 bg-cyan-300/[0.025]" />
      <div className="absolute bottom-[-9rem] left-[42%] h-80 w-80 rotate-45 border border-ice-200/[0.07] bg-ice-500/[0.02]" />
      <div className="absolute inset-x-0 bottom-0 h-56 bg-gradient-to-t from-abyss to-transparent" />
    </div>
  );
}
