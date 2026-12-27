interface ScoreGaugeProps {
  score: number | null;
  status?: string;
}

export default function ScoreGauge({ score, status }: ScoreGaugeProps) {
  const value = score ?? 0;
  const circumference = 2 * Math.PI * 52;
  const offset = circumference - (value / 100) * circumference;
  const label =
    score === null
      ? "aguardando scan"
      : value === 0
        ? "nada encontrado"
        : value < 35
          ? "exposição baixa"
          : value < 70
            ? "exposição moderada"
            : "exposição alta";
  const stroke = value >= 70 ? "#fb7185" : value >= 35 ? "#fbbf24" : "#38bdf8";

  return (
    <div className="flex items-center gap-4">
      <div className="relative h-32 w-32 flex-none" aria-label={`Score OPSEC ${score ?? "indisponível"}`}>
        <svg className="h-full w-full -rotate-90" viewBox="0 0 128 128" role="img">
          <defs>
            <linearGradient id="score-gradient" x1="0" y1="0" x2="1" y2="1">
              <stop stopColor="#e0f2fe" />
              <stop offset="0.55" stopColor={stroke} />
              <stop offset="1" stopColor="#075985" />
            </linearGradient>
          </defs>
          <circle cx="64" cy="64" r="52" fill="rgba(2,8,23,.55)" stroke="rgba(125,211,252,.14)" strokeWidth="10" />
          <circle
            cx="64"
            cy="64"
            r="52"
            fill="none"
            stroke="url(#score-gradient)"
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{ transition: "stroke-dashoffset 700ms ease" }}
          />
        </svg>
        <div className="absolute inset-0 grid place-items-center text-center">
          <div>
            <div className="text-4xl font-black tracking-tight text-white">
              {score === null ? "—" : value}
            </div>
            <div className="text-[10px] font-bold uppercase tracking-[0.22em] text-ice-300">
              / 100
            </div>
          </div>
        </div>
      </div>
      <div className="min-w-0">
        <p className="text-xs font-bold uppercase tracking-[0.24em] text-ice-300">
          Score OPSEC
        </p>
        <p className="mt-2 text-lg font-bold capitalize text-ice-50">{label}</p>
        <p className="mt-1 text-sm leading-6 text-slate-400">
          {status
            ? `Estado atual: ${status}. O número resume volume e sensibilidade dos achados.`
            : "Execute um scan autorizado para calcular a exposição encontrada."}
        </p>
      </div>
    </div>
  );
}
