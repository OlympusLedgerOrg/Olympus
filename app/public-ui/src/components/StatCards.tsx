import AnimatedNumber from "./AnimatedNumber";

interface StatCard {
  label: string;
  value: string | number;
  raw?: boolean;
}

interface StatCardsProps {
  cards: StatCard[];
  onRefetch: () => void;
}

export default function StatCards({ cards, onRefetch }: StatCardsProps) {
  return (
    <div className="stats-grid">
      {cards.map((s) => (
        <button key={s.label} type="button" className="stat-card ods-card" onClick={onRefetch}>
          <div className="stat-label">{s.label}</div>
          <div className="stat-value ods-accent">
            {s.raw ? String(s.value) : <AnimatedNumber value={Number(s.value)} />}
          </div>
        </button>
      ))}
    </div>
  );
}
