// Props define what data this dashboard card needs.
type StatCardProps = {
  title: string;
  value: number | string;
  color: string;
};

// Displays one dashboard statistic card.
export function StatCard({ title, value, color }: StatCardProps) {
  return (
    <div className="rounded-lg bg-white p-6 shadow">
      <p className="text-sm text-slate-500">{title}</p>

      <h2 className={`mt-2 text-3xl font-bold ${color}`}>
        {value}
      </h2>
    </div>
  );
}