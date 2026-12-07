// Props define what status value this badge should display.
type StatusBadgeProps = {
  status: string;
};

// Displays a colored badge based on alert status.
export function StatusBadge({ status }: StatusBadgeProps) {
  // Chooses badge color based on current alert status.
  const badgeClass =
    status === "Open"
      ? "bg-blue-100 text-blue-700"
      : status === "Investigating"
      ? "bg-purple-100 text-purple-700"
      : "bg-green-100 text-green-700";

  return (
    <span className={`rounded-full px-3 py-1 text-xs font-bold ${badgeClass}`}>
      {status}
    </span>
  );
}