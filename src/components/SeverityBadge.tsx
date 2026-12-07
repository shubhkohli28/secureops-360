// Props define what data this component expects from the parent component.
type SeverityBadgeProps = {
  severity: string;
};

// Displays a colored badge based on alert severity.
export function SeverityBadge({ severity }: SeverityBadgeProps) {
  // Chooses badge color based on severity value.
  const badgeClass =
    severity === "Critical"
      ? "bg-red-100 text-red-700"
      : severity === "High"
      ? "bg-orange-100 text-orange-700"
      : severity === "Medium"
      ? "bg-yellow-100 text-yellow-700"
      : "bg-green-100 text-green-700";

  return (
    <span className={`rounded-full px-3 py-1 text-xs font-bold ${badgeClass}`}>
      {severity}
    </span>
  );
}