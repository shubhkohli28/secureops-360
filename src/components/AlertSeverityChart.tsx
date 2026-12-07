"use client";

import { useEffect, useState } from "react";
import {
  BarChart,
  Bar,
  Cell,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

// This type describes one severity item received from the statistics API.
type SeverityStat = {
  severity: string;
  count: number;
};

// This type describes the complete response returned by /api/alert-stats.
type AlertStatsResponse = {
  totalAlerts: number;
  alertsBySeverity: SeverityStat[];
};

// This function returns a different chart colour for every severity level.
function getSeverityColor(severity: string) {
  if (severity === "Critical") {
    return "#dc2626";
  }

  if (severity === "High") {
    return "#ea580c";
  }

  if (severity === "Medium") {
    return "#ca8a04";
  }

  if (severity === "Low") {
    return "#16a34a";
  }

  return "#64748b";
}

// This component retrieves alert statistics and displays a severity bar chart.
export default function AlertSeverityChart() {
  const [chartData, setChartData] = useState<SeverityStat[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState("");

  // This effect loads chart information when the component first appears.
  useEffect(() => {
    // This function requests the calculated statistics from our API.
    async function loadAlertStats() {
      try {
        setIsLoading(true);
        setErrorMessage("");

        const response = await fetch("/api/alert-stats");

        // Stop if the server returns an unsuccessful status such as 404 or 500.
        if (!response.ok) {
          throw new Error("Could not load alert statistics.");
        }

        const data: AlertStatsResponse = await response.json();

        setChartData(data.alertsBySeverity);
      } catch (error) {
        console.error("Failed to load alert chart:", error);
        setErrorMessage("Unable to load the alert chart.");
      } finally {
        // This runs after either success or failure.
        setIsLoading(false);
      }
    }

    loadAlertStats();
  }, []);

  // Show a temporary message while the request is being completed.
  if (isLoading) {
    return (
      <div className="rounded-lg bg-white p-6 shadow">
        <p className="text-slate-500">Loading alert chart...</p>
      </div>
    );
  }

  // Show an error message if the API request failed.
  if (errorMessage) {
    return (
      <div className="rounded-lg bg-white p-6 shadow">
        <p className="text-red-600">{errorMessage}</p>
      </div>
    );
  }

  // Show a helpful message when there are no alerts to display.
  if (chartData.length === 0) {
    return (
      <div className="rounded-lg bg-white p-6 shadow">
        <h2 className="text-xl font-bold text-slate-900">
          Alerts by Severity
        </h2>

        <p className="mt-3 text-slate-500">
          No alert data is available for the last 30 days.
        </p>
      </div>
    );
  }

  return (
    <div className="rounded-lg bg-white p-6 shadow">
      <h2 className="text-xl font-bold text-slate-900">
        Alerts by Severity
      </h2>

      <p className="mt-1 text-sm text-slate-500">
        Security alerts generated during the last 30 days
      </p>

      {/* The fixed-height wrapper gives ResponsiveContainer space to draw the chart. */}
      <div className="mt-6 h-80 w-full min-w-0 overflow-hidden">
        <ResponsiveContainer width="100%" height="100%" minWidth={0}>
          <BarChart data={chartData}>
            <CartesianGrid strokeDasharray="3 3" />

            <XAxis
              dataKey="severity"
              tick={{ fill: "#475569" }}
            />

            <YAxis
              allowDecimals={false}
              tick={{ fill: "#475569" }}
            />

            <Tooltip />

            <Bar dataKey="count" radius={[6, 6, 0, 0]}>
              {/* Each bar receives the colour belonging to its severity. */}
              {chartData.map((item) => (
                <Cell
                  key={item.severity}
                  fill={getSeverityColor(item.severity)}
                />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
