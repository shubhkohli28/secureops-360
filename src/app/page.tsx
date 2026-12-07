"use client";
import { useEffect, useRef, useState } from "react"
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge } from "@/components/StatusBadge";
import { StatCard } from "@/components/StatCard";
import type { Alert, LoginStats, PacketStats } from "@/types/security";
import AlertSeverityChart from "@/components/AlertSeverityChart";
;

// Sample rows provide initial dashboard content until the API response arrives.
const initialAlerts : Alert[]= [
  {
    id : 1,
    type : "Brute Force",
    source : "Login Page",
    severity : "High",
    status : "Open",
    ip : "192.168.1.24",
    time: "2 minutes ago",
  },
   {
    id: 2,
    type: "SQL Injection",
    source: "Search Bar",
    severity: "Critical",
    status : "Investigating",
    ip: "10.0.0.15",
    time: "8 minutes ago",
  },
   {
    id: 3,
    type: "Suspicious File",
    source: "File Upload",
    severity: "Medium",
    status : "Resolved",
    ip: "172.16.0.9",
    time: "15 minutes ago",
  },
];


/** Renders the interactive security dashboard and its alert-management tools. */
export default function Home() {
  // Keep the Attack Lab input, API-backed alerts, and current detection result in UI state.
  const [input, setInput] = useState("");
  const [result, setResult] = useState({ type: "Waiting", severity: "None", message: "Enter a sample to analyze" });
  const [alerts, setAlerts] = useState<Alert[]>(initialAlerts);
  // This state stores the currently selected alerts-table page.
const [currentPage, setCurrentPage] = useState(1);

// This determines how many alerts are displayed on one page.
const alertsPerPage = 5;
const [loginStats, setLoginStats] = useState<LoginStats>({
  totalLoginEvents: 0,
  failedLoginEvents: 0,
  successfulLoginEvents: 0,
});
  // Derive the summary-card counts from the current alert list.
  const totalEvents = alerts.length;
  const openAlerts = alerts.filter((alert) => alert.status === "Open").length;
  const highRiskAlerts = alerts.filter((alert) => alert.severity === "High" || alert.severity==="Critical").length;
  const attackLabAlerts = alerts.filter((alert) => alert.source === "Attack Lab").length;
  const [severityFilter, setSeverityFilter] = useState("All");
  const [statusFilter, setStatusFilter] = useState("All");

  // Keep the login form fields and any returned message in UI state.
  const[loginEmail , setLoginEmail] = useState("");
  const[loginPassword , setLoginPassword] = useState("");
  const [loginIp , setLoginIp] = useState("");
  const [loginMessage , setLoginMessage] = useState("");
  // Keep the file upload fields and any returned message in UI state.
  const[filename, setFilename] = useState("");
  const[fileMessage, setFileMessage] = useState("");

  // Keep the email sender fields and any returned message in the UI state
  const [emailSender, setEmailSender] = useState("");
  const [emailSubject, setEmailSubject] = useState("");
  const [emailBody, setEmailBody] = useState("");
  const [emailMessage, setEmailMessage] = useState("");

// Stores the selected packet file before sending it to the backend.
  const [packetFile, setPacketFile] = useState<File | null>(null);
// Stores the packet analysis result message shown on the dashboard.
  const [packetMessage, setPacketMessage] = useState(""); 
  
// Stores packet scan statistics loaded from the database.
  const [packetStats, setPacketStats] = useState<PacketStats>({
  totalPacketScans: 0,
  suspiciousPacketScans: 0,
  safePacketScans: 0,
});

// Stores the database query entered by the user for analysis.
  const [dbQuery, setDbQuery] = useState("");
// Stores the database query analysis message shown on the dashboard.
  const [dbQueryMessage, setDbQueryMessage] = useState("");

// Stores which alert source is selected in the source filter.
  const [sourceFilter, setSourceFilter] = useState("All");

// Stores the text typed in the alert search box.
  const [alertSearch, setAlertSearch] = useState("");

// Selects the five newest alerts for the recent activity timeline.
  const recentTimelineAlerts = alerts.slice(0, 5);

// Tracks whether dashboard data is currently being refreshed.
const [isRefreshing, setIsRefreshing] = useState(false);

// Stores any dashboard refresh error message.
const [dashboardError, setDashboardError] = useState("");

// Dashboard summary cards are rendered from these values and their display colors.
  const stats = [
    {
      title : "Total Events",
      value : totalEvents,
      color : "text-blue-600",
    },
    {
      title : "Open Alerts",
      value : openAlerts,
      color : "text-orange-600",
    },
    {
      title : "High-Risk Alerts",
      value : highRiskAlerts,
      color : "text-red-600",
    },
    {
      title : "Attack Lab Alerts",
      value : attackLabAlerts,
      color : "text-green-600",
    },
    {
      title : "Login Attempts",
      value : loginStats.totalLoginEvents,
      color : "text-blue-600",
    },
    {
      title : "Failed Logins",
      value : loginStats.failedLoginEvents,
      color : "text-red-600",
    },
    {
      title : "Successful Logins",
      value : loginStats.successfulLoginEvents,
      color : "text-green-600",
    },
  ];

  // This reference stores the Attack Lab delay timer between renders.
const analysisTimer = useRef<ReturnType<typeof setTimeout> | null>(
  null
);

  // Loads latest alerts from PostgreSQL.
async function fetchAlerts() {
  const response = await fetch("/api/alerts");
  const data = await response.json();

  setAlerts(data);
}

// Loads login statistics from PostgreSQL.
async function fetchLoginStats() {
  const response = await fetch("/api/login-events");
  const data = await response.json();

  setLoginStats(data);
}

// Loads packet scan statistics from PostgreSQL.
async function fetchPacketStats() {
  const response = await fetch("/api/packet-stats");
  const data = await response.json();

  setPacketStats(data);
}

// Refreshes all dashboard data at once.
// Refreshes all dashboard data and handles loading/error states.
async function refreshDashboard() {
  try {
    // Shows loading state before requests start.
    setIsRefreshing(true);

    // Clears old error message before trying again.
    setDashboardError("");

    // Loads all important dashboard data from backend.
    await fetchAlerts();
    await fetchLoginStats();
    await fetchPacketStats();
  } catch (error) {
    // Shows user-friendly error if refresh fails.
    setDashboardError("Failed to refresh dashboard data.");
  } finally {
    // Turns off loading state after success or failure.
    setIsRefreshing(false);
  }
}
  // Load persisted alerts once when the dashboard first mounts in the browser.
  useEffect(()=>{
    refreshDashboard();
},[]); 
  // This effect clears the pending timer when the component is removed.
useEffect(() => {
  return () => {
    if (analysisTimer.current) {
      clearTimeout(analysisTimer.current);
    }
  };
}, []);
// Filters alerts by severity, status, source, and search text.
const filteredAlerts = alerts.filter((alert) => {
  // Checks whether selected severity matches this alert.
  const severityMatches =
    severityFilter === "All" || alert.severity === severityFilter;

  // Checks whether selected status matches this alert.
  const statusMatches =
    statusFilter === "All" || alert.status === statusFilter;

  // Checks whether selected source matches this alert.
  const sourceMatches =
    sourceFilter === "All" || alert.source === sourceFilter;

  // Converts search text to lowercase for case-insensitive searching.
  const searchText = alertSearch.toLowerCase();

  // Checks whether alert contains the searched text.
  const searchMatches =
    alert.type.toLowerCase().includes(searchText) ||
    alert.source.toLowerCase().includes(searchText) ||
    alert.severity.toLowerCase().includes(searchText) ||
    alert.status.toLowerCase().includes(searchText) ||
    alert.ip.toLowerCase().includes(searchText) ||
    alert.message?.toLowerCase().includes(searchText);

  // Alert is shown only if all filters and search match.
  return severityMatches && statusMatches && sourceMatches && searchMatches;
});

// Calculate how many table pages are required.
const totalPages = Math.max(
  1,
  Math.ceil(filteredAlerts.length / alertsPerPage)
);

// Prevent the selected page from exceeding the available pages.
const safeCurrentPage = Math.min(currentPage, totalPages);

// Calculate where the current page begins in the alerts array.
const firstAlertIndex = (safeCurrentPage - 1) * alertsPerPage;

// Calculate where the current page ends.
const lastAlertIndex = firstAlertIndex + alertsPerPage;

// Extract only the alerts that belong to the current page.
const paginatedAlerts = filteredAlerts.slice(
  firstAlertIndex,
  lastAlertIndex
);


// Calculates an overall risk score based on unresolved alert severity.
const riskScore = Math.min(
  100,
  alerts.reduce((score, alert) => {
    // Resolved alerts should not increase current risk.
    if (alert.status === "Resolved") {
      return score;
    }

    // Critical alerts increase risk the most.
    if (alert.severity === "Critical") {
      return score + 25;
    }

    // High alerts increase risk strongly.
    if (alert.severity === "High") {
      return score + 15;
    }

    // Medium alerts add moderate risk.
    if (alert.severity === "Medium") {
      return score + 7;
    }

    // Low alerts add small risk.
    return score + 2;
  }, 0)
);

// Converts the numeric risk score into a readable label.
const riskLevel =
  riskScore >= 70
    ? "Critical"
    : riskScore >= 40
    ? "High"
    : riskScore >= 20
    ? "Medium"
    : "Low";

/** Analyzes the current sample and adds any returned threat alert to the dashboard. */
async function analyzeInput(value: string) {
  
  // Send non-empty text to the detection API and display its classification.
  const response = await fetch("/api/detect", {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ input: value }),
  });
  // Reset the result without making a request when the input contains only whitespace.
  if (value.trim() === "") {
    setResult({
      type: "Waiting", 
      severity: "None", 
      message: "Enter a sample to analyze",
    });
    return;
  }
  const data = await response.json();

  const detection = data.result;
  const savedAlert = data.alert;

setResult(detection);

  // Clean samples and detections without an alert require no alert-list update.
  if (detection.type === "Clean" || !savedAlert) {
    return;
  }

  // Avoid displaying the same persisted alert more than once.
  setAlerts((prevAlerts) => {
  const alreadyAdded = prevAlerts.some(
    (alert) => alert.id === savedAlert.id
  );

  if (alreadyAdded) {
    return prevAlerts;
  }

  return [savedAlert, ...prevAlerts];
});
}
// This function updates the textarea immediately but delays the API request.
function handleInputChange(value: string) {
  setInput(value);

  // Cancel the previous timer whenever the user types another character.
  if (analysisTimer.current) {
    clearTimeout(analysisTimer.current);
  }

  // Reset the result when the textarea becomes empty.
  if (value.trim() === "") {
    setResult({
      type: "Waiting",
      severity: "None",
      message: "Enter a sample to analyze.",
    });

    return;
  }

  // Analyze only after the user has stopped typing for 600 milliseconds.
  analysisTimer.current = setTimeout(() => {
    analyzeInput(value);
  }, 600);
}
/** Saves an alert status change and mirrors the returned record in local state. */
async function updateAlertStatus(id: number, newStatus: string) {
// Ask the API to persist the selected status for this alert.
const response = await fetch(`/api/alerts/${id}`, {
    method: "PATCH",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      status: newStatus,
    }),
  });

  const updatedAlert = await response.json();

  // Replace only the changed alert, preserving the rest of the current list.
  setAlerts((prevAlerts) =>
    prevAlerts.map((alert) => {
      if (alert.id === id) {
        return updatedAlert;
      }

      return alert;
    })
  );
}

// Handles the login simulation form submission and updates the dashboard with any new alert.
async function handleLoginSimulation() {
  const  response = await fetch("/api/login-simulate",{
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      email: loginEmail,
      password: loginPassword,
      ip: loginIp,
    }),
  });
  // Parse the response and update the login message and alert list accordingly.
  const data = await response.json();
  // Update the login event statistics in local state based on the response from the server.
  setLoginStats((prev) => ({
  ...prev,
  totalLoginEvents: prev.totalLoginEvents + 1,
  failedLoginEvents: data.success
    ? prev.failedLoginEvents
    : prev.failedLoginEvents + 1,
  successfulLoginEvents: data.success
    ? prev.successfulLoginEvents + 1
    : prev.successfulLoginEvents,
  }));
  // Update the login message based on the response from the server.
  if(data.success){
    setLoginMessage("Login simulation successful. Alert generated.");
  }
  // If the response indicates that a brute force alert was created or already exists, update the login message and add the alert to the list if it's not already present.
  else if(data.alert){
    setLoginMessage("Brute force alert created or already exsists.");

    setAlerts((prevAlerts) => {
      const alreadyAdded = prevAlerts.some(
        (alert) => alert.id === data.alert.id
      );
        
      if (alreadyAdded) {
        return prevAlerts;
      }
      return [data.alert, ...prevAlerts];
    });
  }
  // If the response indicates a failed login attempt without creating an alert, update the login message accordingly.
  else {
    setLoginMessage("Failed login stored. Keep trying to trigger a brute-force alert.");
  }
}

// Handles the file analysis form submission and updates the dashboard with any new alert.
async function handleFileAnalyze() {
  if(filename.trim() === ""){
    setFileMessage("Please select a file to analyze.");
    return;
  }
// Send the selected file name to the file analysis API and handle the response.
  const response = await fetch("/api/file-analyze", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ 
      fileName: filename,
      fileSize : 0,
     }),
  });
  // If the response is not OK, set an error message and return early.
  if(!response.ok){
    setFileMessage('File analyzer failed. Status: ${response.status}');
    return;
  }
  // Parse the response and update the file message and alert list accordingly.
  const data = await response.json();
// Update the file message based on the response from the server.
  setFileMessage(data.fileScan.reason);
// If the response indicates that a new alert was created, add it to the alert list if it's not already present.
  if(data.alert){
    setAlerts((prevAlerts)=>{
      const areadyExists = prevAlerts.some(
        (alert) => alert.id === data.alert.id
      );
      if(areadyExists){
        return prevAlerts;
      }
      return [data.alert, ...prevAlerts];
    });
  }
}
// 
// Validate the email fields, request a phishing analysis, and add any returned alert.
async function handleEmailAnalyze() {
  if (
    emailSender.trim() === "" ||
    emailSubject.trim() === "" ||
    emailBody.trim() === ""
  ) {
    setEmailMessage("Please fill sender, subject, and email body.");
    return;
  }

  const response = await fetch("/api/email-analyze", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      sender: emailSender,
      subject: emailSubject,
      body: emailBody,
    }),
  });

  if (!response.ok) {
    setEmailMessage(`Email analyzer failed. Status: ${response.status}`);
    return;
  }

  const data = await response.json();
  const emailScan = data.emailScan ?? {};

  // Show the phishing risk summary returned by the email-analysis API.
  setEmailMessage(
    `Risk: ${emailScan.risk ?? "Unknown"} | Score: ${emailScan.phishingScore ?? 0}/100 - ${emailScan.reason ?? "No reason provided."}`
  );

  if (data.alert) {
    setAlerts((prevAlerts) => {
      const alreadyExists = prevAlerts.some(
        (alert) => alert.id === data.alert.id
      );

      if (alreadyExists) {
        return prevAlerts;
      }

      return [data.alert, ...prevAlerts];
    });
  }
}
// Sends the selected packet file to the backend packet analyzer API.
async function handlePacketAnalyze() {
  // Stops the function if no file is selected.
  if (!packetFile) {
    setPacketMessage("Please select a .pcap file first.");
    return;
  }

  // FormData is used because file uploads cannot be sent as normal JSON.
  const formData = new FormData();
  formData.append("file", packetFile);

  // Sends the packet file to the backend API route.
  const response = await fetch("/api/packet-analyze", {
    method: "POST",
    body: formData,
  });

  // Shows a readable error if backend analysis fails.
  if (!response.ok) {
    setPacketMessage(`Packet analyzer failed. Status: ${response.status}`);
    return;
  }

  // Reads the packet scan result returned by the backend.
  const data = await response.json();

  // Updates packet scan cards immediately after a new packet scan.
  setPacketStats((prev) => ({
  totalPacketScans: prev.totalPacketScans + 1,
  suspiciousPacketScans: data.packetScan.suspicious
    ? prev.suspiciousPacketScans + 1
    : prev.suspiciousPacketScans,
  safePacketScans: data.packetScan.suspicious
    ? prev.safePacketScans
    : prev.safePacketScans + 1,
  }));

  // Shows the summary result in the frontend.
  setPacketMessage(
    `Packets: ${data.packetScan.totalPackets} | Source IPs: ${data.packetScan.uniqueSourceIps} | Destination IPs: ${data.packetScan.uniqueDestinationIps} | Top Protocol: ${data.packetScan.topProtocol} | ${data.packetScan.reason}`
  );

  // Adds packet alert to the dashboard if backend created one.
  if (data.alert) {
    setAlerts((prevAlerts) => {
      const alreadyExists = prevAlerts.some(
        (alert) => alert.id === data.alert.id
      );

      if (alreadyExists) {
        return prevAlerts;
      }

      return [data.alert, ...prevAlerts];
    });
  }
}
// Sends a database query to the backend analyzer and updates alerts if needed.
async function handleDbQueryAnalyze() {
  // Prevents empty query submissions.
  if (dbQuery.trim() === "") {
    setDbQueryMessage("Please enter a database query.");
    return;
  }

  // Sends the query to the backend database monitor API.
  const response = await fetch("/api/db-query-analyze", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      query: dbQuery,
      username: "demo_user",
    }),
  });

  // Shows a readable error if backend analysis fails.
  if (!response.ok) {
    setDbQueryMessage(`Database query analyzer failed. Status: ${response.status}`);
    return;
  }

  // Reads the query analysis result from backend.
  const data = await response.json();

  // Shows the database query analysis result.
  setDbQueryMessage(
    `Risk: ${data.dbQueryLog.risk} | ${data.dbQueryLog.reason}`
  );

  // Adds database alert to dashboard if backend created one.
  if (data.alert) {
    setAlerts((prevAlerts) => {
      const alreadyExists = prevAlerts.some(
        (alert) => alert.id === data.alert.id
      );

      if (alreadyExists) {
        return prevAlerts;
      }

      return [data.alert, ...prevAlerts];
    });
  }
}

// Resets all alert filters and search input back to default values.
  function clearAlertFilters() {
    setSeverityFilter("All");
    setStatusFilter("All");
    setSourceFilter("All");
    setAlertSearch("");
  }
// Renders the dashboard's summary cards, alert list, and Attack Lab input form.
  return (
    <main className="min-h-screen bg-slate-100 p-8">
      <section className="mx-auto max-w-6xl">
        {/* Product heading and brief description of the dashboard's monitoring scope. */}
        <h1 className="text-4xl font-bold text-slate-900">
          SecureOps 360
        </h1>

        <p className="mt-3 text-slate-600">
          A full-stack SIEM dashboard for monitoring web application security,
          login attacks, database activity, files, emails, and network events.
        </p>
     <button
  onClick={refreshDashboard}
  disabled={isRefreshing}
  className="mt-5 rounded-lg bg-slate-900 px-5 py-2 font-semibold text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:bg-slate-400"
>
  {isRefreshing ? "Refreshing..." : "Refresh Dashboard"}
</button>
{dashboardError && (
  <p className="mt-3 rounded-lg bg-red-50 p-3 text-sm text-red-700">
    {dashboardError}
  </p>
)}
        {/* Summary cards show counts calculated from the currently loaded alerts. */}
        <div className="mt-8 grid gap-6 md:grid-cols-4">
         {stats.map((stat) => (
  <StatCard
    key={stat.title}
    title={stat.title}
    value={stat.value}
    color={stat.color}
  />
))}
        </div>
{/* This component displays the number of alerts in each severity category. */}
<div className="mt-8">
  <AlertSeverityChart />
</div>
        {/* Alert list with severity/status filters and controls for updating each alert. */}
        <div className="mt-8 rounded-lg bg-white p-6 shadow">
  <div className="flex items-center justify-between gap-4">
  <h2 className="text-xl font-bold text-slate-900">
    Recent Security Alerts
  </h2>
  <div className= "flex gap-3">
  <select
    value={severityFilter}
    onChange={(e) => setSeverityFilter(e.target.value)}
    className="rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900"
  >
    <option value="All">All</option>
    <option value="Critical">Critical</option>
    <option value="High">High</option>
    <option value="Medium">Medium</option>
    <option value="Low">Low</option>
  </select>
  <select 
  value ={statusFilter}
  onChange={(e) => setStatusFilter(e.target.value)}
  className="rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900"
  >
    <option value="All">All Status</option>
    <option value="Open">Open</option>
    <option value="Investigating">Investigating</option>
    <option value="Resolved">Resolved</option>
</select>
<select
  value={sourceFilter}
  onChange={(e) => setSourceFilter(e.target.value)}
  className="rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900"
>
  <option value="All">All Sources</option>
  <option value="Attack Lab">Attack Lab</option>
  <option value="Authentication">Authentication</option>
  <option value="File Analyzer">File Analyzer</option>
  <option value="Email Analyzer">Email Analyzer</option>
  <option value="Packet Analyzer">Packet Analyzer</option>
  <option value="Database Monitor">Database Monitor</option>
  </select>
  </div>
</div>
</div>

<button
  onClick={clearAlertFilters}
  className="rounded-lg bg-slate-200 px-4 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-300"
>
  Clear Filters
</button>

<input
  value={alertSearch}
  onChange={(e) => setAlertSearch(e.target.value)}
  placeholder="Search alerts by type, source, IP, or message..."
  className="mt-4 w-full rounded-lg border border-slate-300 p-3 text-sm text-slate-900 outline-none focus:border-blue-500"
/>

{/* Displays the filtered alerts and provides the status-action buttons. */}
<div className="mt-4 overflow-x-auto">
    <table className="w-full text-left text-sm">
      <thead>
        <tr className="border-b text-slate-700">
          <th className="py-3">Type</th>
          <th className="py-3">Source</th>
          <th className="py-4">Severity</th>
          <th className="py-3">Status</th>
          <th className="py-4 px-3">IP Address</th>
          <th className="py-3">Time</th>
          <th className="px-4 py-3">Action</th>
        </tr>
      </thead>

      <tbody>
        {filteredAlerts.length === 0 ? (
          <tr>
            <td
              colSpan={7}
              className="py-8 text-center text-sm text-slate-500"
            >
              No alerts found for the selected filters.
            </td>
          </tr>
        ) : (
          paginatedAlerts.map((alert) => (
            <tr key={alert.id} className="border-b last:border-none">
            <td className="py-3 font-medium text-blue-600">{alert.type}</td>
            <td className="py-3 px-2 text-blue-600">{alert.source}</td>
            <td className="py-3 text-blue-600">
               <SeverityBadge severity={alert.severity} />
              </td>
            <td className="py-3 px-2">
  <StatusBadge status={alert.status} />
</td>
            <td className="py-3 px-2 text-blue-600 font-mono">{alert.ip}</td>
            <td className="py-3 px-2 text-blue-600">
  {alert.time
    ? alert.time
    : alert.createdAt
    ? new Date(alert.createdAt).toLocaleString()
    : "Just now"}
</td>
            <td className="px-4 py-4">
  <div className="flex gap-2">
    <button
      onClick={() => updateAlertStatus(alert.id, "Investigating")}
      className="rounded-lg bg-purple-100 px-3 py-1 text-xs font-bold text-purple-700"
    >
      Investigate
    </button>

    <button
      onClick={() => updateAlertStatus(alert.id, "Resolved")}
      className="rounded-lg bg-green-100 px-3 py-1 text-xs font-bold text-green-700"
    >
      Resolve
    </button>
  </div>
</td>
            </tr>
          ))
        )}
      </tbody>
    </table>
   {/* These controls allow the user to move between alert-table pages. */}
<div className="mt-5 flex items-center justify-between">
  <p className="text-sm text-slate-600">
    Page {safeCurrentPage} of {totalPages}
  </p>

  <div className="flex gap-2">
    <button
      // Move backward by one page without going below page one.
      onClick={() =>
        setCurrentPage((previousPage) =>
          Math.max(previousPage - 1, 1)
        )
      }
      disabled={safeCurrentPage === 1}
      className="rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 disabled:cursor-not-allowed disabled:opacity-40"
    >
      Previous
    </button>

    <button
      // Move forward by one page without exceeding the final page.
      onClick={() =>
        setCurrentPage((previousPage) =>
          Math.min(previousPage + 1, totalPages)
        )
      }
      disabled={safeCurrentPage === totalPages}
      className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-medium text-white disabled:cursor-not-allowed disabled:opacity-40"
    >
      Next
    </button>
  </div>
</div> 
  </div>

<div className="mt-8 rounded-lg bg-white p-6 shadow">
  <h2 className="text-xl font-bold text-slate-900">
    Recent Activity Timeline
  </h2>

  <div className="mt-5 space-y-4">
    {recentTimelineAlerts.length === 0 ? (
      <p className="text-sm text-slate-500">
        No recent activity available.
      </p>
    ) : (
      recentTimelineAlerts.map((alert) => (
        <div
          key={alert.id}
          className="border-l-4 border-blue-500 bg-slate-50 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-semibold text-slate-900">
              {alert.type}
            </h3>

            <span className="text-xs text-slate-500">
              {alert.time
                ? alert.time
                : alert.createdAt
                ? new Date(alert.createdAt).toLocaleString()
                : "Just now"}
            </span>
          </div>

          <p className="mt-1 text-sm text-slate-600">
            Source: {alert.source} | Severity: {alert.severity} | Status: {alert.status}
          </p>

          {alert.message && (
            <p className="mt-2 text-sm text-slate-700">
              {alert.message}
            </p>
          )}
        </div>
      ))
    )}
  </div>
</div>

{/* Attack Lab submits sample text for classification and displays the latest result. */}
<div className="mt-8 rounded-lg bg-white p-6 shadow">
  <h2 className="text-xl font-bold text-slate-900">
    Attack Lab
  </h2>

  <p className="mt-2 text-sm text-slate-600">
    Test suspicious input and see how SecureOps 360 classifies it.
  </p>

  <textarea
    value={input}
    onChange={(e) => handleInputChange(e.target.value)}
    placeholder="Try: admin' OR '1'='1"
    className="mt-4 h-28 w-full rounded-lg border border-slate-300 p-4 text-slate-900 outline-none focus:border-blue-500"
  />
   <div className="mt-4 rounded-lg bg-slate-100 p-4">
    <p className="text-sm text-slate-500">Detection Result</p>

    <h3 className="mt-1 text-lg font-bold text-slate-900">
      {result.type}
    </h3>

    <p className="mt-1 text-sm text-slate-700">
      Severity: {result.severity}
    </p>

    <p className="mt-1 text-sm text-slate-700">
      {result.message}
    </p>
  </div>
</div>

{/* Login Attack Simulator allows users to simulate failed login attempts and trigger brute force alerts after multiple failures from the same IP address. */}
<div className="mt-8 rounded-lg bg-white p-6 shadow">
  <h2 className="text-xl font-bold text-slate-900">
    Login Attack Simulator
  </h2>

  <p className="mt-2 text-sm text-slate-600">
    Simulate failed login attempts. After 5 failed attempts from the same IP,
    SecureOps 360 will create a brute force alert.
  </p>

  <div className="mt-4 grid gap-4 md:grid-cols-3">
    <input
      value={loginEmail}
      onChange={(e) => setLoginEmail(e.target.value)}
      placeholder="Email"
      className="rounded-lg border border-slate-300 p-3 text-slate-900 outline-none focus:border-blue-500"
    />

    <input
      value={loginPassword}
      onChange={(e) => setLoginPassword(e.target.value)}
      placeholder="Password"
      type="password"
      className="rounded-lg border border-slate-300 p-3 text-slate-900 outline-none focus:border-blue-500"
    />

    <input
      value={loginIp}
      onChange={(e) => setLoginIp(e.target.value)}
      placeholder="IP Address"
      className="rounded-lg border border-slate-300 p-3 text-slate-900 outline-none focus:border-blue-500"
    />
  </div>

  <button
    onClick={handleLoginSimulation}
    className="mt-4 rounded-lg bg-blue-600 px-5 py-2 font-semibold text-white hover:bg-blue-700"
  >
    Simulate Login
  </button>

  {loginMessage && (
    <p className="mt-4 rounded-lg bg-slate-100 p-3 text-sm text-slate-700">
      {loginMessage}
    </p>
  )}
</div>

{/* File Analyzer allows users to check for dangerous file extensions or double-extension tricks that may indicate malicious files. */}
<div className="mt-8 rounded-lg bg-white p-6 shadow">
  <h2 className="text-xl font-bold text-slate-900">
    File Analyzer
  </h2>

  <p className="mt-2 text-sm text-slate-600">
    Enter a file name to check for dangerous extensions or double-extension tricks.
  </p>

  <div className="mt-4 flex flex-col gap-3 md:flex-row">
    <input
      value={filename}
      onChange={(e) => setFilename(e.target.value)}
      placeholder="Example: invoice.pdf.exe"
      className="flex-1 rounded-lg border border-slate-300 p-3 text-slate-900 outline-none focus:border-blue-500"
    />

    <button
      onClick={handleFileAnalyze}
      className="rounded-lg bg-blue-600 px-5 py-2 font-semibold text-white hover:bg-blue-700"
    >
      Analyze File
    </button>
  </div>

  {fileMessage && (
    <p className="mt-4 rounded-lg bg-slate-100 p-3 text-sm text-slate-700">
      {fileMessage}
    </p>
  )}
</div>
{/* Email Phishing Analyzer submits message details and displays the risk assessment. */}
<div className="mt-8 rounded-lg bg-white p-6 shadow">
  <h2 className="text-xl font-bold text-slate-900">
    Email Phishing Analyzer
  </h2>

  <p className="mt-2 text-sm text-slate-600">
    Paste email details to detect phishing language, fake brands, and suspicious links.
  </p>

  <div className="mt-4 grid gap-3 md:grid-cols-2">
    <input
      value={emailSender}
      onChange={(e) => setEmailSender(e.target.value)}
      placeholder="Sender: support@paypa1-login.net"
      className="rounded-lg border border-slate-300 p-3 text-slate-900 outline-none focus:border-blue-500"
    />

    <input
      value={emailSubject}
      onChange={(e) => setEmailSubject(e.target.value)}
      placeholder="Subject: Urgent account suspended"
      className="rounded-lg border border-slate-300 p-3 text-slate-900 outline-none focus:border-blue-500"
    />
  </div>

  <textarea
    value={emailBody}
    onChange={(e) => setEmailBody(e.target.value)}
    placeholder="Body: Verify your account immediately at bit.ly/free-login"
    className="mt-3 h-28 w-full rounded-lg border border-slate-300 p-4 text-slate-900 outline-none focus:border-blue-500"
  />

  <button
    onClick={handleEmailAnalyze}
    className="mt-4 rounded-lg bg-blue-600 px-5 py-2 font-semibold text-white hover:bg-blue-700"
  >
    Analyze Email
  </button>

  {emailMessage && (
    <p className="mt-4 rounded-lg bg-slate-100 p-3 text-sm text-slate-700">
      {emailMessage}
    </p>
  )}
</div>
<div className="mt-8 rounded-lg bg-white p-6 shadow">
  <h2 className="text-xl font-bold text-slate-900">
    Packet Analyzer
  </h2>

  <p className="mt-2 text-sm text-slate-600">
    Upload a .pcap file to detect suspicious network behavior like possible port scans.
  </p>

  <div className="mt-4 flex flex-col gap-3 md:flex-row">
    <input
      type="file"
      accept=".pcap,.pcapng"
      onChange={(e) => setPacketFile(e.target.files?.[0] || null)}
      className="flex-1 rounded-lg border border-slate-300 p-3 text-slate-900"
    />

    <button
      onClick={handlePacketAnalyze}
      className="rounded-lg bg-blue-600 px-5 py-2 font-semibold text-white hover:bg-blue-700"
    >
      Analyze Packet File
    </button>
  </div>

  {packetMessage && (
    <p className="mt-4 rounded-lg bg-slate-100 p-3 text-sm text-slate-700">
      {packetMessage}
    </p>
  )}
</div>
<div className="mt-6 grid gap-6 md:grid-cols-3">
  <div className="rounded-lg bg-white p-6 shadow">
    <p className="text-sm text-slate-500">Packet Scans</p>
    <h2 className="mt-2 text-3xl font-bold text-blue-600">
      {packetStats.totalPacketScans}
    </h2>
  </div>

  <div className="rounded-lg bg-white p-6 shadow">
    <p className="text-sm text-slate-500">Suspicious Packet Scans</p>
    <h2 className="mt-2 text-3xl font-bold text-red-600">
      {packetStats.suspiciousPacketScans}
    </h2>
  </div>

  <div className="rounded-lg bg-white p-6 shadow">
    <p className="text-sm text-slate-500">Safe Packet Scans</p>
    <h2 className="mt-2 text-3xl font-bold text-green-600">
      {packetStats.safePacketScans}
    </h2>
  </div>
</div>
<div className="mt-8 rounded-lg bg-white p-6 shadow">
  <div className="flex items-center justify-between">
    <div>
      <p className="text-sm text-slate-500">Overall Risk Score</p>
      <h2 className="mt-2 text-3xl font-bold text-slate-900">
        {riskScore}/100
      </h2>
    </div>

    <span
      className={`rounded-full px-4 py-2 text-sm font-bold ${
        riskLevel === "Critical"
          ? "bg-red-100 text-red-700"
          : riskLevel === "High"
          ? "bg-orange-100 text-orange-700"
          : riskLevel === "Medium"
          ? "bg-yellow-100 text-yellow-700"
          : "bg-green-100 text-green-700"
      }`}
    >
      {riskLevel}
    </span>
  </div>

  <div className="mt-4 h-3 rounded-full bg-slate-200">
    <div
      className={`h-3 rounded-full ${
        riskLevel === "Critical"
          ? "bg-red-600"
          : riskLevel === "High"
          ? "bg-orange-500"
          : riskLevel === "Medium"
          ? "bg-yellow-500"
          : "bg-green-500"
      }`}
      style={{ width: `${riskScore}%` }}
    />
  </div>
</div>
<div className="mt-8 rounded-lg bg-white p-6 shadow">
  <h2 className="text-xl font-bold text-slate-900">
    Database Query Monitor
  </h2>

  <p className="mt-2 text-sm text-slate-600">
    Enter SQL queries to detect risky database activity like DROP, DELETE without WHERE, or broad SELECT statements.
  </p>

  <textarea
    value={dbQuery}
    onChange={(e) => setDbQuery(e.target.value)}
    placeholder="Example: DROP TABLE users;"
    className="mt-4 h-28 w-full rounded-lg border border-slate-300 p-4 font-mono text-slate-900 outline-none focus:border-blue-500"
  />

  <button
    onClick={handleDbQueryAnalyze}
    className="mt-4 rounded-lg bg-blue-600 px-5 py-2 font-semibold text-white hover:bg-blue-700"
  >
    Analyze Query
  </button>

  {dbQueryMessage && (
    <p className="mt-4 rounded-lg bg-slate-100 p-3 text-sm text-slate-700">
      {dbQueryMessage}
    </p>
  )}
</div>
      </section>
    </main>
  );
}
