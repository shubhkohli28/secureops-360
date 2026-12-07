"use client";

import { useEffect, useState, type FormEvent } from "react";
import type { Investigation } from "@/types/network";
import type { Alert } from "@/types/security";

type Props = {
  alertId: number;
  onClose: () => void;
  onSave: (alert: Alert) => void;
};

export function AlertInvestigation({ alertId, onClose, onSave }: Props) {
  const [detail, setDetail] = useState<Investigation | null>(null);
  const [status, setStatus] = useState("Investigating");
  const [verdict, setVerdict] = useState("");
  const [notes, setNotes] = useState("");
  const [message, setMessage] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await fetch(`/api/alerts/${alertId}`, { signal: controller.signal });
        if (!response.ok) throw new Error("Unable to load alert evidence.");
        const alert: Investigation = await response.json();
        setDetail(alert);
        setStatus(alert.status);
        setVerdict(alert.verdict ?? "");
        setNotes(alert.notes ?? "");
      } catch (error) {
        if (!controller.signal.aborted) setMessage(error instanceof Error ? error.message : "Unable to load alert.");
      }
    }
    void load();
    return () => controller.abort();
  }, [alertId]);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    try {
      const response = await fetch(`/api/alerts/${alertId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status, verdict: verdict || null, notes }),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error);
      setMessage("Investigation saved.");
      onSave(result);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Unable to save investigation.");
    } finally {
      setSaving(false);
    }
  }

  const capture = detail?.capture;
  const relatedPackets = capture?.packets
    .filter((packet) => packet.source_ip === detail?.ip || packet.destination_ip === detail?.ip)
    .sort((left, right) => Date.parse(left.timestamp) - Date.parse(right.timestamp)) ?? [];

  return (
    <section id="investigation" aria-labelledby="investigation-title" className="mt-8 rounded-lg border border-blue-200 bg-white p-6 shadow">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 id="investigation-title" className="text-xl font-bold text-slate-900">Alert #{alertId}{detail && ` · ${detail.type}`}</h2>
          {detail && <p className="mt-1 text-sm text-slate-700">{detail.ip} · {detail.severity}</p>}
        </div>
        <button onClick={onClose} className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm text-slate-700">Close investigation</button>
      </div>
      {!detail && !message && <p className="mt-3 text-sm text-slate-600">Loading evidence…</p>}
      {detail && (
        <>
          {detail.message && <p className="mt-4 text-slate-700">{detail.message}</p>}
          {detail.evidence && (
            <dl className="mt-3 rounded-lg bg-slate-50 p-3 text-sm text-slate-700">
              {Object.entries(detail.evidence).map(([key, value]) => (
                <div key={key} className="flex flex-wrap gap-x-3 py-1">
                  <dt className="font-medium">{key.replaceAll("_", " ")}</dt>
                  <dd className="break-all">{value}</dd>
                </div>
              ))}
            </dl>
          )}
          {capture ? (
            <div className="mt-5">
              <h3 className="font-semibold text-slate-900">Host packet timeline</h3>
              <p className="text-sm text-slate-600">{capture.kind === "live" ? "Interface" : "File"}: {capture.label} · {relatedPackets.length} related packet records · {capture.packetCount} packets in capture</p>
              <div className="mt-3 max-h-72 overflow-auto rounded-lg border border-slate-200">
                <table className="w-full whitespace-nowrap text-left text-xs text-slate-700">
                  <thead className="sticky top-0 bg-slate-100">
                    <tr>{["Time (UTC)", "Source", "Destination", "Protocol", "Flags", "Bytes"].map((label) => <th key={label} className="px-3 py-2">{label}</th>)}</tr>
                  </thead>
                  <tbody>
                    {relatedPackets.map((packet, index) => (
                      <tr key={index} className="border-t border-slate-100 font-mono">
                        <td className="px-3 py-1.5">{packet.timestamp}</td>
                        <td className="px-3 py-1.5">{packet.source_ip}{packet.source_port !== null && ` · ${packet.source_port}`}</td>
                        <td className="px-3 py-1.5">{packet.destination_ip}{packet.destination_port !== null && ` · ${packet.destination_port}`}</td>
                        <td className="px-3 py-1.5">{packet.protocol}</td>
                        <td className="px-3 py-1.5">{packet.tcp_flags ?? "—"}</td>
                        <td className="px-3 py-1.5">{packet.packet_length}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : <p className="mt-3 text-sm text-slate-600">This alert has no linked network capture.</p>}
          <form onSubmit={save} className="mt-5 grid gap-3 text-sm text-slate-900">
            <div className="flex flex-wrap gap-3">
              <label className="grid gap-1">Status
                <select value={status} onChange={(event) => setStatus(event.target.value)} className="rounded-lg border border-slate-300 px-3 py-2">
                  {["Open", "Investigating", "Resolved"].map((value) => <option key={value}>{value}</option>)}
                </select>
              </label>
              <label className="grid gap-1">Verdict
                <select value={verdict} onChange={(event) => setVerdict(event.target.value)} className="rounded-lg border border-slate-300 px-3 py-2">
                  <option value="">Pending</option>
                  {["True positive", "False positive", "Inconclusive"].map((value) => <option key={value}>{value}</option>)}
                </select>
              </label>
            </div>
            <label className="grid gap-1">Investigation notes
              <textarea rows={3} maxLength={2000} value={notes} onChange={(event) => setNotes(event.target.value)}
                className="rounded-lg border border-slate-300 px-3 py-2" />
            </label>
            <button disabled={saving} className="w-fit rounded-lg bg-slate-900 px-4 py-2 font-medium text-white disabled:opacity-50">
              {saving ? "Saving…" : "Save investigation"}
            </button>
          </form>
        </>
      )}
      {message && <p role="status" className="mt-3 text-sm text-slate-700">{message}</p>}
    </section>
  );
}
