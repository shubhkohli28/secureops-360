"use client";

import { useState, type FormEvent } from "react";

type CaptureResult = {
  id: number;
  packetCount: number;
  alerts: { id: number }[];
};

type Props = {
  onCapture: (result: CaptureResult) => void;
};

export function NetworkCapturePanel({ onCapture }: Props) {
  const [interfaces, setInterfaces] = useState<string[]>([]);
  const [selected, setSelected] = useState("");
  const [duration, setDuration] = useState(10);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  async function loadInterfaces() {
    setBusy(true);
    setMessage("");
    try {
      const response = await fetch("/api/network/captures");
      const result = await response.json();
      if (!response.ok) throw new Error(result.error);
      setInterfaces(result.interfaces);
      setSelected((current) => result.interfaces.includes(current) ? current : (result.interfaces[0] ?? ""));
      if (!result.interfaces.length) setMessage("The sensor has no enabled capture interfaces.");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Unable to reach the sensor.");
    } finally {
      setBusy(false);
    }
  }

  async function capture(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected || busy) return;
    setBusy(true);
    setMessage("Capturing traffic…");
    try {
      const response = await fetch("/api/network/captures", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ interface: selected, duration }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error);
      const result: CaptureResult = data.capture;
      setMessage(`Capture #${result.id} saved · ${result.packetCount} packets · ${result.alerts.length} alerts`);
      onCapture(result);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Capture failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="mt-8 rounded-lg bg-white p-6 shadow">
      <h2 className="text-xl font-bold text-slate-900">Live network capture</h2>
      <p className="mt-1 text-sm text-slate-600">Capture packet metadata on an authorized sensor interface.</p>
      <form onSubmit={capture} className="mt-4 flex flex-wrap items-end gap-3 text-sm text-slate-900">
        <button type="button" disabled={busy} onClick={loadInterfaces} className="rounded-lg border px-3 py-2 disabled:opacity-50">
          Load interfaces
        </button>
        <label className="grid gap-1">
          Interface
          <select value={selected} onChange={(event) => setSelected(event.target.value)} disabled={busy || !interfaces.length}
            className="rounded-lg border border-slate-300 px-3 py-2">
            <option value="">Select an interface</option>
            {interfaces.map((name) => <option key={name}>{name}</option>)}
          </select>
        </label>
        <label className="grid gap-1">
          Duration (seconds)
          <input type="number" min={1} max={30} required value={duration}
            onChange={(event) => setDuration(event.target.valueAsNumber || 1)}
            className="w-36 rounded-lg border border-slate-300 px-3 py-2" />
        </label>
        <button disabled={busy || !selected} className="rounded-lg bg-slate-900 px-4 py-2 font-medium text-white disabled:opacity-50">
          Start capture
        </button>
      </form>
      {message && <p role="status" className="mt-4 text-sm text-slate-700">{message}</p>}
    </section>
  );
}
