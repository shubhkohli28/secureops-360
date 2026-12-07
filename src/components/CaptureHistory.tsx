"use client";

import { useEffect, useState } from "react";
import { PacketTimeline } from "@/components/PacketTimeline";
import type { CaptureDetail, CapturePage } from "@/types/network";

const historyUrl = "/api/network/captures?view=history";

async function readCaptureData<T>(url: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(url, { signal, cache: "no-store" });
  if (!response.ok) throw new Error("Could not load capture data.");
  return response.json();
}

export function CaptureHistory({ revision, onInvestigate }: {
  revision: number;
  onInvestigate: (id: number) => void;
}) {
  const [history, setHistory] = useState<CapturePage | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [reload, setReload] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    readCaptureData<CapturePage>(historyUrl, controller.signal)
      .then((page) => {
        setHistory(page);
        setMessage("");
      })
      .catch(() => {
        if (!controller.signal.aborted) setMessage("Could not load capture history.");
      });
    return () => controller.abort();
  }, [revision, reload]);

  async function more() {
    if (!history?.nextBefore) return;
    setBusy(true);
    setMessage("");
    try {
      const next = await readCaptureData<CapturePage>(`${historyUrl}&before=${history.nextBefore}`);
      setHistory((current) => {
        if (!current || current.nextBefore !== history.nextBefore) return current;
        return { captures: [...current.captures, ...next.captures], nextBefore: next.nextBefore };
      });
    } catch {
      setMessage("Could not load older captures.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="capture-history-title" className="mt-8 min-w-0 rounded-lg bg-white p-4 shadow sm:p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="capture-history-title" className="text-xl font-bold text-slate-900">Capture History</h2>
        <button onClick={() => setReload((n) => n + 1)} className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm text-slate-700">Refresh captures</button>
      </div>
      {message && <p role="alert" className="mt-3 text-sm text-red-700">{message}</p>}
      {!history && !message && <p className="mt-3 text-sm text-slate-600">Loading captures…</p>}
      {history?.captures.length === 0 && <p className="mt-3 text-sm text-slate-600">Uploaded files and live captures will appear here.</p>}
      {!!history?.captures.length && (
        <ul className="mt-4 grid gap-2">
          {history.captures.map((capture) => (
            <li key={capture.id} className="flex min-w-0 flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 px-3 py-2.5">
              <div className="min-w-0">
                <p className="break-words font-medium text-slate-900">{capture.label}</p>
                <p className="text-xs text-slate-600">
                  #{capture.id} · {capture.kind === "live" ? "Live" : "Upload"} · {new Date(capture.createdAt).toLocaleString()} · {capture.packetCount} packets · {capture.findingCount} findings
                </p>
              </div>
              <button aria-label={`Open capture #${capture.id}`} aria-expanded={selected === capture.id}
                onClick={() => setSelected(selected === capture.id ? null : capture.id)}
                className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm text-slate-700">
                {selected === capture.id ? "Close" : "Open"}
              </button>
            </li>
          ))}
        </ul>
      )}
      {!!history?.nextBefore && (
        <button disabled={busy} onClick={more} className="mt-3 rounded-lg border border-slate-300 px-3 py-1.5 text-sm text-slate-700 disabled:opacity-50">
          {busy ? "Loading…" : "Load older captures"}
        </button>
      )}
      {selected !== null && <CaptureEvidence key={selected} captureId={selected} onInvestigate={onInvestigate} />}
    </section>
  );
}

function CaptureEvidence({ captureId, onInvestigate }: { captureId: number; onInvestigate: (id: number) => void }) {
  const [capture, setCapture] = useState<CaptureDetail | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    readCaptureData<{ capture: CaptureDetail }>(`/api/network/captures/${captureId}`, controller.signal)
      .then(({ capture }) => {
        capture.packets.sort((left, right) => Date.parse(left.timestamp) - Date.parse(right.timestamp));
        setCapture(capture);
      })
      .catch(() => {
        if (!controller.signal.aborted) setError(true);
      });
    return () => controller.abort();
  }, [captureId]);

  return (
    <section aria-label={`Capture #${captureId} evidence`} className="mt-4 min-w-0 rounded-lg border border-blue-200 p-3 sm:p-4">
      <h3 className="break-words font-semibold text-slate-900">Capture #{captureId}{capture && ` · ${capture.label}`}</h3>
      {error && <p role="alert" className="mt-2 text-sm text-red-700">Could not load capture evidence. Close and reopen the capture to retry.</p>}
      {!capture && !error && <p className="mt-2 text-sm text-slate-600">Loading evidence…</p>}
      {capture && (
        <>
          {capture.alerts.length ? (
            <ul className="mt-3 flex flex-wrap gap-2">
              {capture.alerts.map((alert) => (
                <li key={alert.id}>
                  <button onClick={() => onInvestigate(alert.id)} className="rounded-lg bg-blue-50 px-3 py-1.5 text-left text-sm text-blue-900">
                    {alert.type} · {alert.severity} · {alert.ip}
                  </button>
                </li>
              ))}
            </ul>
          ) : <p className="mt-2 text-sm text-slate-600">No findings for this capture.</p>}
          <PacketTimeline packets={capture.packets} />
        </>
      )}
    </section>
  );
}
