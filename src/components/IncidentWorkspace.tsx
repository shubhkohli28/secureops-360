"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import type { Incident, Observation } from "@/lib/incidents";
import styles from "./IncidentWorkspace.module.css";

function verdict(item: Incident) {
  return item.reviews[0]?.verdict ?? "New";
}

function reviewed(item: Incident) {
  return ["False positive", "True positive", "Inconclusive"].includes(verdict(item));
}

function download(item: Incident, demo: boolean) {
  const blob = new Blob([JSON.stringify({ synthetic: demo, ...item }, null, 2)], {
    type: "application/json",
  });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `secureops-${demo ? "demo-" : ""}${item.id.slice(0, 12)}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

async function api(path: string, init?: RequestInit) {
  const response = await fetch("/api/incidents" + path, { cache: "no-store", ...init });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Request unsuccessful.");
  return data;
}

function Timeline({ events }: { events: Observation[] }) {
  const [filter, setFilter] = useState("All");
  const [limit, setLimit] = useState(20);
  const shown = events.filter((e) => filter === "All" || e.sensor === filter);
  const start = Date.parse(events[0].at);
  return (
    <>
      <div className={styles.row}>
        <h3>Evidence timeline</h3>
        <select
          aria-label="Filter sensor"
          value={filter}
          onChange={(e) => {
            setFilter(e.target.value);
            setLimit(20);
          }}
        >
          <option value="All">All sensors</option>
          <option>Zeek</option>
          <option>Suricata</option>
        </select>
      </div>
      <p className={styles.muted}>
        {events[0].at.slice(0, 10)} · UTC · {shown.length} observations
      </p>
      <ol className={styles.events}>
        {shown.slice(0, limit).map((event, i) => (
          <li key={i} data-kind={event.kind}>
            <div>
              <b>{event.at.slice(11, 19)}</b>
              <small>+{(Date.parse(event.at) - start) / 1000}s</small>
            </div>
            <div>
              <strong>
                {event.kind === "HTTP" ? "HTTP " : ""}
                {event.detail}
              </strong>
              <small>
                {event.sensor} · {event.protocol} {event.port}{" "}
                {event.reference && " · " + event.reference}
              </small>
            </div>
          </li>
        ))}
      </ol>
      {!shown.length && <p>No observations from this sensor.</p>}
      {shown.length > limit && <button onClick={() => setLimit(limit + 20)}>Show more evidence</button>}
    </>
  );
}

function CaseDetail({
  item,
  demo,
  saved,
}: {
  item: Incident;
  demo: boolean;
  saved: (item: Incident) => void;
}) {
  const { timeline, rules, techniques, guidance, title, priority } = item.evidence;
  const current = item.reviews[0];
  const [tab, setTab] = useState("Timeline");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const first = timeline[0];
  const duration = (Date.parse(timeline[timeline.length - 1].at) - Date.parse(first.at)) / 1000;
  return (
    <article className={styles.panel}>
      <div className={styles.row}>
        <div className={styles.meta}>
          <span data-risk={priority}>{priority}</span> CASE {item.id.slice(0, 7).toUpperCase()}
        </div>
        <button onClick={() => download(item, demo)}>Export JSON ↓</button>
      </div>
      <h2>{title}</h2>
      <p className={styles.path}>
        {first.source} → {first.destination} · {duration}s
      </p>
      <div className={styles.tags}>
        {rules.map((rule) => (
          <span key={rule}>{rule}</span>
        ))}
        {techniques.map((t) => (
          <a
            key={t}
            target="_blank"
            rel="noopener noreferrer"
            href={`https://attack.mitre.org/techniques/${t.replace(".", "/")}/`}
          >
            ATT&amp;CK hypothesis · {t} ↗
          </a>
        ))}
      </div>
      <div className={styles.note}>
        <b>{current ? verdict(item) + " · " + current.owner : "Suggested review"}</b>
        <p>{current?.notes ?? guidance}</p>
      </div>
      <div className={styles.tabs}>
        {["Timeline", "Review history", ...(demo ? [] : ["Update case"])].map((t) => (
          <button key={t} aria-pressed={tab === t} onClick={() => setTab(t)}>
            {t}
          </button>
        ))}
      </div>
      {tab === "Timeline" && <Timeline events={timeline} />}
      {tab === "Review history" && (
        <>
          <h3>Analyst reviews</h3>
          <p className={styles.muted}>{item.version} saved · latest 20 shown</p>
          {item.reviews.map((r, i) => (
            <div className={styles.note} key={i}>
              <b>
                {r.verdict} · {r.owner}
              </b>
              <p>{r.notes}</p>
              <small>
                Saved by {r.analyst} · {r.createdAt.replace("T", " ").slice(0, 19)} UTC
              </small>
            </div>
          ))}
          <p className={styles.muted}>{guidance}</p>
        </>
      )}
      {!demo && tab === "Update case" && (
        <form
          className={styles.form}
          onSubmit={async (event) => {
            event.preventDefault();
            const fields = Object.fromEntries(new FormData(event.currentTarget));
            setSaving(true);
            setError("");
            try {
              const result = await api("", {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ ...fields, id: item.id, version: item.version }),
              });
              saved(result);
              setTab("Review history");
            } catch (ex) {
              setError(ex instanceof Error ? ex.message : "Could not save.");
            } finally {
              setSaving(false);
            }
          }}
        >
          <label>
            Assigned analyst
            <input name="owner" required maxLength={64} defaultValue={current?.owner} />
          </label>
          <label>
            Decision
            <select name="verdict" defaultValue={current?.verdict ?? "Investigating"}>
              {["Investigating", "Escalated", "True positive", "False positive", "Inconclusive"].map(
                (v) => (
                  <option key={v}>{v}</option>
                ),
              )}
            </select>
          </label>
          <label>
            Investigation notes
            <textarea name="notes" required maxLength={2000} rows={4} />
          </label>
          {error && <p role="alert">{error}</p>}
          <button disabled={saving}>{saving ? "Saving…" : "Save review"}</button>
        </form>
      )}
    </article>
  );
}

function RuleHistory({ cases }: { cases: Incident[] }) {
  const rules = [...new Set(cases.flatMap((item) => item.evidence.rules))];
  return (
    <section className={styles.panel}>
      <h2>Detection history</h2>
      <p className={styles.muted}>
        Latest decision per loaded case. A case can contain multiple rules. These counts reflect analyst
        decisions. Detector accuracy requires independent labels.
      </p>
      {rules.map((rule) => {
        const group = cases.filter((item) => item.evidence.rules.includes(rule));
        return (
          <div className={styles.note} key={rule}>
            <b>{rule}</b>
            <p>
              {group.length} cases · {group.filter((i) => verdict(i) === "True positive").length} true
              positives · {group.filter((i) => verdict(i) === "False positive").length} false positives ·{" "}
              {group.filter((i) => verdict(i) === "Inconclusive").length} inconclusive ·{" "}
              {group.filter((i) => !reviewed(i)).length} open
            </p>
          </div>
        );
      })}
    </section>
  );
}

export default function Workspace({ sample }: { sample?: Incident[] }) {
  const demo = sample !== undefined;
  const [cases, setCases] = useState<Incident[]>(sample ?? []);
  const [next, setNext] = useState<string | null>(null);
  const [active, setActive] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(!demo);
  const [history, setHistory] = useState(false);
  const [search, setSearch] = useState("");
  useEffect(() => {
    if (demo) return;
    const controller = new AbortController();
    api("", { signal: controller.signal })
      .then((data) => {
        setCases(data.cases);
        setNext(data.next);
      })
      .catch(() => {
        if (!controller.signal.aborted)
          setMessage("Could not load investigations. Check your session and reload.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setBusy(false);
      });
    return () => controller.abort();
  }, [demo]);
  const visible = cases.filter((item) => {
    const first = item.evidence.timeline[0];
    return [
      item.evidence.title,
      first.source,
      first.destination,
      verdict(item),
      item.reviews[0]?.owner,
      ...item.evidence.rules,
      ...item.evidence.techniques,
    ]
      .join(" ")
      .toLowerCase()
      .includes(search.trim().toLowerCase());
  });
  const selected = visible.find((i) => i.id === active) ?? visible[0];

  return (
    <main className={styles.workspace}>
      <header>
        <div className={styles.row}>
          <strong>
            <i>⌁</i> SecureOps <em>360</em>
          </strong>
          {demo ? <span>Read-only demo</span> : <Link href="/">← Dashboard</Link>}
        </div>
      </header>
      <div className={styles.body}>
        <div className={styles.row}>
          <div>
            <div className={styles.meta}>NETWORK OPERATIONS</div>
            <h1>Incident desk</h1>
          </div>
          <button onClick={() => setHistory(!history)}>
            {history ? "← Incident desk" : "Detection history"}
          </button>
        </div>
        {demo ? (
          <p className={styles.muted}>
            Explore three synthetic investigations. The periodic HTTP example illustrates a NetSupport
            RAT training pattern. No live data is shown.
          </p>
        ) : (
          <label className={styles.upload}>
            Import Suricata EVE and Zeek JSON Lines together · up to 1 MB
            <input
              type="file"
              multiple
              disabled={busy}
              onChange={async (event) => {
                const files = Array.from(event.target.files ?? []);
                event.target.value = "";
                if (!files.length) return;
                if (files.reduce((sum, file) => sum + file.size, 0) + files.length - 1 > 1_000_000) {
                  setMessage("Import at most 1 MB at a time.");
                  return;
                }
                setBusy(true);
                setMessage("Processing logs…");
                try {
                  const body = new Blob(
                    files.flatMap((file, i) => (i ? ["\n", file] : [file])),
                    { type: "application/x-ndjson" },
                  );
                  const result = await api("", { method: "POST", body });
                  setMessage(
                    `${result.created} new cases · ${result.existing} existing · ${result.unique} observations · ${result.duplicates} duplicates · ${result.skipped} unsupported`,
                  );
                  const latest = await api("");
                  setCases(latest.cases);
                  setNext(latest.next);
                  setActive("");
                  setSearch("");
                  setHistory(false);
                } catch (ex) {
                  setMessage(ex instanceof Error ? ex.message : "Import failed.");
                } finally {
                  setBusy(false);
                }
              }}
            />
          </label>
        )}
        {message && (
          <p role="status" className={styles.notice}>
            {message}
          </p>
        )}
        <div className={styles.stats}>
          {[
            ["Cases loaded", cases.length],
            ["Open cases", cases.filter((c) => !reviewed(c)).length],
            ["High priority", cases.filter((c) => c.evidence.priority === "High").length],
            ["Observations", cases.reduce((n, c) => n + c.evidence.timeline.length, 0)],
          ].map(([name, value]) => (
            <div key={name}>
              <small>{name}</small>
              <strong>{value}</strong>
            </div>
          ))}
        </div>
        {history ? (
          <RuleHistory cases={cases} />
        ) : (
          <div className={styles.grid}>
            <aside className={styles.panel}>
              <div className={styles.row}>
                <h3>Case queue</h3>
                <small>{visible.length} results</small>
              </div>
              <input
                type="search"
                value={search}
                aria-label="Search cases"
                placeholder="Search IP, rule or analyst"
                onChange={(e) => setSearch(e.target.value)}
              />
              {visible.map((item) => (
                <button
                  key={item.id}
                  className={styles.case}
                  aria-pressed={selected?.id === item.id}
                  onClick={() => setActive(item.id)}
                >
                  <div className={styles.row}>
                    <span data-risk={item.evidence.priority}>{item.evidence.priority}</span>
                    <small>{item.evidence.timeline[0].at.slice(11, 16)} UTC</small>
                  </div>
                  <b>{item.evidence.title}</b>
                  <small>
                    {item.evidence.timeline[0].source} · {verdict(item)}
                  </small>
                </button>
              ))}
              {!visible.length && (
                <p>
                  {busy
                    ? "Loading…"
                    : cases.length
                      ? "No matching cases."
                      : "Import log files to begin."}
                </p>
              )}
              {next && (
                <button
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const data = await api("?before=" + next);
                      setCases((old) => [...old, ...data.cases]);
                      setNext(data.next);
                    } catch {
                      setMessage("Could not load older cases.");
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  Load older cases
                </button>
              )}
            </aside>
            {selected && (
              <CaseDetail
                key={selected.id}
                item={selected}
                demo={demo}
                saved={(updated) => {
                  setCases((old) => old.map((i) => (i.id === updated.id ? updated : i)));
                  setMessage("Review saved.");
                }}
              />
            )}
          </div>
        )}
      </div>
    </main>
  );
}
