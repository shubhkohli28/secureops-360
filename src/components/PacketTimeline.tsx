"use client";

import { useState } from "react";
import type { PacketMetadata } from "@/types/network";

export function PacketTimeline({ packets }: { packets: PacketMetadata[] }) {
  const pageSize = 100;
  const [page, setPage] = useState(0);
  const pages = Math.ceil(packets.length / pageSize);

  if (!packets.length) return <p className="mt-2 text-sm text-slate-600">No packet records in this view.</p>;

  return (
    <>
      <div tabIndex={0} role="region" aria-label="Packet records" className="mt-3 max-h-72 max-w-full overflow-auto rounded-lg border border-slate-200">
        <table className="w-full whitespace-nowrap text-left text-xs text-slate-700">
          <thead className="sticky top-0 bg-slate-100">
            <tr>{["Time (UTC)", "Source", "Destination", "Protocol", "Flags", "Bytes"].map((label) => <th key={label} scope="col" className="px-3 py-2">{label}</th>)}</tr>
          </thead>
          <tbody>
            {packets.slice(page * pageSize, (page + 1) * pageSize).map((packet, index) => (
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
      {pages > 1 && (
        <div className="mt-2 flex flex-wrap items-center gap-3 text-xs text-slate-700">
          <button disabled={page === 0} onClick={() => setPage(page - 1)} className="rounded border px-2 py-1 disabled:opacity-40">Previous packets</button>
          <span>Page {page + 1} of {pages}</span>
          <button disabled={page + 1 === pages} onClick={() => setPage(page + 1)} className="rounded border px-2 py-1 disabled:opacity-40">Next packets</button>
        </div>
      )}
    </>
  );
}
