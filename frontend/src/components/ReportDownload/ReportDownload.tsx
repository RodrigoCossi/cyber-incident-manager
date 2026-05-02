import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { getNarrative, downloadReportBlob, peekCache, cacheKeys, NarrativeResponse } from "../../api/client";

interface Props {
  incidentId: string;
}

export default function ReportDownload({ incidentId: propId }: Props) {
  const { id: urlId } = useParams<{ id: string }>();
  // Prefer the URL param so direct navigation and TC-03 work correctly
  const incidentId = urlId ?? propId;
  // Hydrate from cache to avoid the loading flash on tab re-entry.
  const cachedNarrative = peekCache<NarrativeResponse>(cacheKeys.narrative(incidentId)) ?? null;
  const [narrative, setNarrative] = useState<NarrativeResponse | null>(cachedNarrative);
  const [loading, setLoading] = useState(!cachedNarrative);
  const [narrativeError, setNarrativeError] = useState<string | null>(null);

  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  useEffect(() => {
    const cached = peekCache<NarrativeResponse>(cacheKeys.narrative(incidentId));
    if (!cached) {
      setNarrative(null);
      setLoading(true);
    } else {
      setNarrative(cached);
      setLoading(false);
    }
    setNarrativeError(null);
    getNarrative(incidentId)
      .then(setNarrative)
      .catch((err) => {
        // Don't blank the cached preview on a transient error.
        if (!cached) setNarrativeError(String(err));
      })
      .finally(() => setLoading(false));
  }, [incidentId]);

  async function handleDownload() {
    setDownloading(true);
    setDownloadError(null);
    try {
      const blob = await downloadReportBlob(incidentId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `IR-Report-${incidentId}.pdf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 100);
    } catch (err) {
      setDownloadError(String(err));
    } finally {
      setDownloading(false);
    }
  }

  if (loading) {
    return (
      <div className="space-y-4 max-w-2xl animate-pulse">
        <div className="h-8 w-48 bg-htb-surface-2 rounded" />
        <div className="h-3 w-32 bg-htb-surface-2 rounded" />
        <div className="border border-htb-border rounded p-4 bg-black space-y-2">
          <div className="h-4 w-40 bg-htb-border rounded" />
          <div className="h-3 w-full bg-htb-surface-2 rounded" />
          <div className="h-3 w-5/6 bg-htb-surface-2 rounded" />
          <div className="h-3 w-4/6 bg-htb-surface-2 rounded" />
          <div className="h-3 w-3/6 bg-htb-surface-2 rounded" />
        </div>
        <div className="border border-htb-border rounded p-4 bg-black space-y-2">
          <div className="h-4 w-32 bg-htb-border rounded" />
          {[1, 2, 3].map((i) => (
            <div key={i} className="h-3 w-full bg-htb-surface-2 rounded" />
          ))}
        </div>
        <div className="border border-htb-border rounded p-4 bg-black space-y-2">
          <div className="h-4 w-36 bg-htb-border rounded" />
          <div className="h-3 w-11/12 bg-htb-surface-2 rounded" />
          <div className="h-3 w-4/5 bg-htb-surface-2 rounded" />
          <div className="h-3 w-3/4 bg-htb-surface-2 rounded" />
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <h1 className="text-2xl font-bold htb-accent uppercase tracking-wider">Incident Report</h1>
      <p className="text-xs text-htb-muted">Incident: <span className="text-htb-green">{incidentId}</span></p>

      {narrativeError ? (
        <div className="border border-yellow-700 rounded p-4 text-yellow-400 text-sm">
          <p className="font-semibold mb-1">Narrative preview unavailable</p>
          <p className="text-xs text-yellow-600">{narrativeError}</p>
          <p className="text-xs text-gray-100 mt-2">
            Run the full pipeline first, then return to this tab.
          </p>
        </div>
      ) : narrative ? (
        <div className="space-y-5">
          <section className="border border-htb-border rounded-md p-5 space-y-3 bg-black">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-htb-green">Executive Summary</h2>
            <p className="text-[15px] leading-relaxed text-gray-100 whitespace-pre-wrap">
              {narrative.executive_summary}
            </p>
          </section>

          <section className="border border-htb-border rounded-md p-5 space-y-3 bg-black">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-htb-green">MITRE Timeline</h2>
            {narrative.mitre_timeline.length === 0 ? (
              <p className="text-sm text-htb-muted">No timeline data.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-[11px] uppercase tracking-wider text-htb-muted border-b border-htb-border">
                      <th className="text-left py-2 pr-4 font-medium">Timestamp</th>
                      <th className="text-left py-2 pr-4 font-medium">Technique</th>
                      <th className="text-left py-2 pr-4 font-medium">Tactic</th>
                      <th className="text-right py-2 font-medium">Confidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {narrative.mitre_timeline.map((e, i) => {
                      const pct = Math.round(e.confidence * 100);
                      const conf =
                        pct >= 90 ? "text-htb-green" : pct >= 70 ? "text-htb-warn" : "text-htb-muted";
                      return (
                        <tr key={i} className="border-b border-htb-border/60 hover:bg-htb-surface/40">
                          <td className="py-2.5 pr-4 text-xs text-htb-muted whitespace-nowrap font-mono">
                            {e.timestamp.replace("T", " ").replace("Z", "")}
                          </td>
                          <td className="py-2.5 pr-4 text-gray-100">
                            <span className="text-htb-green font-mono mr-2">{e.technique_id}</span>
                            {e.technique_name}
                          </td>
                          <td className="py-2.5 pr-4 text-htb-muted whitespace-nowrap">{e.tactic}</td>
                          <td className={`py-2.5 text-right font-semibold tabular-nums ${conf}`}>{pct}%</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="border border-htb-border rounded-md p-5 space-y-3 bg-black">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-htb-green">Recommendations</h2>
            <ul className="space-y-2 text-[15px] leading-relaxed">
              {narrative.recommendations.map((r, i) => {
                const m = r.match(/^(CRITICAL|HIGH|MEDIUM|LOW):\s*(.*)$/i);
                const sev = m?.[1]?.toUpperCase();
                const body = m ? m[2] : r;
                const sevClass =
                  sev === "CRITICAL" ? "bg-htb-danger/15 text-htb-danger border-htb-danger/40" :
                  sev === "HIGH"     ? "bg-htb-warn/15 text-htb-warn border-htb-warn/40" :
                  sev === "MEDIUM"   ? "bg-htb-green/10 text-htb-green border-htb-green/30" :
                  sev === "LOW"      ? "bg-htb-border/40 text-htb-muted border-htb-border" :
                                       "";
                return (
                  <li key={i} className="flex gap-3 items-start">
                    <span className="mt-1.5 w-1.5 h-1.5 rounded-full bg-htb-green flex-shrink-0" />
                    <span className="text-gray-100 flex-1">
                      {sev && (
                        <span className={`inline-block mr-2 px-1.5 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider border align-middle ${sevClass}`}>
                          {sev}
                        </span>
                      )}
                      {body}
                    </span>
                  </li>
                );
              })}
            </ul>
          </section>
        </div>
      ) : null}

      <div className="space-y-2">
        <button
          onClick={handleDownload}
          disabled={downloading}
          className="htb-btn-primary focus:outline-none focus:ring-2 focus:ring-htb-green focus:ring-offset-1 focus:ring-offset-htb-bg"
        >
          {downloading ? (
            <>
              <span className="animate-spin inline-block w-3 h-3 border border-white border-t-transparent rounded-full" />
              Generating PDF…
            </>
          ) : (
            "Download PDF Report"
          )}
        </button>

        {downloadError && (
          <div className="border border-red-700 rounded p-3 text-sm space-y-1">
            <p className="text-red-400 font-semibold">Download failed</p>
            <p className="text-red-500 text-xs">{downloadError}</p>
            <p className="text-gray-100 text-xs">
              Ensure the pipeline has completed (narrate stage must be done) and the
              Azure Functions host is running.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
