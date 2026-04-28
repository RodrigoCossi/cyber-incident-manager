import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { getNarrative, getReportUrl, NarrativeResponse } from "../../api/client";

interface Props {
  incidentId: string;
}

export default function ReportDownload({ incidentId: propId }: Props) {
  const { id: urlId } = useParams<{ id: string }>();
  // Prefer the URL param so direct navigation and TC-03 work correctly
  const incidentId = urlId ?? propId;
  const [narrative, setNarrative] = useState<NarrativeResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [narrativeError, setNarrativeError] = useState<string | null>(null);

  const [downloading, setDownloading] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  useEffect(() => {
    setNarrative(null);
    setNarrativeError(null);
    setLoading(true);
    getNarrative(incidentId)
      .then(setNarrative)
      .catch((err) => setNarrativeError(String(err)))
      .finally(() => setLoading(false));
  }, [incidentId]);

  async function handleDownload() {
    setDownloading(true);
    setDownloadError(null);
    try {
      const resp = await fetch(getReportUrl(incidentId));
      if (!resp.ok) {
        const text = await resp.text();
        let detail = text;
        try {
          detail = JSON.parse(text).error ?? text;
        } catch {
          // not JSON — use raw text
        }
        throw new Error(`${resp.status}: ${detail}`);
      }
      const blob = await resp.blob();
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
        <div className="h-8 w-48 bg-zinc-800 rounded" />
        <div className="h-3 w-32 bg-zinc-800 rounded" />
        <div className="border border-zinc-700 rounded p-4 space-y-2">
          <div className="h-4 w-40 bg-zinc-700 rounded" />
          <div className="h-3 w-full bg-zinc-800 rounded" />
          <div className="h-3 w-5/6 bg-zinc-800 rounded" />
          <div className="h-3 w-4/6 bg-zinc-800 rounded" />
          <div className="h-3 w-3/6 bg-zinc-800 rounded" />
        </div>
        <div className="border border-zinc-700 rounded p-4 space-y-2">
          <div className="h-4 w-32 bg-zinc-700 rounded" />
          {[1, 2, 3].map((i) => (
            <div key={i} className="h-3 w-full bg-zinc-800 rounded" />
          ))}
        </div>
        <div className="border border-zinc-700 rounded p-4 space-y-2">
          <div className="h-4 w-36 bg-zinc-700 rounded" />
          <div className="h-3 w-11/12 bg-zinc-800 rounded" />
          <div className="h-3 w-4/5 bg-zinc-800 rounded" />
          <div className="h-3 w-3/4 bg-zinc-800 rounded" />
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4 max-w-2xl">
      <h1 className="text-2xl font-bold text-blue-400">Incident Report</h1>
      <p className="text-xs text-gray-500">Incident: {incidentId}</p>

      {narrativeError ? (
        <div className="border border-yellow-700 rounded p-4 text-yellow-400 text-sm">
          <p className="font-semibold mb-1">Narrative preview unavailable</p>
          <p className="text-xs text-yellow-600">{narrativeError}</p>
          <p className="text-xs text-gray-500 mt-2">
            Run the full pipeline first, then return to this tab.
          </p>
        </div>
      ) : narrative ? (
        <div className="space-y-4">
          <div className="border border-zinc-700 rounded p-4 space-y-2">
            <h2 className="font-semibold text-gray-300">Executive Summary</h2>
            <p className="text-sm text-gray-400 whitespace-pre-wrap">
              {narrative.executive_summary}
            </p>
          </div>

          <div className="border border-zinc-700 rounded p-4 space-y-2">
            <h2 className="font-semibold text-gray-300">MITRE Timeline</h2>
            {narrative.mitre_timeline.length === 0 ? (
              <p className="text-sm text-gray-600">No timeline data.</p>
            ) : (
              <table className="w-full text-xs text-gray-400">
                <thead>
                  <tr className="text-gray-500 border-b border-zinc-700">
                    <th className="text-left py-1">Timestamp</th>
                    <th className="text-left py-1">Technique</th>
                    <th className="text-left py-1">Tactic</th>
                    <th className="text-right py-1">Confidence</th>
                  </tr>
                </thead>
                <tbody>
                  {narrative.mitre_timeline.map((e, i) => (
                    <tr key={i} className="border-b border-gray-800">
                      <td className="py-1">{e.timestamp}</td>
                      <td className="py-1">{e.technique_id} {e.technique_name}</td>
                      <td className="py-1">{e.tactic}</td>
                      <td className="py-1 text-right">{Math.round(e.confidence * 100)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div className="border border-zinc-700 rounded p-4 space-y-2">
            <h2 className="font-semibold text-gray-300">Recommendations</h2>
            <ul className="list-disc list-inside text-sm text-gray-400 space-y-1">
              {narrative.recommendations.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          </div>
        </div>
      ) : null}

      <div className="space-y-2">
        <button
          onClick={handleDownload}
          disabled={downloading}
          className="inline-flex items-center gap-2 px-5 py-2 bg-blue-700 rounded text-sm hover:bg-blue-600 disabled:opacity-50 disabled:cursor-not-allowed transition-colors focus:outline-none focus:ring-2 focus:ring-blue-500 focus:ring-offset-1 focus:ring-offset-gray-950"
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
            <p className="text-gray-500 text-xs">
              Ensure the pipeline has completed (narrate stage must be done) and the
              Azure Functions host is running.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
