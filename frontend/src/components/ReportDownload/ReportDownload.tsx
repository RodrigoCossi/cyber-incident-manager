// TODO: S3-C3 - Add PDF report download button, full end-to-end integration
import { useEffect, useState } from "react";
import { getNarrative, getReportUrl, NarrativeResponse } from "../../api/client";

interface Props {
  incidentId: string;
}

export default function ReportDownload({ incidentId }: Props) {
  const [narrative, setNarrative] = useState<NarrativeResponse | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getNarrative(incidentId)
      .then(setNarrative)
      .finally(() => setLoading(false));
  }, [incidentId]);

  const reportUrl = getReportUrl(incidentId);

  if (loading) return <p className="text-gray-500 text-sm">Loading report preview…</p>;

  return (
    <div className="space-y-4 max-w-2xl">
      <h1 className="text-2xl font-bold text-blue-400">Incident Report</h1>
      <p className="text-xs text-gray-500">Incident: {incidentId}</p>

      {narrative && (
        <div className="space-y-4">
          <div className="border border-gray-700 rounded p-4 space-y-2">
            <h2 className="font-semibold text-gray-300">Executive Summary</h2>
            <p className="text-sm text-gray-400 whitespace-pre-wrap">
              {narrative.executive_summary}
            </p>
          </div>

          <div className="border border-gray-700 rounded p-4 space-y-2">
            <h2 className="font-semibold text-gray-300">MITRE Timeline</h2>
            {narrative.mitre_timeline.length === 0 ? (
              <p className="text-sm text-gray-600">No timeline data.</p>
            ) : (
              <table className="w-full text-xs text-gray-400">
                <thead>
                  <tr className="text-gray-500 border-b border-gray-700">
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

          <div className="border border-gray-700 rounded p-4 space-y-2">
            <h2 className="font-semibold text-gray-300">Recommendations</h2>
            <ul className="list-disc list-inside text-sm text-gray-400 space-y-1">
              {narrative.recommendations.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      <a
        href={reportUrl}
        download={`IR-Report-${incidentId}.pdf`}
        className="inline-block px-5 py-2 bg-blue-700 rounded text-sm hover:bg-blue-600"
      >
        Download PDF Report
      </a>
      <p className="text-xs text-gray-600">
        TODO: S3-B3 — PDF generation requires the report Azure Function to be deployed.
      </p>
    </div>
  );
}
