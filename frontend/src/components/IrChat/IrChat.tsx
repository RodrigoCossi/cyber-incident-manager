// TODO: S2-C2 / S3-C2 - Build IR Assistant Chat UI
import { useState, useRef, useEffect } from "react";
import { sendChatMessage, ChatResponse } from "../../api/client";

interface Message {
  role: "user" | "assistant";
  text: string;
  citations?: ChatResponse["citations"];
  confidence?: number;
}

interface Props {
  incidentId: string;
}

const SAMPLE_QUESTIONS = [
  "What accounts were compromised?",
  "Show the attack path from initial access to exfiltration",
  "Why was event X classified as T1059.001?",
  "What evidence is missing for the exfiltration step?",
];

export default function IrChat({ incidentId }: Props) {
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  async function send(text: string) {
    if (!text.trim() || loading) return;
    setInput("");
    setMessages((m) => [...m, { role: "user", text }]);
    setLoading(true);
    try {
      const res = await sendChatMessage(incidentId, text);
      setMessages((m) => [
        ...m,
        {
          role: "assistant",
          text: res.answer,
          citations: res.citations,
          confidence: res.confidence,
        },
      ]);
    } catch {
      setMessages((m) => [
        ...m,
        { role: "assistant", text: "Error: could not reach IR Assistant." },
      ]);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex flex-col h-[70vh] max-w-2xl space-y-3">
      <h1 className="text-2xl font-bold text-blue-400">IR Assistant</h1>

      {/* Sample questions */}
      <div className="flex flex-wrap gap-2">
        {SAMPLE_QUESTIONS.map((q) => (
          <button
            key={q}
            onClick={() => send(q)}
            className="text-xs px-2 py-1 bg-gray-800 border border-gray-700 rounded hover:border-blue-500 text-gray-400"
          >
            {q}
          </button>
        ))}
      </div>

      {/* Message history */}
      <div className="flex-1 overflow-y-auto border border-gray-700 rounded p-3 space-y-3 text-sm">
        {messages.length === 0 && (
          <p className="text-gray-600 text-center mt-8">
            Ask a question about the incident above.
          </p>
        )}
        {messages.map((m, i) => (
          <div
            key={i}
            className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}
          >
            <div
              className={`max-w-[80%] rounded p-2 whitespace-pre-wrap ${
                m.role === "user"
                  ? "bg-blue-800 text-white"
                  : "bg-gray-800 text-gray-200"
              }`}
            >
              {m.text}
              {m.citations && m.citations.length > 0 && (
                <div className="mt-1 text-xs text-gray-400 border-t border-gray-700 pt-1 space-y-0.5">
                  {m.citations.map((c) => (
                    <p key={c.event_id}>
                      <span className="text-blue-400">[{c.event_id}]</span> {c.description}
                    </p>
                  ))}
                </div>
              )}
              {m.confidence !== undefined && (
                <p className="text-xs text-gray-500 mt-1">
                  Confidence: {Math.round(m.confidence * 100)}%
                </p>
              )}
            </div>
          </div>
        ))}
        {loading && (
          <div className="flex justify-start">
            <div className="bg-gray-800 rounded p-2 text-gray-400 text-sm animate-pulse">
              Thinking…
            </div>
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {/* Input */}
      <form
        onSubmit={(e) => { e.preventDefault(); send(input); }}
        className="flex gap-2"
      >
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask about the incident…"
          className="flex-1 bg-gray-900 border border-gray-700 rounded px-3 py-2 text-sm text-gray-200 focus:border-blue-500 outline-none"
        />
        <button
          type="submit"
          disabled={loading}
          className="px-4 py-2 bg-blue-700 rounded text-sm hover:bg-blue-600 disabled:opacity-50"
        >
          Send
        </button>
      </form>
    </div>
  );
}
