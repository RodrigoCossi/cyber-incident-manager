import { useState, useRef, useEffect, KeyboardEvent } from "react";
import ReactMarkdown from "react-markdown";
import { sendChatMessage, ConversationTurn, ChatResponse } from "../../api/client";

interface Message {
  role: "user" | "assistant";
  text: string;
  citations?: ChatResponse["citations"];
  confidence?: number;
}

interface Props {
  incidentId: string;
}

const IS_LIVE = import.meta.env.VITE_USE_MOCK !== "true";

const SAMPLE_QUESTIONS = [
  "What accounts were compromised?",
  "Show the attack path from initial access to exfiltration",
  "Why was event X classified as T1059.001?",
  "What evidence is missing for the exfiltration step?",
  "Which hosts were involved in this incident?",
  "What was the attacker's initial point of entry?",
  "How long did the full attack chain take?",
  "What MITRE techniques were detected and with what confidence?",
  "What containment actions are recommended?",
  "Was any data exfiltrated from the network?",
  "What Sigma rules matched during this incident?",
  "What credentials were dumped and how were they used?",
];

const CONFIDENCE_LABEL: Record<string, { label: string; color: string }> = {
  high:   { label: "Confirmed",  color: "text-green-400" },
  medium: { label: "Likely",     color: "text-amber-400" },
  low:    { label: "Possible",   color: "text-red-400"   },
};

function confidenceTier(score: number) {
  if (score >= 0.8) return CONFIDENCE_LABEL.high;
  if (score >= 0.5) return CONFIDENCE_LABEL.medium;
  return CONFIDENCE_LABEL.low;
}

export default function IrChat({ incidentId }: Props) {
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, loading]);

  function buildHistory(): ConversationTurn[] {
    return messages.map((m) => ({ role: m.role, content: m.text }));
  }

  async function send(text: string) {
    const trimmed = text.trim();
    if (!trimmed || loading) return;
    setInput("");
    const history = buildHistory();
    setMessages((m) => [...m, { role: "user", text: trimmed }]);
    setLoading(true);
    try {
      const res = await sendChatMessage(incidentId, trimmed, history);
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
        {
          role: "assistant",
          text: "**Error:** Could not reach the IR Assistant. Ensure the backend is running on port 7071.",
        },
      ]);
    } finally {
      setLoading(false);
      setTimeout(() => textareaRef.current?.focus(), 0);
    }
  }

  function handleKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      send(input);
    }
  }

  return (
    <div className="flex flex-col h-[calc(100vh-8rem)] max-w-3xl mx-auto">

      {/* Header */}
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-3">
          <h1 className="text-2xl font-bold htb-accent uppercase tracking-wider">IR Assistant</h1>
          <span
            className={`text-xs px-2 py-0.5 rounded-full border font-mono ${
              IS_LIVE
                ? "border-green-600 text-green-400 bg-green-950"
                : "border-gray-600 text-gray-100 bg-htb-surface-2"
            }`}
          >
            {IS_LIVE ? "● Live" : "○ Demo"}
          </span>
        </div>
        <span className="text-xs text-htb-muted font-mono">
          {incidentId}
        </span>
      </div>

      {/* Sample question chips */}
      <div className="flex flex-wrap gap-1.5 mb-3 max-h-20 overflow-y-auto pr-1">
        {SAMPLE_QUESTIONS.map((q) => (
          <button
            key={q}
            onClick={() => send(q)}
            disabled={loading}
            className="text-xs px-2 py-1 bg-htb-surface-2 border border-htb-border rounded hover:border-htb-green hover:text-gray-200 text-gray-200 disabled:opacity-40 transition-colors focus:outline-none focus:ring-2 focus:ring-htb-green focus:ring-offset-1 focus:ring-offset-htb-bg"
          >
            {q}
          </button>
        ))}
      </div>

      {/* Message history */}
      <div className="flex-1 overflow-y-auto border border-htb-border rounded-lg p-4 space-y-4 text-sm bg-htb-surface">
        {messages.length === 0 && (
          <div className="flex flex-col items-center justify-center h-full text-htb-muted space-y-2">
            <svg className="w-10 h-10 opacity-30" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5}
                d="M8 10h.01M12 10h.01M16 10h.01M9 16H5a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v8a2 2 0 01-2 2h-5l-5 5v-5z" />
            </svg>
            <p className="text-sm">Ask a question about the incident above</p>
            <p className="text-xs">Shift+Enter for a new line · Enter to send</p>
          </div>
        )}

        {messages.map((m, i) => (
          <div
            key={i}
            className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}
          >
            {m.role === "assistant" && (
              <div className="flex-shrink-0 w-7 h-7 rounded-full bg-htb-green text-htb-bg flex items-center justify-center text-xs font-bold mr-2 mt-0.5">
                IR
              </div>
            )}

            <div
              className={`max-w-[85%] rounded-lg px-3 py-2 ${
                m.role === "user"
                  ? "bg-htb-green/15 text-htb-green border border-htb-green/40"
                  : "bg-htb-surface-2 text-gray-200"
              }`}
            >
              {m.role === "user" ? (
                <p className="whitespace-pre-wrap">{m.text}</p>
              ) : (
                <div className="prose-sm prose-invert leading-relaxed">
                  <ReactMarkdown
                    components={{
                      p: ({ children }) => (
                        <p className="mb-2 last:mb-0">{children}</p>
                      ),
                      ul: ({ children }) => (
                        <ul className="list-disc list-inside mb-2 space-y-1">{children}</ul>
                      ),
                      ol: ({ children }) => (
                        <ol className="list-decimal list-inside mb-2 space-y-1">{children}</ol>
                      ),
                      li: ({ children }) => (
                        <li className="text-gray-200">{children}</li>
                      ),
                      strong: ({ children }) => (
                        <strong className="font-semibold text-white">{children}</strong>
                      ),
                      em: ({ children }) => (
                        <em className="text-gray-100 not-italic">{children}</em>
                      ),
                      code: ({ children }) => (
                        <code className="bg-gray-700 px-1 py-0.5 rounded text-xs font-mono text-blue-300">
                          {children}
                        </code>
                      ),
                      h1: ({ children }) => (
                        <h1 className="text-base font-bold text-white mb-2">{children}</h1>
                      ),
                      h2: ({ children }) => (
                        <h2 className="text-sm font-bold text-white mb-1">{children}</h2>
                      ),
                      h3: ({ children }) => (
                        <h3 className="text-sm font-semibold text-gray-100 mb-1">{children}</h3>
                      ),
                    }}
                  >
                    {m.text}
                  </ReactMarkdown>
                </div>
              )}

              {/* Citations */}
              {m.citations && m.citations.length > 0 && (
                <div className="mt-2 pt-2 border-t border-htb-border space-y-1">
                  <p className="text-xs text-gray-100 uppercase tracking-wide font-semibold">Evidence</p>
                  {m.citations.map((c) => (
                    <p key={c.event_id} className="text-xs text-gray-200">
                      <span className="text-htb-green font-mono">[{c.event_id}]</span>{" "}
                      {c.description}
                    </p>
                  ))}
                </div>
              )}

              {/* Confidence badge */}
              {m.confidence !== undefined && (
                <p className={`text-xs mt-1.5 ${confidenceTier(m.confidence).color}`}>
                  {confidenceTier(m.confidence).label} · {Math.round(m.confidence * 100)}%
                </p>
              )}
            </div>
          </div>
        ))}

        {/* Typing indicator */}
        {loading && (
          <div className="flex justify-start items-center gap-2">
            <div className="flex-shrink-0 w-7 h-7 rounded-full bg-htb-green text-htb-bg flex items-center justify-center text-xs font-bold">
              IR
            </div>
            <div className="bg-htb-surface-2 rounded-lg px-3 py-2 flex items-center gap-1">
              <span className="w-1.5 h-1.5 bg-gray-400 rounded-full animate-bounce [animation-delay:-0.3s]" />
              <span className="w-1.5 h-1.5 bg-gray-400 rounded-full animate-bounce [animation-delay:-0.15s]" />
              <span className="w-1.5 h-1.5 bg-gray-400 rounded-full animate-bounce" />
            </div>
          </div>
        )}

        <div ref={bottomRef} />
      </div>

      {/* Input area */}
      <div className="mt-3 flex gap-2 items-end">
        <textarea
          ref={textareaRef}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="Ask about the incident… (Enter to send, Shift+Enter for new line)"
          rows={2}
          className="flex-1 resize-none bg-htb-surface-2 border border-htb-border rounded-lg px-3 py-2 text-sm text-gray-100 focus:border-htb-green focus:shadow-htb-glow outline-none placeholder-htb-muted leading-relaxed"
        />
        <button
          onClick={() => send(input)}
          disabled={loading || !input.trim()}
          className="htb-btn-primary self-end focus:outline-none focus:ring-2 focus:ring-htb-green focus:ring-offset-1 focus:ring-offset-htb-bg"
        >
          Send
        </button>
      </div>
    </div>
  );
}
