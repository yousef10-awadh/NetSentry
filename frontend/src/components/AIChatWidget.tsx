import React, { useEffect, useRef, useState } from "react";
import { PaperPlaneTilt, Sparkle, X } from "@phosphor-icons/react";
import { api } from "../api/client";

interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

interface AIChatWidgetProps {
  networkId: string;
  networkLabel: string;
}

const QUICK_PROMPTS = [
  "اشرح لي أخطر الثغرات والمنافذ المفتوحة في هذه الشبكة",
  "كيف يعمل مشروع NetSentry وما هي فائدته؟",
  "ما هي خطوات تأمين المنافذ الحساسة المكتشفة؟",
];

export const AIChatWidget: React.FC<AIChatWidgetProps> = ({
  networkId,
  networkLabel,
}) => {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      role: "assistant",
      content:
        "أهلاً بك في مساعد NetSentry الذكي. اسألني أي شيء عن المشروع، الأجهزة المكتشفة، المنافذ المفتوحة، أو الثغرات وطرق معالجتها.",
    },
  ]);
  const endRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, open]);

  const sendMessage = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed || sending) return;
    if (!networkId) {
      setMessages((prev) => [
        ...prev,
        { role: "user", content: trimmed },
        {
          role: "assistant",
          content: "يرجى اختيار شبكة مستهدفة أولاً من القائمة العلوية لأتمكن من تحليل بياناتها.",
        },
      ]);
      return;
    }

    const nextMessages: ChatMessage[] = [...messages, { role: "user", content: trimmed }];
    setMessages(nextMessages);
    setInput("");
    setSending(true);
    try {
      const res = await api.aiChat(networkId, trimmed, nextMessages.slice(-8));
      setMessages((prev) => [...prev, { role: "assistant", content: res.reply }]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content:
            err instanceof Error
              ? `تعذر الاتصال بالمساعد الذكي: ${err.message}`
              : "تعذر الاتصال بالمساعد الذكي حالياً.",
        },
      ]);
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="fixed right-5 bottom-5 z-50">
      {!open ? (
        <button
          type="button"
          onClick={() => setOpen(true)}
          className="h-12 px-5 btn-gradient-primary flex items-center gap-2 text-[13px] font-semibold cursor-pointer shadow-xl"
        >
          <Sparkle size={19} weight="duotone" />
          <span>NetSentry AI</span>
        </button>
      ) : (
        <div
          className="w-[370px] max-w-[92vw] h-[500px] eui-panel flex flex-col overflow-hidden"
          style={{ boxShadow: "0 20px 48px rgba(2, 6, 18, 0.72)" }}
        >
          {/* Header */}
          <div
            className="h-13 px-4 border-b flex items-center justify-between"
            style={{ backgroundColor: "var(--bg-topbar)", borderColor: "var(--border-subtle)" }}
          >
            <div className="flex items-center gap-2 min-w-0">
              <Sparkle size={19} weight="duotone" className="text-[#818CF8] shrink-0" />
              <div className="min-w-0">
                <div className="text-[13px] font-semibold truncate">NetSentry AI Assistant</div>
                <div className="text-[10px] font-mono truncate" style={{ color: "var(--text-muted)" }}>
                  Scoped to NetSentry · {networkLabel || "No scope"}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="w-7 h-7 rounded-full btn-gradient-secondary flex items-center justify-center cursor-pointer"
              aria-label="Close AI Assistant"
            >
              <X size={14} />
            </button>
          </div>

          {/* Messages */}
          <div className="flex-1 overflow-y-auto p-3.5 space-y-3" style={{ backgroundColor: "var(--bg-page)" }}>
            {messages.map((m, idx) => (
              <div
                key={idx}
                className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}
              >
                <div
                  dir="auto"
                  className="max-w-[86%] px-3.5 py-2.5 rounded-[14px] text-[12px] leading-relaxed whitespace-pre-wrap"
                  style={
                    m.role === "user"
                      ? {
                          background: "linear-gradient(135deg, #22B3FF 0%, #2563EB 65%, #4F46E5 100%)",
                          color: "#FFFFFF",
                        }
                      : {
                          backgroundColor: "var(--bg-panel)",
                          border: "1px solid var(--border-subtle)",
                          color: "var(--text-primary)",
                        }
                  }
                >
                  {m.content}
                </div>
              </div>
            ))}
            {sending && (
              <div className="text-[11px] font-mono" style={{ color: "var(--text-muted)" }}>
                NetSentry AI is analyzing...
              </div>
            )}
            <div ref={endRef} />
          </div>

          {/* Quick Prompt Chips */}
          {messages.length <= 2 && (
            <div
              className="px-3 py-2 border-t flex flex-wrap gap-1.5"
              style={{ backgroundColor: "var(--bg-panel)", borderColor: "var(--border-subtle)" }}
            >
              {QUICK_PROMPTS.map((q) => (
                <button
                  key={q}
                  type="button"
                  onClick={() => void sendMessage(q)}
                  className="px-2.5 py-1 text-[10.5px] btn-gradient-secondary cursor-pointer text-right"
                >
                  {q}
                </button>
              ))}
            </div>
          )}

          {/* Input */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void sendMessage(input);
            }}
            className="p-2.5 border-t flex items-center gap-2"
            style={{ backgroundColor: "var(--bg-topbar)", borderColor: "var(--border-subtle)" }}
          >
            <input
              type="text"
              dir="auto"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="اسأل عن المشروع، المنافذ، أو الثغرات..."
              className="flex-1 h-9 px-3 text-[12px] eui-input"
            />
            <button
              type="submit"
              disabled={sending || !input.trim()}
              className="w-9 h-9 rounded-full btn-gradient-primary flex items-center justify-center shrink-0 cursor-pointer disabled:opacity-50"
              aria-label="Send message"
            >
              <PaperPlaneTilt size={15} weight="duotone" />
            </button>
          </form>
        </div>
      )}
    </div>
  );
};
