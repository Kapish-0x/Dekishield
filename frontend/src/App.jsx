import { useState, useEffect } from 'react';
import { Shield, Cpu, Cloud, Send, Lock, Eye, Loader2, Terminal, Brain } from 'lucide-react';
import axios from 'axios';

function App() {
  const [input, setInput] = useState('');
  const [messages, setMessages] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [wiretap, setWiretap] = useState('// Waiting for requests...');
  const [riskScore, setRiskScore] = useState(0);
  const [route, setRoute] = useState('IDLE');
  const [auditReceipt, setAuditReceipt] = useState(null);

  // Real-time Docker Agent Logs
  const [dockerLogs, setDockerLogs] = useState([]);

  // --- REAL-TIME LOG POLLING ---
  useEffect(() => {
    const fetchLogs = async () => {
      try {
        const response = await axios.get('http://127.0.0.1:8000/api/logs');
        const logs = response.data.logs;

        if (logs && logs.length > 0) {
          setDockerLogs(logs);

          // If the most recent log is critical, update the UI risk score
          const latestLog = logs[0];
          if (latestLog.risk_score >= 60) {
            setRiskScore(latestLog.risk_score);
            setRoute("BLOCKED");
          } else if (latestLog.risk_score > 0) {
            setRiskScore(latestLog.risk_score);
            setRoute("CLOUD");
          }
        }
      } catch (error) {
        console.error("Failed to fetch Docker Agent logs", error);
      }
    };

    // Poll every 2 seconds
    const interval = setInterval(fetchLogs, 2000);
    fetchLogs(); // Initial fetch

    return () => clearInterval(interval);
  }, []);

  // --- MANUAL CHAT LOGIC ---
  const handleSend = async () => {
    if (!input || isLoading) return;
    const userMsg = input;
    setInput('');
    setMessages(prev => [...prev, { role: 'user', text: userMsg }]);
    setIsLoading(true);

    try {
      const response = await axios.post('http://127.0.0.1:8000/api/chat', { prompt: userMsg });
      const data = response.data;

      setWiretap(JSON.stringify({ outbound_payload: data.sanitized_prompt, route: data.route }, null, 2));
      setRiskScore(data.risk_score);
      setRoute(data.route);
      if (data.audit_receipt && data.audit_receipt.signature !== "N/A") setAuditReceipt(data.audit_receipt);
      setMessages(prev => [...prev, { role: 'ai', text: data.final_response }]);
    } catch (error) {
      setMessages(prev => [...prev, { role: 'ai', text: 'Error connecting to Gateway.' }]);
    } finally { setIsLoading(false); }
  };

  // --- LANGGRAPH AGENT TRIAGE LOGIC ---
  const handleAgenticTriage = async () => {
    if (!input) return;
    setIsLoading(true);
    try {
      const response = await axios.post('http://127.0.0.1:8000/api/agent/triage', { prompt: input });
      const data = response.data;
      setRiskScore(data.risk_score);
      setRoute(data.agent_action !== "NONE" ? 'BLOCKED' : 'CLOUD');
      setWiretap(JSON.stringify(data, null, 2));
    } catch (error) {
      console.error(error);
    } finally { setIsLoading(false); }
  };

  // --- UI-only helpers (no logic impact) ---
  const isCritical = riskScore >= 60;
  const isElevated = riskScore > 0 && !isCritical;
  const riskText = isCritical ? 'text-red-400' : isElevated ? 'text-amber-400' : 'text-emerald-400';
  const riskBar = isCritical ? 'bg-red-500' : isElevated ? 'bg-amber-500' : 'bg-emerald-500';
  const routeBadge =
    route === 'BLOCKED'
      ? 'bg-red-500/10 text-red-400 ring-red-500/20'
      : route === 'IDLE'
      ? 'bg-zinc-800 text-zinc-400 ring-zinc-700'
      : 'bg-emerald-500/10 text-emerald-400 ring-emerald-500/20';

  const cardCls = 'bg-zinc-900 border border-zinc-800 rounded-xl flex flex-col overflow-hidden min-h-0';
  const cardHeaderCls = 'h-12 px-4 border-b border-zinc-800 flex items-center justify-between shrink-0';
  const cardTitleCls = 'flex items-center gap-2 text-sm font-medium text-zinc-200';

  return (
    <div className="h-screen flex flex-col bg-zinc-950 text-zinc-100 font-sans antialiased overflow-hidden">
      {/* Header */}
      <header className="h-14 px-6 border-b border-zinc-800 flex items-center justify-between bg-zinc-950 shrink-0">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-zinc-900 border border-zinc-800 flex items-center justify-center">
            <Shield className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="leading-tight">
            <h1 className="text-sm font-semibold tracking-tight text-zinc-100">Zero-Trust Firewall</h1>
            <p className="text-xs text-zinc-500">Security Operations Center</p>
          </div>
        </div>
        <div className="flex items-center gap-2 text-xs text-zinc-400 bg-zinc-900 border border-zinc-800 rounded-full px-3 py-1.5">
          <span className="relative flex h-2 w-2">
            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-60"></span>
            <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
          </span>
          Agent monitor
          <span className="text-emerald-400 font-medium">Live</span>
        </div>
      </header>

      <main className="flex-1 grid grid-cols-3 gap-4 p-4 min-h-0">

        {/* Pane 1: User Workspace */}
        <section className={cardCls}>
          <div className={cardHeaderCls}>
            <div className={cardTitleCls}><Eye className="w-4 h-4 text-zinc-500" /> Workspace</div>
            <button
              onClick={handleAgenticTriage}
              className="flex items-center gap-1.5 text-xs font-medium text-zinc-300 bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 px-2.5 py-1.5 rounded-md transition-colors"
            >
              <Brain className="w-3.5 h-3.5" /> Triage
            </button>
          </div>

          <div className="flex-1 p-4 overflow-y-auto space-y-3">
            {messages.length === 0 && (
              <div className="h-full flex flex-col items-center justify-center text-center gap-2">
                <div className="w-10 h-10 rounded-full bg-zinc-800 flex items-center justify-center">
                  <Eye className="w-4 h-4 text-zinc-500" />
                </div>
                <p className="text-sm text-zinc-500 max-w-[220px]">Send a prompt to see how the firewall inspects and routes it.</p>
              </div>
            )}
            {messages.map((msg, i) => (
              <div key={i} className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                <div className={`px-3.5 py-2.5 rounded-xl text-sm max-w-[90%] ${
                  msg.role === 'user'
                    ? 'bg-zinc-100 text-zinc-900 rounded-br-sm'
                    : 'bg-zinc-800 text-zinc-100 border border-zinc-700 rounded-bl-sm'
                }`}>
                  <span className={`block text-[10px] font-semibold uppercase tracking-wider mb-1 ${msg.role === 'user' ? 'text-zinc-500' : 'text-zinc-400'}`}>
                    {msg.role === 'user' ? 'You' : 'Assistant'}
                  </span>
                  <div className="whitespace-pre-wrap leading-relaxed">{msg.text}</div>
                </div>
              </div>
            ))}
          </div>

          <div className="p-3 border-t border-zinc-800 flex gap-2 shrink-0">
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleSend()}
              placeholder="Type a prompt..."
              className="flex-1 bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-2 text-sm text-zinc-100 placeholder-zinc-600 focus:outline-none focus:border-zinc-600 focus:ring-1 focus:ring-zinc-600 transition"
            />
            <button
              onClick={handleSend}
              disabled={isLoading}
              className="bg-zinc-100 text-zinc-900 w-10 h-10 rounded-lg flex items-center justify-center hover:bg-white transition-colors disabled:opacity-50"
            >
              {isLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Send className="w-4 h-4" />}
            </button>
          </div>
        </section>

        {/* Pane 2: Wiretap */}
        <section className={cardCls}>
          <div className={cardHeaderCls}>
            <div className={cardTitleCls}><Lock className="w-4 h-4 text-zinc-500" /> Network Wiretap</div>
            <span className="text-[11px] text-zinc-500 font-mono">outbound</span>
          </div>
          <div className="flex-1 p-4 font-mono text-xs leading-relaxed text-zinc-300 bg-zinc-950 overflow-y-auto whitespace-pre-wrap break-words">
            {wiretap}
          </div>
        </section>

        {/* Pane 3: Docker agent logs */}
        <section className={cardCls}>
          <div className={cardHeaderCls}>
            <div className={cardTitleCls}><Terminal className="w-4 h-4 text-zinc-500" /> Agent Activity</div>
            <span className="flex items-center gap-1.5 text-[11px] text-zinc-500 font-mono">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500"></span> polling
            </span>
          </div>

          {/* Risk summary */}
          <div className="p-4 border-b border-zinc-800 shrink-0">
            <div className="flex items-end justify-between">
              <div>
                <p className="text-[11px] text-zinc-500 uppercase tracking-wider font-medium">Risk score</p>
                <p className={`text-4xl font-semibold tabular-nums mt-1 ${riskText}`}>
                  {riskScore}<span className="text-base text-zinc-600 font-normal"> / 100</span>
                </p>
              </div>
              <div className="text-right">
                <p className="text-[11px] text-zinc-500 uppercase tracking-wider font-medium mb-1.5">Routing</p>
                <span className={`inline-flex items-center gap-1.5 text-xs font-semibold px-2.5 py-1 rounded-md ring-1 ring-inset ${routeBadge}`}>
                  {route === 'BLOCKED' ? <Cpu className="w-3.5 h-3.5" /> : <Cloud className="w-3.5 h-3.5" />}
                  {route}
                </span>
              </div>
            </div>
            <div className="mt-4 h-1.5 w-full bg-zinc-800 rounded-full overflow-hidden">
              <div className={`h-full rounded-full transition-all duration-500 ${riskBar}`} style={{ width: `${Math.min(riskScore, 100)}%` }} />
            </div>
          </div>

          {/* Log list */}
          <div className="flex-1 p-3 overflow-y-auto bg-zinc-950 font-mono text-xs space-y-2">
            <p className="text-zinc-600 px-1 pb-1">// attached to: ai-sandbox</p>
            {dockerLogs.length === 0 && (
              <p className="text-zinc-600 px-1">Waiting for agent activity...</p>
            )}
            {dockerLogs.map((log, i) => (
              <div
                key={i}
                className={`p-2.5 rounded-lg border ${
                  log.risk_score >= 60
                    ? 'border-red-500/20 bg-red-500/5'
                    : 'border-zinc-800 bg-zinc-900'
                }`}
              >
                <div className="flex justify-between items-center text-[10px] text-zinc-500 mb-1">
                  <span>{new Date(log.timestamp).toLocaleTimeString()}</span>
                  <span className={`px-1.5 py-0.5 rounded ${log.risk_score >= 60 ? 'bg-red-500/10 text-red-400' : 'bg-zinc-800 text-zinc-400'}`}>
                    Risk {log.risk_score}
                  </span>
                </div>
                <div className={`break-words ${log.risk_score >= 60 ? 'text-red-300' : 'text-zinc-300'}`}>
                  {log.details}
                </div>
              </div>
            ))}
          </div>
        </section>

      </main>
    </div>
  );
}

export default App;