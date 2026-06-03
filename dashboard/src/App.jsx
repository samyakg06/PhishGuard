import React, { useState, useEffect } from 'react';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { Shield, ShieldAlert, Activity, Database, Download, CheckCircle, AlertTriangle, RotateCcw } from 'lucide-react';

export default function App() {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState({ total: 0, malicious: 0, safe: 0 });

  const fetchLogs = async () => {
    try {
      const res = await fetch('http://127.0.0.1:8000/api/logs?limit=50');
      const data = await res.json();
      setLogs(data.logs);
      
      const malicious = data.logs.filter(l => l.status === 'malicious').length;
      setStats({
        total: data.logs.length,
        malicious,
        safe: data.logs.length - malicious
      });
      setLoading(false);
    } catch (e) {
      console.error('Failed to fetch logs:', e);
    }
  };

  useEffect(() => {
    fetchLogs();
    const interval = setInterval(fetchLogs, 3000);
    return () => clearInterval(interval);
  }, []);

  const handleInjectToDB = async (url, currentStatus) => {
    const newLabel = currentStatus === 'malicious' ? 'good' : 'bad';
    try {
      const res = await fetch('http://127.0.0.1:8000/api/dataset/add', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, label: newLabel })
      });
      if (res.ok) {
        alert(`Successfully injected ${url} into dataset as ${newLabel}! Model needs retrain.`);
      } else {
        alert('Failed to inject into DB');
      }
    } catch (e) {
      alert('Error injecting into DB');
    }
  };

  const exportCSV = () => {
    const headers = ['id', 'timestamp', 'url', 'status', 'confidence', 'threat_level', 'source'];
    const csvContent = [
      headers.join(','),
      ...logs.map(row => headers.map(fieldName => `"${row[fieldName]}"`).join(','))
    ].join('\n');
    
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.setAttribute('download', 'phishguard_export.csv');
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const handleReset = async () => {
    if (!window.confirm('Are you sure you want to reset all stats? This will clear all scan history.')) return;
    try {
      const res = await fetch('http://127.0.0.1:8000/api/logs/reset', { method: 'DELETE' });
      if (res.ok) {
        setLogs([]);
        setStats({ total: 0, malicious: 0, safe: 0 });
      } else {
        alert('Failed to reset stats');
      }
    } catch (e) {
      alert('Error resetting stats');
    }
  };

  const chartData = logs.slice().reverse().map((l, i) => ({
    time: l.timestamp.split(' ')[1],
    risk: l.confidence * 100
  }));

  return (
    <div className="min-h-screen bg-slate-900 text-white p-6 font-sans">
      <div className="max-w-7xl mx-auto space-y-6">
        
        {/* Header */}
        <div className="flex justify-between items-center bg-slate-800 p-6 rounded-xl border border-slate-700 shadow-lg">
          <div className="flex items-center space-x-4">
            <div className="p-3 bg-blue-500/20 rounded-lg">
              <Shield className="w-8 h-8 text-blue-400" />
            </div>
            <div>
              <h1 className="text-3xl font-bold bg-gradient-to-r from-blue-400 to-indigo-400 bg-clip-text text-transparent">PhishGuard SOC</h1>
              <p className="text-slate-400 text-sm mt-1 flex items-center gap-2">
                <span className="relative flex h-2.5 w-2.5">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75"></span>
                  <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-green-500"></span>
                </span>
                Live Telemetry Gateway
              </p>
            </div>
          </div>
          <div className="flex gap-3">
            <button onClick={handleReset} className="flex items-center gap-2 px-4 py-2 bg-red-500/20 hover:bg-red-500/30 text-red-400 rounded-lg text-sm font-medium transition-colors">
              <RotateCcw className="w-4 h-4" /> Reset Stats
            </button>
            <button onClick={exportCSV} className="flex items-center gap-2 px-4 py-2 bg-slate-700 hover:bg-slate-600 rounded-lg text-sm font-medium transition-colors">
              <Download className="w-4 h-4" /> Export CSV
            </button>
          </div>
        </div>

        {/* Stats Row */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div className="bg-slate-800 p-6 rounded-xl border border-slate-700 flex items-center space-x-4">
            <div className="p-4 bg-slate-700/50 rounded-full"><Activity className="w-6 h-6 text-indigo-400" /></div>
            <div>
              <p className="text-slate-400 text-sm font-medium">Scans Processed (Recent)</p>
              <h3 className="text-2xl font-bold">{stats.total}</h3>
            </div>
          </div>
          <div className="bg-slate-800 p-6 rounded-xl border border-slate-700 flex items-center space-x-4">
            <div className="p-4 bg-red-500/10 rounded-full"><ShieldAlert className="w-6 h-6 text-red-400" /></div>
            <div>
              <p className="text-slate-400 text-sm font-medium">Threats Intercepted</p>
              <h3 className="text-2xl font-bold text-red-400">{stats.malicious}</h3>
            </div>
          </div>
          <div className="bg-slate-800 p-6 rounded-xl border border-slate-700 flex items-center space-x-4">
            <div className="p-4 bg-green-500/10 rounded-full"><CheckCircle className="w-6 h-6 text-green-400" /></div>
            <div>
              <p className="text-slate-400 text-sm font-medium">Safe Traffic</p>
              <h3 className="text-2xl font-bold text-green-400">{stats.safe}</h3>
            </div>
          </div>
        </div>

        {/* Main Content Area */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          
          {/* Chart Section */}
          <div className="lg:col-span-2 bg-slate-800 p-6 rounded-xl border border-slate-700">
            <h2 className="text-lg font-semibold mb-4 flex items-center gap-2"><Activity className="w-5 h-5 text-indigo-400" /> Threat Confidence Timeline</h2>
            <div className="h-72 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" vertical={false} />
                  <XAxis dataKey="time" stroke="#94a3b8" fontSize={12} tickLine={false} axisLine={false} />
                  <YAxis stroke="#94a3b8" fontSize={12} tickLine={false} axisLine={false} unit="%" />
                  <Tooltip 
                    contentStyle={{ backgroundColor: '#1e293b', border: 'none', borderRadius: '8px', color: '#f8fafc' }}
                    itemStyle={{ color: '#818cf8' }}
                  />
                  <Line type="monotone" dataKey="risk" stroke="#818cf8" strokeWidth={3} dot={{ r: 3, fill: '#818cf8' }} activeDot={{ r: 6 }} animationDuration={500} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Live Feed */}
          <div className="bg-slate-800 p-6 rounded-xl border border-slate-700 flex flex-col h-full">
            <h2 className="text-lg font-semibold mb-4 flex items-center gap-2"><Database className="w-5 h-5 text-blue-400" /> Recent Interceptions</h2>
            <div className="flex-1 overflow-y-auto space-y-3 pr-2 custom-scrollbar" style={{ maxHeight: '280px' }}>
              {logs.slice(0, 8).map(log => (
                <div key={log.id} className="bg-slate-900/50 p-3 rounded-lg border border-slate-700 text-sm flex flex-col gap-2">
                  <div className="flex justify-between items-start">
                    <span className="font-mono text-xs truncate max-w-[200px] text-slate-300" title={log.url}>{log.url}</span>
                    {log.status === 'malicious' ? (
                      <span className="px-2 py-0.5 bg-red-500/20 text-red-400 rounded text-xs font-semibold">MALICIOUS</span>
                    ) : (
                      <span className="px-2 py-0.5 bg-green-500/20 text-green-400 rounded text-xs font-semibold">SAFE</span>
                    )}
                  </div>
                  <div className="flex justify-between items-center mt-1">
                    <span className="text-xs text-slate-500">{log.source}</span>
                    <button 
                      onClick={() => handleInjectToDB(log.url, log.status)}
                      className="text-[10px] uppercase font-bold tracking-wider px-2 py-1 bg-slate-700 hover:bg-slate-600 rounded text-slate-300 transition-colors"
                    >
                      Inject to DB
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

        </div>
      </div>
    </div>
  );
}
