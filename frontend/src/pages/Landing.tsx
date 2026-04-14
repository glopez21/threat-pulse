import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { FiShield, FiActivity, FiGlobe, FiSearch, FiLock, FiTrendingUp, FiZap, FiArrowRight, FiCheck } from 'react-icons/fi'
import LoginModal from '../components/LoginModal'
import { useAuthStore } from '../stores/auth'

const features = [
  { icon: FiShield, title: 'Threat Intelligence', desc: 'Aggregate feeds from AbuseIPDB, OTX, Shodan, Hybrid Analysis and more with automated IOC correlation and confidence scoring.' },
  { icon: FiActivity, title: 'SIEM Integration', desc: 'Centralized log management with real-time event correlation, alerting, and compliance reporting.' },
  { icon: FiGlobe, title: 'Network Monitoring', desc: 'Port scanning, vulnerability assessment, WiFi intrusion detection, and traffic analysis across your entire infrastructure.' },
  { icon: FiSearch, title: 'Vulnerability Scanner', desc: 'Continuous vulnerability assessment with CVE tracking, severity scoring, and remediation workflows.' },
  { icon: FiLock, title: 'Incident Response', desc: '54+ automated playbook templates across 16 categories for standardized incident response procedures.' },
  { icon: FiTrendingUp, title: 'EDR Analytics', desc: 'Endpoint detection and response with real-time threat monitoring, isolation capabilities, and quarantine management.' },
]

const stats = [
  { value: '6+', label: 'Threat Feeds' },
  { value: '54+', label: 'Playbook Templates' },
  { value: '16', label: 'Playbook Categories' },
  { value: '24/7', label: 'Monitoring' },
]

export default function Landing() {
  const [showLogin, setShowLogin] = useState(false)
  const { isAuthenticated } = useAuthStore()
  const navigate = useNavigate()

  useEffect(() => {
    if (isAuthenticated) {
      navigate('/dashboard', { replace: true })
    }
  }, [isAuthenticated, navigate])

  return (
    <div className="min-h-screen bg-[#0a0a0f] text-gray-100">
      {/* Nav */}
      <nav className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <svg width="28" height="28" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M20 3L5 11v9c0 8.28 6.72 15 15 15s15-6.72 15-15v-9L20 3z" fill="#00ff88" fillOpacity="0.15"/>
            <path d="M20 3L5 11v9c0 8.28 6.72 15 15 15s15-6.72 15-15v-9L20 3z" stroke="#00ff88" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
            <path d="M8 20h7l3 5 5-8 4 3 3 0" stroke="#00ff88" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" fill="none"/>
            <circle cx="30" cy="20" r="1.5" fill="#00ff88"/>
          </svg>
          <span className="text-xl font-bold text-[#00ff88]">ThreatPulse</span>
        </div>
        <div className="flex items-center gap-4">
          <a href="#features" className="text-gray-400 hover:text-gray-200 transition-colors text-sm">Features</a>
          <button onClick={() => setShowLogin(true)} className="px-4 py-2 border border-[#00ff88]/30 text-[#00ff88] rounded-lg text-sm hover:bg-[#00ff88]/10 transition-colors">
            Sign In
          </button>
          <button onClick={() => setShowLogin(true)} className="px-4 py-2 bg-[#00ff88] text-[#0a0a0f] rounded-lg text-sm font-semibold hover:bg-[#00ff88]/80 transition-colors flex items-center gap-1">
            Get Started <FiArrowRight className="text-xs" />
          </button>
        </div>
      </nav>

      {/* Hero */}
      <section className="max-w-7xl mx-auto px-6 pt-20 pb-32">
        <div className="text-center max-w-3xl mx-auto">
          <div className="inline-flex items-center gap-2 px-3 py-1 bg-[#00ff88]/10 border border-[#00ff88]/20 rounded-full text-[#00ff88] text-sm mb-6">
            <FiZap className="text-xs" />
            Open-source security operations platform
          </div>
          <h1 className="text-5xl md:text-6xl font-bold tracking-tight mb-6">
            Real-Time Threat
            <br />
            <span className="text-[#00ff88]">Intelligence.</span>
            <br />
            Security, Simplified.
          </h1>
          <p className="text-gray-400 text-lg md:text-xl mb-10 max-w-2xl mx-auto leading-relaxed">
            Aggregate threat feeds, monitor networks, detect vulnerabilities, and automate incident response — all from a single unified dashboard.
          </p>
          <div className="flex flex-col sm:flex-row items-center justify-center gap-4">
            <button onClick={() => setShowLogin(true)} className="w-full sm:w-auto px-8 py-3 bg-[#00ff88] text-[#0a0a0f] rounded-lg text-lg font-semibold hover:bg-[#00ff88]/80 transition-colors flex items-center justify-center gap-2">
              Launch Dashboard <FiArrowRight />
            </button>
            <a href="#features" className="w-full sm:w-auto px-8 py-3 border border-gray-700 text-gray-300 rounded-lg text-lg hover:border-[#00ff88]/30 hover:text-[#00ff88] transition-colors text-center">
              View Features
            </a>
          </div>
        </div>

        {/* Hero visual */}
        <div className="mt-16 relative">
          <div className="bg-[#050508] border border-[#00ff88]/10 rounded-xl p-1 overflow-hidden">
            <div className="bg-[#0a0a0f] rounded-lg p-4">
              <div className="flex items-center gap-2 mb-4">
                <div className="w-3 h-3 rounded-full bg-red-500/60" />
                <div className="w-3 h-3 rounded-full bg-yellow-500/60" />
                <div className="w-3 h-3 rounded-full bg-green-500/60" />
                <span className="ml-2 text-gray-600 text-xs font-mono">threatpulse — dashboard</span>
              </div>
              <div className="grid grid-cols-4 gap-3">
                {[
                  { label: 'Active Threats', value: '27', color: 'text-red-400', border: 'border-red-500/20' },
                  { label: 'IOC Matches', value: '1,842', color: 'text-[#00ff88]', border: 'border-[#00ff88]/20' },
                  { label: 'Endpoints', value: '156', color: 'text-[#00ccff]', border: 'border-[#00ccff]/20' },
                  { label: 'Resolved Today', value: '14', color: 'text-[#ffaa00]', border: 'border-[#ffaa00]/20' },
                ].map((s) => (
                  <div key={s.label} className={`bg-[#050508] border ${s.border} rounded-lg p-3`}>
                    <p className="text-gray-500 text-xs">{s.label}</p>
                    <p className={`text-2xl font-bold ${s.color}`}>{s.value}</p>
                  </div>
                ))}
              </div>
              <div className="mt-3 grid grid-cols-3 gap-3 h-24">
                <div className="bg-[#050508] border border-gray-800 rounded-lg p-2">
                  <p className="text-gray-600 text-[10px] mb-1">Network Traffic</p>
                  <div className="flex items-end gap-0.5 h-14">
                    {[40,60,45,80,65,90,55,70,85,50,75,95].map((h,i) => (
                      <div key={i} className="flex-1 bg-[#00ff88]/30 rounded-sm" style={{height: `${h}%`}} />
                    ))}
                  </div>
                </div>
                <div className="bg-[#050508] border border-gray-800 rounded-lg p-2">
                  <p className="text-gray-600 text-[10px] mb-1">Alert Severity</p>
                  <div className="flex items-end gap-1 h-14">
                    <div className="flex-1 bg-red-500/40 rounded-sm" style={{height:'70%'}} />
                    <div className="flex-1 bg-orange-500/40 rounded-sm" style={{height:'55%'}} />
                    <div className="flex-1 bg-yellow-500/40 rounded-sm" style={{height:'40%'}} />
                    <div className="flex-1 bg-blue-500/40 rounded-sm" style={{height:'25%'}} />
                  </div>
                </div>
                <div className="bg-[#050508] border border-gray-800 rounded-lg p-2">
                  <p className="text-gray-600 text-[10px] mb-1">Feed Sources</p>
                  <div className="flex items-center justify-center h-14 gap-2">
                    {['A','O','S','H','U','V'].map((l,i) => (
                      <div key={i} className="w-6 h-6 rounded bg-[#00ff88]/10 border border-[#00ff88]/20 flex items-center justify-center text-[#00ff88] text-[8px] font-bold">{l}</div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </div>
          <div className="absolute inset-0 bg-gradient-to-t from-[#0a0a0f] via-transparent to-transparent pointer-events-none" />
        </div>
      </section>

      {/* Stats */}
      <section className="max-w-7xl mx-auto px-6 pb-20">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-6">
          {stats.map((s) => (
            <div key={s.label} className="text-center">
              <p className="text-3xl md:text-4xl font-bold text-[#00ff88]">{s.value}</p>
              <p className="text-gray-500 mt-1">{s.label}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Features */}
      <section id="features" className="max-w-7xl mx-auto px-6 py-20">
        <div className="text-center mb-12">
          <h2 className="text-3xl md:text-4xl font-bold mb-4">Everything You Need to <span className="text-[#00ff88]">Defend</span></h2>
          <p className="text-gray-400 max-w-2xl mx-auto">A unified security operations platform with threat intelligence, network monitoring, incident response, and vulnerability management.</p>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {features.map((f) => (
            <div key={f.title} className="bg-[#050508] border border-gray-800 rounded-xl p-6 hover:border-[#00ff88]/30 transition-colors group">
              <div className="w-10 h-10 rounded-lg bg-[#00ff88]/10 border border-[#00ff88]/20 flex items-center justify-center mb-4 group-hover:bg-[#00ff88]/20 transition-colors">
                <f.icon className="text-[#00ff88]" />
              </div>
              <h3 className="text-lg font-semibold text-gray-100 mb-2">{f.title}</h3>
              <p className="text-gray-500 text-sm leading-relaxed">{f.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* CTA */}
      <section className="max-w-7xl mx-auto px-6 py-20">
        <div className="bg-gradient-to-br from-[#00ff88]/10 to-[#00ccff]/5 border border-[#00ff88]/20 rounded-2xl p-8 md:p-12 text-center">
          <h2 className="text-3xl md:text-4xl font-bold mb-4">Ready to Secure Your Infrastructure?</h2>
          <p className="text-gray-400 mb-8 max-w-xl mx-auto">Start monitoring threats, scanning networks, and responding to incidents in minutes.</p>
          <div className="flex flex-col sm:flex-row items-center justify-center gap-3">
            {['Threat Intelligence', 'Network Monitoring', 'Vulnerability Scanning', 'Incident Response', 'SIEM Integration', '54+ Playbooks'].map((f) => (
              <div key={f} className="flex items-center gap-1.5 text-sm text-gray-300">
                <FiCheck className="text-[#00ff88]" />
                {f}
              </div>
            ))}
          </div>
          <button onClick={() => setShowLogin(true)} className="mt-8 px-8 py-3 bg-[#00ff88] text-[#0a0a0f] rounded-lg text-lg font-semibold hover:bg-[#00ff88]/80 transition-colors">
            Launch ThreatPulse
          </button>
        </div>
      </section>

      {/* Footer */}
      <footer className="max-w-7xl mx-auto px-6 py-8 border-t border-gray-800">
        <div className="flex flex-col md:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <svg width="20" height="20" viewBox="0 0 40 40" fill="none">
              <path d="M20 3L5 11v9c0 8.28 6.72 15 15 15s15-6.72 15-15v-9L20 3z" stroke="#00ff88" strokeWidth="2"/>
            </svg>
            <span className="text-sm text-gray-500">ThreatPulse — Open Source SOC Platform</span>
          </div>
          <p className="text-gray-600 text-sm">Built with modern security in mind.</p>
        </div>
      </footer>

      <LoginModal isOpen={showLogin} onClose={() => setShowLogin(false)} />
    </div>
  )
}