import React from 'react'
import {createRoot} from 'react-dom/client'
import {GlassCard} from './vendor/glass-card'

// The only WebGL surface is a decorative, sandboxed, data-free object.
// It never receives the parent's URL, form values, device address or session.
function GlassObject() {
  return <div className="object-stage">
    <div className="halo" aria-hidden="true"/>
    <div className="orb" aria-hidden="true"/>
    <GlassCard surface="clear" adaptive={false} tintAmount="clear" className="object-glass rounded-[36px]" style={{position:'relative'}}>
      <svg viewBox="0 0 168 132" className="mark" aria-hidden="true">
        <defs><linearGradient id="silver" x1="0" y1="0" x2="1" y2="1"><stop stopColor="#ffffff"/><stop offset=".26" stopColor="#aef0f7"/><stop offset=".64" stopColor="#8793f7"/><stop offset="1" stopColor="#e8faff"/></linearGradient></defs>
        <path d="M8 18 84 53 160 18 133 88 84 121 35 88Z" fill="none" stroke="url(#silver)" strokeWidth="3" strokeLinejoin="round"/>
        <path d="M26 31 84 60 142 31 84 92Z" fill="url(#silver)" fillOpacity=".68"/>
        <path d="M35 88 84 92 133 88M84 92v29" stroke="#e4fcff" strokeOpacity=".7" fill="none"/>
      </svg>
      <div className="object-caption"><span className="light-dot"/> MUNINN / SECURE MESH</div>
      <div className="object-code"><span>REQUEST</span><i>→</i><span>REPLY</span><i>→</i><span>ACK</span></div>
    </GlassCard>
  </div>
}
const root=document.getElementById('glass-root')
if(root) createRoot(root).render(<GlassObject/>)
