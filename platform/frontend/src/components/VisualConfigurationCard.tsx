import type { ReactNode } from 'react'

type VisualConfigurationCardProps = {
  question: string
  // The current value, shown large
  big: ReactNode
  note: string
  tint?: 'peach' | 'mint' | 'sky' | 'sun' | 'lilac'
  children: ReactNode
}

/*
  Visual mode's friendly setting card (shared by Detection settings and
  Settings): a plain question, the current value big, one sentence on what
  changing it does, then the real control.
*/
function VisualConfigurationCard({ question, big, note, tint = 'sky', children }: VisualConfigurationCardProps) {
  return (
    <div className={`vq-card vq-${tint}`}>
      <h3 className="vq-question">{question}</h3>
      <p className="vq-big">{big}</p>
      <p className="vq-note">{note}</p>
      <div className="vq-control">{children}</div>
    </div>
  )
}

export default VisualConfigurationCard
