import type { AuditLinks } from '../data/auditChain'
import { HISTORY_KIND, HISTORY_RESULT, groupHistory, historySentence } from '../data/visualHistoryData'
import type { AuditIntegrity, AuditLogRecord } from '../types/auditLogsTypes'

import AuditRecordDetails from './AuditRecordDetails'

type VisualHistoryTimelineProps = {
  logs: AuditLogRecord[]
  openId: string | null
  links: AuditLinks
  integrity: AuditIntegrity | null
  onToggle: (id: string | null) => void
}

function KindIcon({ icon }: { icon: (typeof HISTORY_KIND)[keyof typeof HISTORY_KIND]['icon'] }) {
  return (
    <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true" focusable="false">
      {icon === 'key' && (
        <>
          <circle cx="8" cy="15" r="4" />
          <path d="M11 12l9-9m-3 3 3 3" />
        </>
      )}
      {icon === 'sliders' && <path d="M4 7h10m4 0h2M4 17h4m4 0h8M14 4v6m-6 4v6" />}
      {icon === 'people' && (
        <>
          <circle cx="9" cy="8" r="3.5" />
          <path d="M3 20c0-4 3-6 6-6s6 2 6 6m1-12a3 3 0 0 1 0 6m2 2c2 .6 3 2.5 3 5" />
        </>
      )}
      {icon === 'shield' && <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />}
      {icon === 'gear' && (
        <>
          <circle cx="12" cy="12" r="3" />
          <path d="M12 3v3m0 12v3M3 12h3m12 0h3M5.6 5.6l2.1 2.1m8.6 8.6 2.1 2.1m0-12.8-2.1 2.1m-8.6 8.6-2.1 2.1" />
        </>
      )}
    </svg>
  )
}

/*
  Visual mode's History: entries as sentences under "This afternoon" style
  headings. Technical detail (record ID, exact time, address, raw changes,
  hashes) is in each entry's "More details".
*/
function VisualHistoryTimeline({ logs, openId, links, integrity, onToggle }: VisualHistoryTimelineProps) {
  return (
    <div className="vhistory">
      {groupHistory(logs).map((group) => (
        <section key={group.key} className="vhistory-group" aria-label={group.label}>
          <h2 className="vhistory-when">{group.label}</h2>

          <ol className="vhistory-list">
            {group.logs.map((log) => {
              const kind = HISTORY_KIND[log.category]
              const result = HISTORY_RESULT[log.result]

              return (
                <li key={log.id} className={`ventry ${result.tone}`} data-record-id={log.id} data-result={log.result}>
                  <span className="ventry-icon" aria-hidden="true">
                    <KindIcon icon={kind.icon} />
                  </span>

                  <div className="ventry-body">
                    <p className="ventry-sentence">
                      {log.demo && <span className="ventry-demo">Demo</span>}
                      {historySentence(log)}
                    </p>

                    <p className="ventry-meta">
                      <span>{log.timestamp.slice(11, 16)}</span>
                      <span>{kind.label}</span>
                      <span className={`ventry-result ${result.tone}`}>{result.label}</span>
                    </p>

                    <details
                      className="ventry-more"
                      open={openId === log.id}
                      onToggle={(event) => {
                        const isOpen = event.currentTarget.open
                        if (isOpen && openId !== log.id) onToggle(log.id)
                        if (!isOpen && openId === log.id) onToggle(null)
                      }}
                    >
                      <summary>More details</summary>

                      <div className="ventry-detail">
                        <p>{log.description}</p>

                        <dl className="facts">
                          <div>
                            <dt>Record</dt>
                            <dd className="mono">{log.id}</dd>
                          </div>
                          <div>
                            <dt>Exact time</dt>
                            <dd className="mono">{log.timestamp}</dd>
                          </div>
                          <div>
                            <dt>Who</dt>
                            <dd>
                              {log.user} <span className="sub">({log.role})</span>
                            </dd>
                          </div>
                          <div>
                            <dt>Target</dt>
                            <dd className="mono">{log.target}</dd>
                          </div>
                          <div>
                            <dt>Source address</dt>
                            <dd className="mono">{log.sourceIp}</dd>
                          </div>
                        </dl>

                        <h3 className="workspace-subhead">Recorded changes</h3>
                        <ul className="audit-changes">
                          {log.changes.map((change) => (
                            <li key={change}>{change}</li>
                          ))}
                        </ul>

                        <h3 className="workspace-subhead">Extra facts</h3>
                        <dl className="facts">
                          {Object.entries(log.metadata).map(([label, value]) => (
                            <div key={label}>
                              <dt>{label}</dt>
                              <dd>{value}</dd>
                            </div>
                          ))}
                        </dl>

                        <AuditRecordDetails log={log} links={links} integrity={integrity} />

                        <p className="policy-note">History entries cannot be edited or deleted.</p>
                      </div>
                    </details>
                  </div>
                </li>
              )
            })}
          </ol>
        </section>
      ))}
    </div>
  )
}

export default VisualHistoryTimeline
