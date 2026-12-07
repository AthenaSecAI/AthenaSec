import { useLiveData } from '../api/liveDataContext'

function LiveNotice() {
  const { notice, setNotice, alerts, cases, responses, services, users, audit } = useLiveData()
  const lists = { Alerts: alerts, Cases: cases, Responses: responses, Services: services, Users: users, Audit: audit }
  const unavailable = Object.entries(lists).filter(([, list]) => list.error)

  if (!notice && unavailable.length === 0) return null

  return (
    <div className="toast live-notice" role="status">
      {unavailable.length > 0 && (
        <ul>
          {unavailable.map(([label, list]) => (
            <li key={label}>
              {label} {list.lastSuccess
                ? `last loaded at ${new Date(list.lastSuccess).toLocaleString()}`
                : 'unavailable'}
              {'. '}{list.error}
            </li>
          ))}
        </ul>
      )}
      {notice && (
        <>
          <span>{notice}</span>
          <button className="text-button" type="button" onClick={() => setNotice(null)}>
            Dismiss
          </button>
        </>
      )}
    </div>
  )
}

export default LiveNotice
