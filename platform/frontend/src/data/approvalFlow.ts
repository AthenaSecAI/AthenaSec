import type { ApprovalRecord } from '../types/approvalTypes'

export function approvalActionTitle(approval: ApprovalRecord) {
  const { name, params } = approval.recommendation.action

  if (name === 'block_ip') {
    return `Block ${params.ip}`
  }

  return name === 'isolate_host' ? `Isolate ${params.host}` : `Suspend ${params.user}`
}
