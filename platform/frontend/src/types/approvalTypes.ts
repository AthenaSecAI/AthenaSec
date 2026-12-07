import type { ApproverRole, Recommendation, Tier2ActionName, Tier2Proposal } from './policyTypes'

export type ApprovalDecision = 'Pending' | 'Approved' | 'Rejected' | 'Timed out'

// What the action's rule in the response policy was when the request was checked
export type PolicySnapshot = {
  version: number
  action: Tier2ActionName
  approver: ApproverRole
  minRisk: number
  // Not set for an action with no duration
  maxMinutes?: number
  windowMinutes: number
}

export type Decider = {
  id: string
  name: string
  role: ApproverRole
}

export type ApprovalRecord = {
  id: string
  recommendation: Recommendation
  // The role the action's catalogue row asks for
  requiredRole: ApproverRole
  policy: PolicySnapshot
  decision: ApprovalDecision
  // Set once a person has approved or rejected
  decidedBy?: Decider
  decidedAt?: string
  // Required to reject, and when the approver shortened the duration
  reason?: string
  // What was approved: the recommendation, or the same action with a shorter duration
  approvedAction?: Tier2Proposal
  tokenId?: string
  executionId?: string
}
