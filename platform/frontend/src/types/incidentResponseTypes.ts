export type ExecutionResult = 'Completed' | 'Failed' | 'Unverified'
// Live mode adds the agent's other actions (lock_account, capture_telemetry)
export type ActionType = 'Block IP' | 'Isolate Host' | 'Lock Account' | 'Capture Telemetry' | 'Kill Process' | 'Quarantine File' | 'Reset Password' | 'Suspend Session' | 'Unknown action'

// One step of a response run in the pipeline (executionStages)
export type ExecutionStageName =
  | 'Detected'
  | 'Scored'
  | 'Policy matched'
  | 'Approved'
  | 'Executed'

// 'analyst' and 'lead' name who approved: no action runs without one of them
export type ExecutionStageState = 'done' | 'analyst' | 'lead' | 'failed' | 'pending'

export type ExecutionStage = {
  name: ExecutionStageName
  state: ExecutionStageState
  // Shown under the dot, so the stage never relies on colour
  label: string
}

// The figures above the pipeline
export type ResponseSummary = {
  succeeded: number
  total: number
  fastest?: { minutes: number; runId: string }
  approvedByAnalyst: number
  approvedByLead: number
  // Recommendations still waiting for a person
  awaiting: number
  failed: number
}

export type TimelineItem = {
  time: string
  event: string
}

/*
  What ran. Who asked, who approved, the token and the policy version
  are in the approval record it points to (approvalId, types/approvalTypes.ts).
*/
export type ExecutionRecord = {
  proposedActionId?: string
  id: string
  incidentId?: string
  triggeringAlert: string
  approvalId: string
  policy: string
  action: ActionType
  target: string
  startTime: string
  endTime: string
  duration: string
  result: ExecutionResult
  rollbackStatus: string
  failureReason: string
  happened: string
  classified: string
  responseReason: string
  evidence: string[]
  timeline: TimelineItem[]
  technicalEvidence?: unknown
  // Set when the backend independently verifies expiry
  reversedAt?: string
  // Live mode: who approved it, when the approval record itself is not loaded
  approvedRole?: 'soc_analyst' | 'soc_lead'
  approvedByName?: string
  automaticallyAuthorized?: boolean
  containmentState?: 'active' | 'pending' | 'in_progress' | 'restored' | 'failed' | 'unverified'
}
