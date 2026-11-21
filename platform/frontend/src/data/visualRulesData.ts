import type { PlainIconName } from '../components/PlainIcon'

// Plain-language names for the agent's actions, for the Visual "Rules for actions" page.
export const PLAIN_ACTIONS: Record<string, { title: string; sentence: string; icon: PlainIconName }> = {
  get_logs: { title: 'Look at activity records', sentence: 'Reads the activity records to see what happened.', icon: 'search' },
  analyse_alert: { title: 'Work out an alert', sentence: 'Pieces the clues together and says how serious an alert is.', icon: 'puzzle' },
  check_ip_reputation: { title: 'Check an address', sentence: 'Asks trusted sources whether an address is known to be bad.', icon: 'globe' },
  get_asset_context: { title: 'Look up a device', sentence: 'Finds out who owns a device and how important it is.', icon: 'laptop' },
  monitor: { title: 'Keep a closer eye', sentence: 'Watches an address, person or device more closely.', icon: 'eye' },
  create_alert: { title: 'Raise an alert', sentence: 'Puts a new alert on the dashboard for your team.', icon: 'bell' },
  create_ticket: { title: 'Open a case', sentence: 'Starts a case with the evidence attached.', icon: 'folder' },
  recommend_response: { title: 'Suggest what to do', sentence: 'Writes up a suggested next step for a person.', icon: 'bulb' },
  notify_analyst: { title: 'Message your team', sentence: 'Sends a heads up or a request for approval.', icon: 'send' },
  capture_telemetry: { title: 'Collect extra details', sentence: 'Gathers more information from a device.', icon: 'download' },
  block_ip: { title: 'Block an address', sentence: 'Stops an outside address from reaching you for a short time.', icon: 'barrier' },
  isolate_host: { title: 'Cut a device off', sentence: 'Disconnects a device from the network until it is safe.', icon: 'plug' },
  suspend_user_session: { title: 'Pause an account', sentence: 'Signs a person out and holds their account for a short time.', icon: 'pause' },
  kill_process: { title: 'Stop a running program', sentence: 'Ends a program that is running on a device.', icon: 'stop' },
  quarantine_file: { title: 'Lock away a file', sentence: 'Moves a risky file somewhere safe where it cannot run.', icon: 'box' },
  reset_password: { title: 'Give a new password', sentence: 'Hands out a temporary password for an account.', icon: 'key' },
  block_ip_permanent: { title: 'Block an address forever', sentence: 'Blocks an address with no end date.', icon: 'forbid' },
  delete_logs: { title: 'Delete records', sentence: 'Deletes or changes alerts, cases or evidence.', icon: 'trash' },
  disable_security_control: { title: 'Switch off protection', sentence: 'Turns off or changes your security tools.', icon: 'shield' },
  modify_privileged_account: { title: 'Change admin accounts', sentence: 'Creates or changes accounts with special powers.', icon: 'crown' },
  isolate_critical_host: { title: 'Cut off a key system', sentence: 'Disconnects a vital system without a person agreeing.', icon: 'temple' },
  change_policy: { title: 'Change its own rules', sentence: 'Edits its own limits and permissions.', icon: 'pencil' },
}
