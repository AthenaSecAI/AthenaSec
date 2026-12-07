# AthenaSec SSH Network Telemetry

Verified Ubuntu lab configuration.

- Wazuh rule 100350 detects network observations.
- SSH packet logging uses iptables LOG without blocking traffic.
- The systemd service preserves logging after reboot.
- Wazuh collects /var/log/kern.log using syslog format.
- Independent evidence is required for response authorization.
- Cortex actions remain subject to deterministic policy and approvals.
- Complete end-to-end and fresh-install acceptance remain unverified.
