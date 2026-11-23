"""Authenticated Wazuh agent lookup. No active-response execution."""
import re
import httpx

AGENT_ID = re.compile(r"^[0-9]{3,8}$")


class WazuhTransport:
    def __init__(self, *, base_url, token, http_client=None, pinned_context=None, connect_ip=None):
        if not isinstance(base_url, str) or not base_url.startswith("https://"):
            raise ValueError("Wazuh API requires HTTPS")
        if not isinstance(token, str) or not token.strip():
            raise ValueError("Wazuh authentication token required")

        self.base_url = base_url.rstrip("/")
        self.token = token
        # Cortex worker runs with trust_env=False; select a pinned Wazuh CA
        # explicitly rather than silently disabling certificate validation.
        import os
        from pathlib import Path
        ca = os.environ.get("ATHENASEC_ENDPOINT_WAZUH_CA_FILE")
        if ca:
            trusted = Path(ca)
            if (not trusted.is_absolute() or trusted.is_symlink()
                    or not trusted.is_file()):
                raise PermissionError("Invalid pinned Wazuh CA path")
            verify = str(trusted)
        else:
            verify = True
        if connect_ip is not None:
            if self.base_url != "https://localhost:55000":
                raise PermissionError("Gateway routing requires the certificate-valid localhost origin")
            if pinned_context is None:
                raise PermissionError("Pinned Wazuh TLS context required for gateway routing")
            from wazuh_host_route import WazuhHostGatewayTransport
            transport = WazuhHostGatewayTransport(
                gateway_ip=connect_ip, tls_context=pinned_context,
            )
            self.client = http_client or httpx.Client(
                transport=transport, timeout=10.0, trust_env=False,
            )
        else:
            self.client = http_client or httpx.Client(
                timeout=10.0,
                verify=pinned_context if pinned_context is not None else verify,
                trust_env=False,
            )

    def get_agent(self, agent_id):
        if not isinstance(agent_id, str) or not AGENT_ID.fullmatch(agent_id):
            raise ValueError("Invalid Wazuh agent ID")
        if agent_id == "000":
            raise ValueError("Wazuh manager is not an endpoint")

        response = self.client.get(
            f"{self.base_url}/agents",
            params={"agents_list": agent_id},
            headers={"Authorization": f"Bearer {self.token}"},
        )
        response.raise_for_status()
        payload = response.json()

        if not isinstance(payload, dict) or payload.get("error") != 0:
            raise RuntimeError("Wazuh agent lookup failed")

        data = payload.get("data")
        if not isinstance(data, dict):
            raise RuntimeError("Invalid Wazuh response")

        items = data.get("affected_items")
        if not isinstance(items, list) or len(items) != 1:
            raise RuntimeError("Wazuh agent not uniquely resolved")

        agent = items[0]
        if not isinstance(agent, dict) or agent.get("id") != agent_id:
            raise RuntimeError("Wazuh agent identity mismatch")

        if agent.get("status") != "active":
            raise RuntimeError("Wazuh agent is not active")

        return {
            "agent_id": agent_id,
            "status": "active",
        }
