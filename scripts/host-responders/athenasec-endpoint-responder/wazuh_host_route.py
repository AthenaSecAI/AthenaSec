"""Pinned HTTPS to localhost Wazuh while Docker dials the host gateway.

`localhost` stays the HTTP Host and TLS SNI name, because that is what the
installed Wazuh certificate authorizes. Only the TCP destination is routed.
The gateway IP originates in the trusted backend config and is strictly
validated by the Cortex worker. The URL and port are fixed.
"""
from __future__ import annotations

import ipaddress
import ssl

import httpcore
import httpx
from httpcore._backends.sync import SyncBackend


class DockerGatewayBackend(SyncBackend):
    def __init__(self, gateway_ip: str):
        ip = ipaddress.ip_address(gateway_ip)
        if (
            ip.version != 4 or not ip.is_private or ip.is_loopback
            or ip.is_link_local or ip.is_multicast or ip.is_unspecified
        ):
            raise PermissionError("Docker gateway must be a non-loopback private IPv4 address")
        self.gateway_ip = str(ip)
        super().__init__()

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        if host != "localhost" or port != 55000:
            raise PermissionError("Gateway transport is restricted to localhost:55000")
        return super().connect_tcp(
            self.gateway_ip, port, timeout=timeout,
            local_address=local_address, socket_options=socket_options,
        )

    def connect_unix_socket(self, *args, **kwargs):
        raise PermissionError("Unix sockets forbidden by Wazuh gateway transport")


class _HttpcoreStream(httpx.SyncByteStream):
    def __init__(self, stream):
        self.stream = stream

    def __iter__(self):
        yield from self.stream

    def close(self):
        self.stream.close()


class WazuhHostGatewayTransport(httpx.BaseTransport):
    def __init__(self, *, gateway_ip: str, tls_context: ssl.SSLContext):
        if not isinstance(tls_context, ssl.SSLContext):
            raise TypeError("Pinned Wazuh TLS context required")
        self.pool = httpcore.ConnectionPool(
            ssl_context=tls_context,
            max_connections=2,
            max_keepalive_connections=1,
            network_backend=DockerGatewayBackend(gateway_ip),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if (
            request.url.scheme != "https"
            or request.url.host != "localhost"
            or request.url.port != 55000
        ):
            raise PermissionError("Wazuh host gateway is restricted to https://localhost:55000")
        upstream = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        result = self.pool.handle_request(upstream)
        return httpx.Response(
            status_code=result.status,
            headers=result.headers,
            stream=_HttpcoreStream(result.stream),
            extensions=result.extensions,
        )

    def close(self):
        self.pool.close()
