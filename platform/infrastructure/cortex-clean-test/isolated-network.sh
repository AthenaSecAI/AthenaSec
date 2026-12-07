#!/usr/bin/env bash
# Exercise only locally generated ICMP in a fresh, disconnected namespace.
set -euo pipefail
parent_namespace=$1
[[ "$(readlink /proc/self/ns/net)" != "$parent_namespace" ]]
[[ "$(ip -o link show | wc -l)" == 1 ]]
ip link show dev lo >/dev/null
ip link set lo up
ip addr add 192.0.2.100/32 dev lo
ip addr add 192.0.2.101/32 dev lo
[[ -z "$(ip -4 route show default)" ]]
ping -n -c 1 -W 1 -I 192.0.2.100 192.0.2.101 >/dev/null
nft add table ip athenasec_fixture
nft 'add set ip athenasec_fixture blocked_ips { type ipv4_addr; }'
nft 'add chain ip athenasec_fixture input { type filter hook input priority 0; policy accept; }'
nft 'add rule ip athenasec_fixture input ip saddr @blocked_ips drop'
nft 'add element ip athenasec_fixture blocked_ips { 192.0.2.100 }'
nft 'get element ip athenasec_fixture blocked_ips { 192.0.2.100 }' >/dev/null
if ping -n -c 1 -W 1 -I 192.0.2.100 192.0.2.101 >/dev/null; then
    printf 'Isolated block failed.\n' >&2
    exit 1
fi
nft 'delete element ip athenasec_fixture blocked_ips { 192.0.2.100 }'
ping -n -c 1 -W 1 -I 192.0.2.100 192.0.2.101 >/dev/null
printf 'Isolated kernel IPv4 block, membership and restoration verified.\n'

ip -6 addr add 2001:db8::100/128 dev lo nodad
ip -6 addr add 2001:db8::101/128 dev lo nodad
[[ -z "$(ip -6 route show default)" ]]
ping -6 -n -c 1 -W 1 -I 2001:db8::100 2001:db8::101 >/dev/null
nft add table ip6 athenasec_fixture_v6
nft 'add set ip6 athenasec_fixture_v6 blocked_ips { type ipv6_addr; }'
nft 'add chain ip6 athenasec_fixture_v6 input { type filter hook input priority 0; policy accept; }'
nft 'add rule ip6 athenasec_fixture_v6 input ip6 saddr @blocked_ips drop'
nft 'add element ip6 athenasec_fixture_v6 blocked_ips { 2001:db8::100 }'
nft 'get element ip6 athenasec_fixture_v6 blocked_ips { 2001:db8::100 }' >/dev/null
if ping -6 -n -c 1 -W 1 -I 2001:db8::100 2001:db8::101 >/dev/null; then
    printf 'Isolated IPv6 block failed.\n' >&2
    exit 1
fi
nft 'delete element ip6 athenasec_fixture_v6 blocked_ips { 2001:db8::100 }'
ping -6 -n -c 1 -W 1 -I 2001:db8::100 2001:db8::101 >/dev/null
printf 'Isolated kernel IPv6 block, membership and restoration verified.\n'

ip addr add 10.253.17.100/32 dev lo
ip addr add 10.253.17.101/32 dev lo
ping -n -c 1 -W 1 -I 10.253.17.100 10.253.17.101 >/dev/null
nft 'add element ip athenasec_fixture blocked_ips { 10.253.17.100 }'
nft 'get element ip athenasec_fixture blocked_ips { 10.253.17.100 }' >/dev/null
if ping -n -c 1 -W 1 -I 10.253.17.100 10.253.17.101 >/dev/null; then
    printf 'Isolated private IPv4 block failed.\n' >&2
    exit 1
fi
nft 'delete element ip athenasec_fixture blocked_ips { 10.253.17.100 }'
ping -n -c 1 -W 1 -I 10.253.17.100 10.253.17.101 >/dev/null
printf 'Isolated private IPv4 block, membership and restoration verified.\n'
