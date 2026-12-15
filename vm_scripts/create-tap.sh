#!/bin/sh
# Sets up the `vmm-io-tap` host interface used by VM scripts and integration tests
# (192.168.8.1/24 for Linux/Alpine guests, 192.168.4.1/24 for Motor OS guests).

sudo ip tuntap add mode tap vmm-io-tap
sudo ip addr add 192.168.8.1/24 dev vmm-io-tap
sudo ip addr add 192.168.4.1/24 dev vmm-io-tap
sudo ip addr add 2001:de8::1/64 dev vmm-io-tap
sudo ip addr add 2001:db8::1/64 dev vmm-io-tap
sudo ip link set vmm-io-tap up

# Enable IPv4 forwarding on the host
sudo sysctl -w net.ipv4.ip_forward=1

# 1. Create a NAT table for IPv4
sudo nft add table ip nat

# 2. Create a postrouting chain for source NAT (masquerading)
sudo nft add chain ip nat postrouting '{ type nat hook postrouting priority 100; policy accept; }'

# 3. Add rules to masquerade traffic coming from the VM subnets
sudo nft add rule ip nat postrouting ip saddr 192.168.8.0/24 masquerade
sudo nft add rule ip nat postrouting ip saddr 192.168.4.0/24 masquerade
