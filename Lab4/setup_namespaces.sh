
#!/bin/bash
set -e

# Remove previous configuration if it exists
ip netns del receiver 2>/dev/null || true
ip netns del sender 2>/dev/null || true
ip link del veth-receiver 2>/dev/null || true

# Create namespaces
ip netns add receiver
ip netns add sender

# Create virtual Ethernet pair
ip link add veth-receiver type veth peer name veth-sender

# Move interfaces into namespaces
ip link set veth-receiver netns receiver
ip link set veth-sender netns sender

# Configure receiver
ip netns exec receiver ip addr add 192.168.56.2/24 dev veth-receiver
ip netns exec receiver ip link set lo up
ip netns exec receiver ip link set veth-receiver up

# Configure sender
ip netns exec sender ip addr add 192.168.56.1/24 dev veth-sender
ip netns exec sender ip link set lo up
ip netns exec sender ip link set veth-sender up

echo "Namespaces configured successfully!"
