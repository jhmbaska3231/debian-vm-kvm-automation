#!/bin/bash
# VM network creation script
#
# This script automates the creation of a new libvirt virtual network:
# - finds a free bridge name (checks running bridges and every defined libvirt network, including stopped ones)
# - finds a free /24 subnet inside 192.168.0.0/16 (checks libvirt networks, host interfaces and host routes)
# - generates network XML configuration
# - defines, starts, and configures the network to autostart
# - validates network functionality
# - rolls back (undefines the network) if any step fails
#
# Usage: make script executable and run:
# chmod +x create_vm_network_normal.sh
# sudo ./create_vm_network_normal.sh --name <virtual_network_name>
#
# -------------------------------------------------------------------------------

# Exit on any error, on unset variables, and on failures inside pipelines
set -euo pipefail

# Function to print formatted messages
print_msg() {
    local type=$1
    local message=$2

    case $type in
        info)
            echo "[INFO] $message"
            ;;
        success)
            echo "[SUCCESS] $message"
            ;;
        warning)
            echo "[WARNING] $message" >&2
            ;;
        error)
            echo "[ERROR] $message" >&2
            ;;
    esac
}

# State used by the cleanup handler
NETWORK_NAME=""
TEMP_XML=""
NETWORK_DEFINED=false
SUCCESS=false

# Remove the temp file, and undefine the network if this run created it and did not finish
cleanup() {
    local exit_code=$?
    trap - EXIT INT TERM

    if [ -n "$TEMP_XML" ] && [ -f "$TEMP_XML" ]; then
        rm -f "$TEMP_XML"
    fi

    if [ "$NETWORK_DEFINED" = true ] && [ "$SUCCESS" != true ]; then
        print_msg warning "Setup did not finish, removing network '$NETWORK_NAME'..."
        virsh net-destroy "$NETWORK_NAME" &>/dev/null || true
        virsh net-undefine "$NETWORK_NAME" &>/dev/null || true
    fi

    exit "$exit_code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Check for root privileges
if [ "$EUID" -ne 0 ]; then
    print_msg error "Please run this script as root or with sudo"
    exit 1
fi

# Check for required dependencies (dig is optional and only used for the final DNS test)
for cmd in virsh ip awk sed grep mktemp; do
    if ! command -v "$cmd" &>/dev/null; then
        print_msg error "$cmd command not found. Please install required dependencies."
        exit 1
    fi
done

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --name)
            if [[ -z "${2:-}" || "${2:-}" == --* ]]; then
                print_msg error "Missing network name after --name"
                exit 1
            fi
            NETWORK_NAME="$2"
            shift 2
            ;;
        *)
            print_msg error "Unknown option: $1"
            echo "Usage: sudo $0 --name NETWORK_NAME"
            exit 1
            ;;
    esac
done

# Validate that a network name was specified
if [ -z "$NETWORK_NAME" ]; then
    print_msg error "Please specify a network name using --name"
    echo "Usage: sudo $0 --name NETWORK_NAME"
    exit 1
fi

# Validate network name format (must start with a letter or number, then letters, numbers, dashes, underscores)
if ! [[ "$NETWORK_NAME" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]]; then
    print_msg error "Network name must start with a letter or number and contain only letters, numbers, dashes, and underscores"
    exit 1
fi

# Make sure libvirt answers, and get the names of all networks (running and stopped)
if ! ALL_NETWORKS=$(virsh net-list --all --name 2>/dev/null); then
    print_msg error "Cannot query libvirt. Is libvirtd running?"
    exit 1
fi

# Check if network already exists (exact name match)
if grep -qxF -- "$NETWORK_NAME" <<< "$ALL_NETWORKS"; then
    print_msg error "Network '$NETWORK_NAME' already exists. Each VM must have its own dedicated network."
    echo "Existing networks:"
    virsh net-list --all
    print_msg info "Please choose a different network name to ensure proper isolation between VMs."
    exit 1
fi

# -------------------------------------------------------------------------------
# Helpers for subnet selection

# Convert a dotted IPv4 address to an integer
ip_to_int() {
    local a b c d
    IFS=. read -r a b c d <<< "$1"
    echo $(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))
}

# Convert a netmask (255.255.255.0) to a prefix length (24)
netmask_to_prefix() {
    local int bits=0 i
    int=$(ip_to_int "$1")
    for ((i = 31; i >= 0; i--)); do
        if (( (int >> i) & 1 )); then
            bits=$((bits + 1))
        else
            break
        fi
    done
    echo "$bits"
}

# Subnets already in use, as CIDR strings
USED_CIDRS=()

# Add a CIDR (or a bare address, treated as /32) to the used list
add_cidr() {
    local cidr="$1"
    if [[ ! "$cidr" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?$ ]]; then
        return 0
    fi
    if [[ "$cidr" != */* ]]; then
        cidr="$cidr/32"
    fi
    if [ "${cidr#*/}" -gt 32 ]; then
        return 0
    fi
    USED_CIDRS+=("$cidr")
}

# Succeeds if a candidate /24 (as an integer) overlaps the given CIDR
overlaps() {
    local cand_int="$1" cidr="$2" net_int prefix mask
    prefix="${cidr#*/}"
    net_int=$(ip_to_int "${cidr%/*}")
    if [ "$prefix" -gt 24 ]; then
        prefix=24
    fi
    mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    [ $(( cand_int & mask )) -eq $(( net_int & mask )) ]
}

# Print every virbrN name in use: running bridges plus the bridge of every defined libvirt network
collect_bridge_names() {
    local net
    ip -o link show 2>/dev/null | grep -oE 'virbr[0-9]+' || true
    while read -r net; do
        [ -n "$net" ] || continue
        virsh net-dumpxml "$net" 2>/dev/null \
            | grep -oE "<bridge name='virbr[0-9]+'" \
            | grep -oE 'virbr[0-9]+' || true
    done <<< "$ALL_NETWORKS"
}

# -------------------------------------------------------------------------------
# Step 1: Find available bridge name

print_msg info "Finding available bridge name..."

HIGHEST_BRIDGE_NUM=0
while read -r bridge; do
    [ -n "$bridge" ] || continue
    bridge_num=$((10#${bridge#virbr}))
    if [ "$bridge_num" -gt "$HIGHEST_BRIDGE_NUM" ]; then
        HIGHEST_BRIDGE_NUM=$bridge_num
    fi
done < <(collect_bridge_names | sort -u)

NEXT_BRIDGE="virbr$((HIGHEST_BRIDGE_NUM + 1))"
print_msg info "Next available bridge: $NEXT_BRIDGE"

# -------------------------------------------------------------------------------
# Step 2: Find available subnet

print_msg info "Collecting subnets already in use..."

# Source 1: every libvirt network, running or stopped
while read -r net; do
    [ -n "$net" ] || continue
    xml=$(virsh net-dumpxml "$net" 2>/dev/null) || continue
    while read -r line; do
        case "$line" in
            *"family='ipv6'"*) continue ;;
        esac
        addr=$(sed -nE "s/.*address='([0-9.]+)'.*/\1/p" <<< "$line")
        [ -n "$addr" ] || continue
        mask=$(sed -nE "s/.*netmask='([0-9.]+)'.*/\1/p" <<< "$line")
        prefix=$(sed -nE "s/.*prefix='([0-9]+)'.*/\1/p" <<< "$line")
        if [ -n "$mask" ]; then
            prefix=$(netmask_to_prefix "$mask")
        elif [ -z "$prefix" ]; then
            prefix=24
        fi
        add_cidr "$addr/$prefix"
    done < <(grep -E '<ip ' <<< "$xml" || true)
done <<< "$ALL_NETWORKS"

# Source 2: addresses on every host interface (LAN, VPN, bridges)
while read -r cidr; do
    add_cidr "$cidr"
done < <(ip -4 -o addr show | awk '{print $4}')

# Source 3: every route on the host
while read -r cidr; do
    add_cidr "$cidr"
done < <(ip -4 route show | awk '$1 != "default" {print $1}')

print_msg info "Subnets in use (libvirt networks, host interfaces and routes):"
printf '%s\n' "${USED_CIDRS[@]}" | sort -u | sed 's/^/    /'

# Pick the first free /24 inside 192.168.0.0/16 (192.168.100-254 first, then 192.168.2-99)
SUBNET=""
for third in $(seq 100 254) $(seq 2 99); do
    candidate="192.168.$third"
    cand_int=$(ip_to_int "$candidate.0")
    conflict=false
    for cidr in "${USED_CIDRS[@]}"; do
        if overlaps "$cand_int" "$cidr"; then
            conflict=true
            break
        fi
    done
    if [ "$conflict" = false ]; then
        SUBNET="$candidate"
        break
    fi
done

if [ -z "$SUBNET" ]; then
    print_msg error "No free /24 subnet left inside 192.168.0.0/16"
    exit 1
fi

BRIDGE_IP="$SUBNET.1"
DHCP_START="$SUBNET.2"
DHCP_END="$SUBNET.220" # Reserve .221 to .254 for any purpose

print_msg info "Selected subnet: $SUBNET.0/24"
print_msg info "Bridge IP: $BRIDGE_IP"

# -------------------------------------------------------------------------------
# Step 3: Generate network XML configuration

TEMP_XML=$(mktemp)
print_msg info "Generating network XML configuration..."

cat > "$TEMP_XML" << EOF
<network>
  <name>$NETWORK_NAME</name>
  <bridge name='$NEXT_BRIDGE' stp='on' delay='0'/>
  <ip address='$BRIDGE_IP' netmask='255.255.255.0'>
    <dhcp>
      <range start='$DHCP_START' end='$DHCP_END'/>
    </dhcp>
  </ip>
  <forward mode='nat'>
    <nat>
      <port start='1024' end='65535'/>
    </nat>
  </forward>
</network>
EOF

# -------------------------------------------------------------------------------
# Step 4: Define the network in libvirt

print_msg info "Defining network in libvirt..."
if virsh net-define "$TEMP_XML"; then
    NETWORK_DEFINED=true
    print_msg success "Network defined successfully"
else
    print_msg error "Failed to define network"
    exit 1
fi

rm -f "$TEMP_XML"

# -------------------------------------------------------------------------------
# Step 5: Start the network

print_msg info "Starting network '$NETWORK_NAME'..."
if virsh net-start "$NETWORK_NAME"; then
    print_msg success "Network started successfully"
else
    print_msg error "Failed to start network '$NETWORK_NAME'"
    exit 1
fi

# -------------------------------------------------------------------------------
# Step 6: Set the network to autostart

AUTOSTART_ENABLED=false
print_msg info "Setting network to autostart..."
if virsh net-autostart "$NETWORK_NAME"; then
    print_msg success "Network set to autostart"

    # Verify autostart is enabled
    NET_INFO=$(virsh net-info "$NETWORK_NAME")
    if grep -qE '^Autostart:[[:space:]]+yes' <<< "$NET_INFO"; then
        AUTOSTART_ENABLED=true
        print_msg success "Autostart verification successful"
    else
        print_msg warning "Autostart may not be properly enabled. Please verify manually."
    fi
else
    print_msg warning "Failed to set network to autostart"
fi

# -------------------------------------------------------------------------------
# Step 7: Verify the network is running

print_msg info "Verifying network is running..."
NET_INFO=$(virsh net-info "$NETWORK_NAME")
if grep -qE '^Active:[[:space:]]+yes' <<< "$NET_INFO"; then
    print_msg success "Network is active"
else
    print_msg error "Network is not active. Something went wrong."
    exit 1
fi

# libvirt enables IP forwarding itself when a NAT network starts, so only check it
if [ "$(cat /proc/sys/net/ipv4/ip_forward)" = "1" ]; then
    print_msg info "IP forwarding is enabled"
else
    print_msg warning "IP forwarding is disabled, VMs will not reach the internet. Check 'sysctl net.ipv4.ip_forward' and any firewall tooling that resets it."
fi

# -------------------------------------------------------------------------------
# Step 8: Verify DNS forwarding works via libvirt (optional, needs dig)
# Note: this runs on the host over the bridge address, so it proves dnsmasq answers,
# not that a VM can reach it through the firewall.

if command -v dig &>/dev/null; then
    print_msg info "Verifying DNS forwarding (this may take a moment)..."

    # Give some time for the bridge to become fully operational
    sleep 3

    MAX_ATTEMPTS=3
    attempt=1
    dns_working=false

    while [ "$attempt" -le "$MAX_ATTEMPTS" ] && [ "$dns_working" = false ]; do
        answer=$(dig @"$BRIDGE_IP" google.com +short +timeout=5 2>/dev/null || true)
        if grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' <<< "$answer"; then
            dns_working=true
        else
            print_msg warning "DNS test attempt $attempt failed, waiting before retry..."
            sleep 3
            attempt=$((attempt + 1))
        fi
    done

    if [ "$dns_working" = true ]; then
        print_msg success "DNS forwarding is working properly"
    else
        print_msg warning "DNS forwarding test failed. The network may still work, but DNS might have issues."
        print_msg info "Please manually verify DNS later using: dig @$BRIDGE_IP google.com"
    fi
else
    print_msg info "dig not installed (package bind9-dnsutils), skipping the DNS test"
fi

# Everything worked, so the cleanup handler must keep the network
SUCCESS=true

# Final summary
echo ""
print_msg success "Virtual network setup complete!"
echo ""
echo "Network Details:"
echo "- Network Name: $NETWORK_NAME"
echo "- Bridge Interface: $NEXT_BRIDGE"
echo "- IP Address: $BRIDGE_IP"
echo "- DHCP Range: $DHCP_START - $DHCP_END"
echo "- Subnet: $SUBNET.0/24"
if [ "$AUTOSTART_ENABLED" = true ]; then
    echo "- Autostart: Enabled (network will start automatically at boot)"
else
    echo "- Autostart: Status unclear (verify with 'virsh net-info $NETWORK_NAME')"
fi
echo ""
echo "Next Step: Configure UFW rules for this network using:"
echo "sudo ./configure_host_ufw_normal.sh --network $NETWORK_NAME"

exit 0
