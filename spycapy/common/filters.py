
ARP_REQUEST_BPF = "arp[6:2] = 1"
ARP_RESPONSE_BPF = "arp[6:2] = 2"

TTL_ZERO_HOPS = "ip[8] = 64 or ip[8] = 128 or ip[8] = 255"
