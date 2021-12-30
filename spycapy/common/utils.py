from scapy import all as scapy

from common.exceptions import ARPQueryTimeoutError
from common.types import IPAddress, MACAddress


def query_arp(ip_address: IPAddress, interface=None, timeout=4) -> MACAddress:
    """Query ARP to get the MAC address of a IP address."""
    arp_response = scapy.sr1(scapy.ARP(op='who-has', pdst=ip_address),
                             iface=interface or scapy.conf.iface,
                             timeout=timeout)
    if not arp_response:
        raise ARPQueryTimeoutError()
    return arp_response.getlayer('ARP').hwsrc
