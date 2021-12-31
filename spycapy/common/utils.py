from logger import logger
from scapy import all as scapy
from scapy.packet import Packet

from common.exceptions import ARPQueryTimeoutError
from common.types import IPAddress, MACAddress


def query_arp(ip_address: IPAddress, interface=None, timeout=4) -> MACAddress:
    """Query ARP to get the MAC address of a IP address."""
    arp_response = scapy.sr1(scapy.ARP(op='who-has', pdst=ip_address),
                             iface=interface or scapy.conf.iface,
                             timeout=timeout,
                             verbose=False)
    if not arp_response:
        raise ARPQueryTimeoutError()
    logger.info(f"ARP queried {ip_address} and got {arp_response.getlayer('ARP').hwsrc}")
    return arp_response.getlayer('ARP').hwsrc


def extract_arp_record(packet: Packet) -> tuple[IPAddress, MACAddress]:
    """Get the source IP and MAC addresses of a packet."""
    if packet.haslayer('ARP'):
        return packet.getlayer('ARP').psrc, packet.getlayer('ARP').hwsrc
    elif packet.haslayer('IP') and packet.haslayer('Ether'):
        return packet.getlayer('IP').src, packet.getlayer('Ether').src
    else:
        return "", ""
