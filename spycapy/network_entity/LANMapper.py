from logger import logger
from scapy import all as scapy
from scapy.interfaces import NetworkInterface
from scapy.packet import Packet
from scapy.route import Route

from common.types import IPAddress, MACAddress, AddressMap, BPFFilter
from common.utils import query_arp, extract_arp_record
from network_entity.ActiveNetworkEntity import ActiveNetworkEntity


class LANMapper(ActiveNetworkEntity):
    def __init__(self, interface: NetworkInterface = None, route: Route = None):
        super(LANMapper, self).__init__(interface=interface, route=route)
        self._address_map = {}
        self.resolve_ip_address(self.gateway)

    @property
    def lan_entities(self) -> AddressMap:
        return self._address_map

    def _add_address_mapping(self, ip: IPAddress, mac: MACAddress):
        if ip and mac:
            self._address_map[ip] = mac

    def resolve_ip_address(self, ip: IPAddress) -> MACAddress:
        """Get the MAC of an IP address and store in the arp cache."""
        return self._address_map.get(ip) or self._address_map.setdefault(ip, query_arp(ip, interface=self.interface))

    def resolve_mac_address(self, mac: MACAddress) -> IPAddress:
        return {val: key for key, val in self._address_map.items()}.get(mac)

    def _handle_sniffed_packet(self, packet: Packet):
        self._add_address_mapping(*extract_arp_record(packet))

    @property
    def sniff_filter(self) -> BPFFilter:
        return f"not ether src {self.mac} and not ether src {self.resolve_ip_address(self.gateway)} and (arp or ip)"

    def study_network(self, timeout: int = 90):
        logger.info(f"Studying network for {timeout} seconds...")
        return self.run(timeout=timeout)
