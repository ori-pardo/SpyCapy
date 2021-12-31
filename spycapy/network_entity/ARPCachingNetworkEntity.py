from logger import logger
from scapy import all as scapy
from scapy.interfaces import NetworkInterface
from scapy.route import Route

from common.types import IPAddress, MACAddress, AddressMap
from common.utils import query_arp, extract_arp_record
from network_entity.NetworkEntity import NetworkEntity


class ARPCachingNetworkEntity(NetworkEntity):
    def __init__(self, interface: NetworkInterface = None, route: Route = None):
        super(ARPCachingNetworkEntity, self).__init__(interface=interface, route=route)
        self._address_map = {}
        self._resolve_ip_address(self.gateway)

    @property
    def lan_entities(self) -> AddressMap:
        return self._address_map

    def _add_address_mapping(self, ip: IPAddress, mac: MACAddress):
        if ip and mac:
            self._address_map[ip] = mac

    def _resolve_ip_address(self, ip: IPAddress) -> MACAddress:
        """Get the MAC of an IP address and store in the arp cache."""
        return self._address_map.get(ip) or self._address_map.setdefault(ip, query_arp(ip, interface=self.interface))

    def _resolve_mac_address(self, mac: MACAddress) -> IPAddress:
        return {val: key for key, val in self._address_map.items()}.get(mac)

    def study_network(self, timeout: int = 90):
        bpf = f"not ether src {self.mac} and " \
              f"not ether src {self._resolve_ip_address(self.gateway)} and " \
              f"(arp or ip)"

        logger.info(f"Studying Network for {timeout} seconds with filter '{bpf}' ...")

        scapy.sniff(filter=bpf,
                    prn=lambda packet: self._add_address_mapping(*extract_arp_record(packet)),
                    iface=self.interface,
                    timeout=timeout)
        logger.info(f"Finished studying network.")
