from logger import logger
from scapy import all as scapy
from scapy.interfaces import NetworkInterface
from scapy.route import Route

from network_entity.NetworkEntity import NetworkEntity
from common.types import IPAddress, MACAddress, ARPCache
from common.utils import query_arp


class ARPCachingNetworkEntity(NetworkEntity):
    def __init__(self, interface: NetworkInterface = None, route: Route = None):
        super(ARPCachingNetworkEntity, self).__init__(interface=interface, route=route)
        self._arp_cache = {}
        self._query_arp_cache(self.gateway)

    @property
    def lan_entities(self) -> ARPCache:
        return self._arp_cache

    def _add_arp_record(self, ip: IPAddress, mac: MACAddress):
        self._arp_cache[ip] = mac

    def _query_arp_cache(self, ip: IPAddress) -> MACAddress:
        """Get the MAC of an IP address and store in the arp cache."""
        return self._arp_cache.get(ip) or self._arp_cache.setdefault(ip, query_arp(ip, interface=self.interface))

    def _reverse_query_arp_cache(self, mac: MACAddress) -> IPAddress:
        return {val: key for key, val in self._arp_cache.items()}.get(mac)

    def fill_arp_cache(self, timeout: int = 90):
        bpf = f"not ether src {self.mac} and " \
              f"not ether src {self._query_arp_cache(self.gateway)} and " \
              f"(arp or ip)"

        logger.info(f"Studying Network for {timeout} seconds with filter '{bpf}' ...")

        scapy.sniff(filter=bpf,
                    prn=self.__extract_arp_record,
                    iface=self.interface,
                    timeout=timeout)
        logger.info(f"Finished studying network.")

    def __extract_arp_record(self, packet):
        if packet.haslayer('ARP'):
            self._add_arp_record(ip=packet.getlayer('ARP').psrc,
                                 mac=packet.getlayer('ARP').hwsrc)
        elif packet.haslayer('IP') and packet.haslayer('Ether'):
            self._add_arp_record(ip=packet.getlayer('IP').src,
                                 mac=packet.getlayer('Ether').src)
