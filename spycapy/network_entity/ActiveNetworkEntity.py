from abc import abstractmethod

from logger import logger
from scapy import all as scapy
from scapy.packet import Packet

from network_entity.ARPCachingNetworkEntity import ARPCachingNetworkEntity


class ActiveNetworkEntity(ARPCachingNetworkEntity):

    @property
    @abstractmethod
    def sniff_filter(self) -> str:
        ...

    @abstractmethod
    def _handle_sniffed_packet(self, packet: Packet):
        ...

    def _pre_sniff(self):
        pass

    def _post_sniff(self):
        pass

    def run(self, timeout: int = None):
        self._pre_sniff()
        try:
            logger.info(f"Starting active sniffer for {f'{timeout} seconds' if timeout else 'eternity'} ...")
            scapy.sniff(filter=self.sniff_filter,
                        prn=self._handle_sniffed_packet,
                        timeout=timeout)
            logger.info(f"Finished active sniffer!")
        except KeyboardInterrupt:
            logger.warning("Sniff cut abruptly by a keyboard interrupt")

        self._post_sniff()
