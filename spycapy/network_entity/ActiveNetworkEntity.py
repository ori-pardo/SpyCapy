from abc import abstractmethod

from logger import logger
from scapy import all as scapy
from scapy.packet import Packet

from common.types import BPFFilter
from network_entity.NetworkEntity import NetworkEntity


class ActiveNetworkEntity(NetworkEntity):

    @property
    @abstractmethod
    def _sniff_filter(self) -> BPFFilter:
        ...

    @abstractmethod
    def _handle_sniffed_packet(self, packet: Packet):
        ...

    def _pre_sniff(self):
        """Run before running the sniffer."""
        pass

    def _post_sniff(self):
        """Run after the sniffer finished."""
        pass

    def _cleanup(self):
        pass

    def run(self, timeout: int = None):
        self._pre_sniff()
        try:
            logger.info(f"Starting active sniffer for {f'{timeout} seconds' if timeout else 'eternity'} ...")
            logger.debug(f"sniff filter: \"{self._sniff_filter}\"")
            scapy.sniff(filter=self._sniff_filter,
                        prn=self._handle_sniffed_packet,
                        timeout=timeout)
            logger.info(f"Finished active sniffer!")
        except KeyboardInterrupt:
            logger.warning("Sniff cut abruptly by a keyboard interrupt")
        finally:
            self._cleanup()
        self._post_sniff()
