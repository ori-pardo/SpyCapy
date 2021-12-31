"""
Basic scapy network entity class.

"""
from abc import ABC

from scapy import all as scapy
from scapy.interfaces import NetworkInterface
from scapy.route import Route

from common.types import IPAddress, MACAddress, RoutingRecord


class NetworkEntity(ABC):
    """An abstract class for scapy network entities."""

    def __init__(self, interface: NetworkInterface = None, route: Route = None):
        self._interface = interface or scapy.conf.iface
        self._route = route or scapy.conf.route

    @property
    def interface(self) -> NetworkInterface:
        return self._interface

    @property
    def ip(self) -> IPAddress:
        return self.interface.ip

    @property
    def mac(self) -> MACAddress:
        return self.interface.mac

    @property
    def gateway(self) -> IPAddress:
        return self.route()[2]

    def route(self, dst: IPAddress = None) -> RoutingRecord:
        return self._route.route(dst)

    def get_next_hop(self, dst: IPAddress = None) -> IPAddress:
        return self.route(dst=dst)[2]
