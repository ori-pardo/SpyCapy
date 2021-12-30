from network_entity.Spoofer import Spoofer


def main():
    spoofer = Spoofer()
    spoofer.fill_arp_cache()
    spoofer.add_target("10.0.0.9")
    print(spoofer.arp_request_bpf)


if __name__ == '__main__':
    main()
